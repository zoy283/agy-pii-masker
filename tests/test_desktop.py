"""agy-pii-masker Desktop v2.1 全量验收测试套件。

覆盖设计文档第 9.2 节全部核心验收项：
1. 跨进程事务锁并发写入 Vault 无丢失 + desktop_state.json 与 AGY state.json 隔离；
2. blacklist.json 生成 [[CUSTOM_N]]、黑名单优先于白名单与旧 places.json、places.json 只读兼容；
3. Vault 熟词自动复用历史映射与原有类型（不撕裂长机构名），默认 Masker(vault) 不变；
4. NER 按 (类型, 词条) 去重及「本次忽略 / 加入全局白名单 / 二次脱敏」三项操作互不污染；
5. DownloadsWatcher 临时后缀过滤、稳定性等待、去重与无文件名特征自动还原；
6. ClipboardMonitor 自写防循环、自动覆写二次哈希防竞争、关闭开关仍可阅读、零明文落盘及 Windows CF_HDROP；
7. 前端 desktop/ui/index.html 严格 CSP、纯 DOM XSS 防护与外链校验；
8. Desktop 数据目录解析顺序。
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from desktop.clipboard import (
    CF_HDROP,
    ClipboardMonitor,
    copy_files_to_clipboard,
)
from desktop.main import DesktopBridge, _compute_window_position, open_external_url
from desktop.service import (
    PrivacyService,
    load_desktop_state,
    resolve_desktop_data_dir,
)
from desktop.watcher import DownloadsWatcher, get_downloads_dir, is_candidate_download
from piimask.engine import Masker
from piimask.places import reload_places
from piimask.session import (
    load_shared_state,
    save_shared_state,
)
from piimask.vault import Vault
from piimask.wordlist import add_blacklist_word as bl_add, load_blacklist, load_whitelist


class TestDesktopV21(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    # ------------------------------------------------------------------
    # 1. 跨进程事务锁并发 + desktop_state.json 与 state.json 隔离
    # ------------------------------------------------------------------
    def test_1_cross_process_vault_lock_and_state_isolation(self) -> None:
        data_dir = self.base / "shared_data"
        data_dir.mkdir(parents=True)
        vp = data_dir / "vault.json"

        # 预置 AGY 专属 state.json 字段
        save_shared_state(
            {
                "attached_files": [{"maskedName": "masked_file_1.txt"}],
                "restored_steps": {"conv-agy": 7},
                "file_meta": {"masked_file_1.txt": {"origName": "a.txt"}},
                "recent_restored": [],
            },
            data_dir=data_dir,
        )

        worker_code = (
            "import sys\n"
            f"sys.path.insert(0, {str(ROOT)!r})\n"
            "from piimask.vault import Vault\n"
            "vp, wid = sys.argv[1], int(sys.argv[2])\n"
            "for i in range(25):\n"
            "    with Vault.locked(vp) as v:\n"
            "        tok = v.get_or_create('NAME', f'并发人员_{wid}_{i}')\n"
            "        v.bump(tok)\n"
        )
        p1 = subprocess.Popen([sys.executable, "-c", worker_code, str(vp), "1"])
        p2 = subprocess.Popen([sys.executable, "-c", worker_code, str(vp), "2"])
        self.assertEqual(p1.wait(timeout=30), 0)
        self.assertEqual(p2.wait(timeout=30), 0)

        vault = Vault.load_locked(vp)
        self.assertEqual(len(vault.entries), 50)
        self.assertEqual(len({e["token"] for e in vault.entries}), 50)
        self.assertEqual(len({e["value"] for e in vault.entries}), 50)

        svc = PrivacyService(data_dir=data_dir)
        svc.set_window_options(on_top=False, auto_overwrite=True)
        ds = load_desktop_state(data_dir)
        self.assertFalse(ds["on_top"])
        self.assertTrue(ds["auto_overwrite"])

        agy_state = load_shared_state(data_dir)
        self.assertEqual(agy_state["attached_files"], [{"maskedName": "masked_file_1.txt"}])
        self.assertEqual(agy_state["restored_steps"], {"conv-agy": 7})
        self.assertIn("masked_file_1.txt", agy_state["file_meta"])
        self.assertNotIn("on_top", agy_state)
        self.assertNotIn("auto_overwrite", agy_state)

    # ------------------------------------------------------------------
    # 2. blacklist.json [[CUSTOM_N]] + 冲突优先级 + places.json 只读兼容
    # ------------------------------------------------------------------
    def test_2_blacklist_priority_and_readonly_places_compat(self) -> None:
        bl_path = self.base / "blacklist.json"
        places_path = self.base / "places.json"
        places_raw = '["甲山坪", "新昌县"]'
        places_path.write_text(places_raw, encoding="utf-8")

        self.assertTrue(bl_add("专案代号甲", bl_path))
        self.assertTrue(bl_add("新昌县", bl_path))

        with patch.dict(os.environ, {"PII_MASKER_PLACES_PATH": str(places_path)}):
            reload_places()
            try:
                vault = Vault()
                masker = Masker(
                    vault,
                    use_ner=False,
                    whitelist={"专案代号甲", "放行词"},
                    blacklist=load_blacklist(bl_path),
                    use_vault_terms=True,
                )
                src = "新昌县和甲山坪的专案代号甲由放行词负责。"
                res = masker.mask_text(src)

                self.assertIn("[[CUSTOM_", res.text)
                self.assertIn("[[PLACE_", res.text)
                self.assertNotIn("新昌县", res.text)
                self.assertNotIn("专案代号甲", res.text)
                self.assertIn("放行词", res.text)
                self.assertEqual(masker.restore_text(res.text), src)

                xinchang_entries = [e for e in vault.entries if e["value"] == "新昌县"]
                self.assertEqual(len(xinchang_entries), 1)
                self.assertEqual(xinchang_entries[0]["type"], "CUSTOM")
                self.assertEqual(places_path.read_text(encoding="utf-8"), places_raw)
            finally:
                os.environ.pop("PII_MASKER_PLACES_PATH", None)
                reload_places()

    # ------------------------------------------------------------------
    # 3. Vault 熟词自动复用历史映射与原有类型（不撕裂长机构名）
    # ------------------------------------------------------------------
    def test_3_vault_term_reuse_and_default_masker_compat(self) -> None:
        vault = Vault()
        t_name = vault.get_or_create("NAME", "张伟")
        t_place = vault.get_or_create("PLACE", "新昌县")

        desktop_masker = Masker(
            vault,
            use_ner=False,
            whitelist=set(),
            blacklist=None,
            use_vault_terms=True,
        )
        text = "张伟前往主管税务机关：新昌县税务局提交材料。"
        out = desktop_masker.mask_text(text)
        self.assertIn(t_name, out.text)
        self.assertNotIn("张伟", out.text)
        self.assertNotIn("新昌县税务局", out.text)
        self.assertIn("[[TAXORG_", out.text)
        self.assertNotIn(t_place, out.text)
        self.assertEqual(desktop_masker.restore_text(out.text), text)

        default_masker = Masker(vault, use_ner=False, whitelist=set())
        self.assertFalse(default_masker.use_vault_terms)
        self.assertEqual(default_masker.mask_text("张伟在办公室").text, "张伟在办公室")

    # ------------------------------------------------------------------
    # 4. NER 二次审查三项操作互不污染 + DesktopBridge 联动
    # ------------------------------------------------------------------
    def test_4_ner_dedup_three_actions_isolated_and_bridge_copy(self) -> None:
        svc = PrivacyService(data_dir=self.base / "data_ner")
        copied = []
        bridge = DesktopBridge(
            svc,
            copy_files_fn=lambda paths: (copied.append(list(paths)) or True, ""),
        )

        src = self.base / "甲方_合同.txt"
        src.write_text("联系人：张三，涉及甲班与甲班及乙处以及丙组。", encoding="utf-8")

        with patch.object(
            Masker,
            "audit_ner_entities",
            return_value=[("ORG", "甲班"), ("ORG", "甲班"), ("PLACE", "甲班"), ("NAME", "乙处"), ("ORG", "丙组")],
        ):
            m_res = bridge.mask_files([str(src)])

        self.assertFalse(m_res["clipboardCopied"])
        self.assertEqual(copied, [])
        fitem = m_res["files"][0]
        self.assertEqual(
            [(a["type"], a["value"]) for a in fitem["nerAlerts"]],
            [("ORG", "甲班"), ("PLACE", "甲班"), ("NAME", "乙处"), ("ORG", "丙组")],
        )
        job_id = fitem["jobId"]

        # 本次忽略 (PLACE, 甲班)：不写白名单/黑名单/Vault
        vault_snap = Vault.load_locked(svc.vault_path).to_dict()
        r1 = bridge.resolve_ner_alerts(job_id, {"ignore": [{"type": "PLACE", "value": "甲班"}]})
        self.assertFalse(r1["clipboardCopied"])
        self.assertNotIn("甲班", load_whitelist(svc.whitelist_path))
        self.assertNotIn("甲班", load_blacklist(svc.blacklist_path))
        self.assertEqual(Vault.load_locked(svc.vault_path).to_dict(), vault_snap)

        # 加入全局白名单 乙处：仅写 whitelist.json
        r2 = bridge.resolve_ner_alerts(job_id, {"whitelist": ["乙处"]})
        self.assertIn("乙处", load_whitelist(svc.whitelist_path))
        self.assertNotIn("乙处", load_blacklist(svc.blacklist_path))
        self.assertIn("乙处", Path(fitem["maskedPath"]).read_text(encoding="utf-8"))

        # 二次脱敏剩余项 -> 复核完成后自动复制文件到剪贴板
        r3 = bridge.resolve_ner_alerts(
            job_id,
            {"mask": [{"type": "ORG", "value": "甲班"}, {"type": "ORG", "value": "丙组"}]},
        )
        self.assertFalse(r3["file"]["pendingReview"])
        self.assertTrue(r3["clipboardCopied"])
        self.assertEqual(len(copied), 1)
        masked_disk = Path(fitem["maskedPath"]).read_text(encoding="utf-8")
        self.assertNotIn("甲班", masked_disk)
        self.assertNotIn("丙组", masked_disk)
        self.assertNotIn("甲班", load_whitelist(svc.whitelist_path))

    # ------------------------------------------------------------------
    # 5. Downloads 目录嗅探：临时后缀跳过 + 稳定性 + 去重 + 任意文件名还原
    # ------------------------------------------------------------------
    def test_5_downloads_watcher_stability_dedup_and_restore(self) -> None:
        real_dl = get_downloads_dir()
        self.assertTrue(isinstance(real_dl, Path))
        self.assertFalse(is_candidate_download("a.crdownload"))
        self.assertFalse(is_candidate_download("a.part"))
        self.assertFalse(is_candidate_download("a.tmp"))

        dl_dir = self.base / "downloads"
        dl_dir.mkdir()
        svc = PrivacyService(data_dir=self.base / "data_dl")
        with Vault.locked(svc.vault_path) as v:
            v.get_or_create("NAME", "张三")

        events = []
        ev_lock = threading.Lock()
        watcher = DownloadsWatcher(
            svc,
            on_restored=lambda it: ev_lock.__enter__() and (events.append(it), ev_lock.__exit__(None, None, None)),
            downloads_dir=dl_dir,
            stable_checks=3,
            check_interval=0.1,
            max_wait=8.0,
            retry_attempts=3,
            retry_delay=0.1,
        )
        self.assertTrue(watcher.start())
        try:
            time.sleep(0.2)
            tmp_dl = dl_dir / "ai_reply.txt.crdownload"
            tmp_dl.write_text("审阅意见：请 [[NAME_1]] 签字。\n", encoding="utf-8")
            time.sleep(0.35)
            self.assertEqual(events, [])

            final_dl = dl_dir / "ai_reply.txt"
            os.replace(tmp_dl, final_dl)
            deadline = time.monotonic() + 4.0
            while time.monotonic() < deadline:
                with ev_lock:
                    if events:
                        break
                time.sleep(0.05)

            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["restoredName"], "ai_reply_已还原.txt")
            self.assertIn("张三", Path(events[0]["restoredPath"]).read_text(encoding="utf-8"))
            self.assertEqual(final_dl.read_text(encoding="utf-8"), "审阅意见：请 [[NAME_1]] 签字。\n")

            watcher._schedule_path(str(final_dl))
            watcher._schedule_path(str(final_dl))
            time.sleep(0.45)
            self.assertEqual(len(events), 1)
        finally:
            watcher.stop()

    # ------------------------------------------------------------------
    # 6. 剪贴板防死循环、防覆盖竞争、开关关闭仍可还原、零明文落盘及 CF_HDROP
    # ------------------------------------------------------------------
    def test_6_clipboard_anti_loop_anti_race_and_no_plaintext_on_disk(self) -> None:
        data_dir = self.base / "data_clip"
        svc = PrivacyService(data_dir=data_dir)
        with Vault.locked(svc.vault_path) as v:
            v.get_or_create("NAME", "超级机密人名XYZ")

        clip = {"val": ""}
        events = []
        mon = ClipboardMonitor(
            svc,
            on_restored=events.append,
            auto_overwrite=False,
            get_text_fn=lambda: clip["val"],
            set_text_fn=lambda t: (clip.__setitem__("val", t) or True),
        )

        # 自写防循环
        self.assertTrue(mon.write_text_safely("自写脱敏问句 [[NAME_1]]"))
        self.assertIsNone(mon.poll_once())
        self.assertEqual(events, [])

        # 关闭自动覆写时：阅读区可获明文，剪贴板保持原样，手动复制不触发循环
        clip["val"] = "AI回复：请通知 [[NAME_1]]"
        r_off = mon.poll_once()
        self.assertIsNotNone(r_off)
        assert r_off is not None
        self.assertFalse(r_off["overwritten"])
        self.assertEqual(r_off["restoredText"], "AI回复：请通知 超级机密人名XYZ")
        self.assertEqual(clip["val"], "AI回复：请通知 [[NAME_1]]")
        self.assertTrue(mon.write_text_safely(r_off["restoredText"]))
        self.assertIsNone(mon.poll_once())

        # 开启自动覆写时的防覆盖竞争：A -> B 时放弃覆写，保留 B
        seq = {"n": 0}
        def racy_get():
            seq["n"] += 1
            return "回复A [[NAME_1]]" if seq["n"] == 1 else "用户新复制内容B"

        written = {"val": None}
        mon_race = ClipboardMonitor(
            svc,
            auto_overwrite=True,
            get_text_fn=racy_get,
            set_text_fn=lambda t: (written.__setitem__("val", t) or True),
        )
        r_race = mon_race.poll_once()
        self.assertIsNotNone(r_race)
        assert r_race is not None
        self.assertFalse(r_race["overwritten"])
        self.assertTrue(r_race["abortedByChange"])
        self.assertEqual(r_race["restoredText"], "回复A 超级机密人名XYZ")
        self.assertIsNone(written["val"])

        # 剪贴板追问脱敏与还原不将剪贴板句子写入日志或 state 文件
        svc.mask_text("请分析剪贴板独有明文片段ABC")
        for p in data_dir.rglob("*"):
            if p.is_file() and p.name != "vault.json":
                txt = p.read_text(encoding="utf-8", errors="replace")
                self.assertNotIn("请分析剪贴板独有明文片段ABC", txt)

    @unittest.skipUnless(sys.platform == "win32", "Windows CF_HDROP only")
    def test_6b_windows_cf_hdrop_roundtrip(self) -> None:
        import ctypes
        from ctypes import wintypes

        sample = self.base / "masked_file_1.txt"
        sample.write_text("hello", encoding="utf-8")
        ok, err = copy_files_to_clipboard([sample])
        self.assertTrue(ok, err)

        user32 = ctypes.WinDLL("user32", use_last_error=True)
        shell32 = ctypes.WinDLL("shell32", use_last_error=True)
        user32.OpenClipboard.argtypes = [wintypes.HWND]
        user32.OpenClipboard.restype = wintypes.BOOL
        user32.CloseClipboard.argtypes = []
        user32.CloseClipboard.restype = wintypes.BOOL
        user32.GetClipboardData.argtypes = [wintypes.UINT]
        user32.GetClipboardData.restype = ctypes.c_void_p
        user32.IsClipboardFormatAvailable.argtypes = [wintypes.UINT]
        user32.IsClipboardFormatAvailable.restype = wintypes.BOOL
        shell32.DragQueryFileW.argtypes = [ctypes.c_void_p, wintypes.UINT, wintypes.LPWSTR, wintypes.UINT]
        shell32.DragQueryFileW.restype = wintypes.UINT

        self.assertTrue(user32.IsClipboardFormatAvailable(CF_HDROP))
        self.assertTrue(user32.OpenClipboard(None))
        try:
            hdrop = user32.GetClipboardData(CF_HDROP)
            self.assertTrue(hdrop)
            cnt = shell32.DragQueryFileW(hdrop, 0xFFFFFFFF, None, 0)
            self.assertEqual(cnt, 1)
            ln = shell32.DragQueryFileW(hdrop, 0, None, 0)
            buf = ctypes.create_unicode_buffer(ln + 1)
            shell32.DragQueryFileW(hdrop, 0, buf, ln + 1)
            self.assertEqual(Path(buf.value).resolve(), sample.resolve())
        finally:
            user32.CloseClipboard()

    # ------------------------------------------------------------------
    # 7. 前端 CSP / 零 innerHTML / 外链拦截契约校验
    # ------------------------------------------------------------------
    def test_7_frontend_security_and_external_url_guard(self) -> None:
        html = (ROOT / "desktop" / "ui" / "index.html").read_text(encoding="utf-8")
        self.assertIn("Content-Security-Policy", html)
        self.assertIn("default-src 'none'", html)
        for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "window.parent.postMessage"):
            self.assertNotIn(forbidden, html)
        self.assertIn("pywebviewready", html)
        self.assertIn("openExternalUrl", html)

        with self.assertRaises(ValueError):
            open_external_url("javascript:alert(1)")
        with self.assertRaises(ValueError):
            open_external_url("file:///C:/Windows/System32/drivers/etc/hosts")
        with patch("desktop.main.webbrowser.open", return_value=True) as mock_open:
            self.assertTrue(open_external_url("https://example.com/docs"))
            mock_open.assert_called_once_with("https://example.com/docs")

    # ------------------------------------------------------------------
    # 8. Desktop 数据目录解析顺序
    # ------------------------------------------------------------------
    def test_8_data_dir_resolution_priority(self) -> None:
        explicit = self.base / "explicit_dir"
        self.assertEqual(resolve_desktop_data_dir(explicit), explicit)

        env_dir = self.base / "env_dir"
        with patch.dict(os.environ, {"PII_MASKER_DATA_DIR": str(env_dir)}):
            self.assertEqual(resolve_desktop_data_dir(), env_dir)

        with patch.dict(os.environ, {"PII_MASKER_DATA_DIR": ""}):
            with patch("piimask.session.is_agy_plugin_installed", return_value=True):
                from piimask import session as sess

                with patch.object(sess, "DEFAULT_PLUGIN_DATA", self.base / "plugin_data"):
                    self.assertEqual(resolve_desktop_data_dir(), self.base / "plugin_data")

            with patch("piimask.session.is_agy_plugin_installed", return_value=False):
                from desktop import service as dsk_svc

                with patch.object(dsk_svc, "_default_desktop_data_dir", return_value=self.base / "standalone_data"):
                    self.assertEqual(resolve_desktop_data_dir(), self.base / "standalone_data")

    # ------------------------------------------------------------------
    # 9. Windows 高 DPI 窗口坐标计算（避免双重缩放导致窗口跑到屏幕外）
    # ------------------------------------------------------------------
    def test_9_window_position_high_dpi_scaling(self) -> None:
        from types import SimpleNamespace
        import webview

        cases = [
            # (raw_w, raw_h, reported_scale, dpi_scale, expected)
            (2560, 1440, 1.0, 1.25, (1608, 130)),
            (2560, 1440, 1.0, 1.0, (2120, 226)),
            (1920, 1080, 1.0, 1.5, (None, None)),
            (2048, 1152, 1.25, 1.25, (1608, 130)),
        ]
        for raw_w, raw_h, reported_scale, dpi_scale, expected in cases:
            screen = SimpleNamespace(x=0, y=0, width=raw_w, height=raw_h, scale=reported_scale)
            with (
                patch.object(webview, "screens", [screen]),
                patch("desktop.main.sys.platform", "win32"),
                patch("desktop.main._get_windows_dpi_scale", return_value=dpi_scale),
            ):
                self.assertEqual(_compute_window_position(420, 760), expected)

    # ------------------------------------------------------------------
    # 10. 受管脱敏/还原目录常驻打开（沿用 reveal_file 接口并校验边界）
    # ------------------------------------------------------------------
    def test_10_reveal_managed_directories(self) -> None:
        svc = PrivacyService(data_dir=self.base / "data_dirs")
        bridge = DesktopBridge(svc)

        if svc.masked_dir.exists():
            svc.masked_dir.rmdir()
        if svc.restored_dir.exists():
            svc.restored_dir.rmdir()

        with patch("desktop.main.reveal_local_file") as mock_reveal:
            self.assertEqual(bridge.reveal_file(str(svc.masked_dir)), {"ok": True})
            self.assertEqual(bridge.reveal_file(str(svc.restored_dir)), {"ok": True})
            self.assertTrue(svc.masked_dir.is_dir())
            self.assertTrue(svc.restored_dir.is_dir())
            mock_reveal.assert_any_call(svc.masked_dir.resolve())
            mock_reveal.assert_any_call(svc.restored_dir.resolve())

        outside_file = self.base / "outside.txt"
        outside_file.write_text("x", encoding="utf-8")
        with self.assertRaises(FileNotFoundError):
            bridge.reveal_file(str(self.base))
        with self.assertRaises(ValueError):
            bridge.reveal_file(str(outside_file))

    # ------------------------------------------------------------------
    # 11. pick_files 仅在选定文件后推送开始进度事件，取消不触发
    # ------------------------------------------------------------------
    def test_11_pick_files_pushes_progress_only_after_selection(self) -> None:
        svc = PrivacyService(data_dir=self.base / "data_pick")
        bridge = DesktopBridge(svc)

        class _FakeWindow:
            def __init__(self, selection):
                self._selection = selection

            def create_file_dialog(self, *args, **kwargs):
                return self._selection

        # 取消选择：不推送 mask-start / restore-start
        bridge._set_window(_FakeWindow(None))
        with patch("desktop.main._push_ui_event") as mock_push:
            res = bridge.pick_files("mask")
            self.assertTrue(res["cancelled"])
            mock_push.assert_not_called()

        # 确认选择后：先推送对应 start 事件，再执行 mask_files / restore_files
        sample = self.base / "pick_sample.txt"
        sample.write_text("联系人：张三", encoding="utf-8")
        events_order = []

        def _record_push(win, name, payload):
            events_order.append(("push", name, payload))

        def _record_mask(paths):
            events_order.append(("mask", list(paths)))
            return {"files": [], "errors": [], "maskedFiles": []}

        def _record_restore(paths):
            events_order.append(("restore", list(paths)))
            return {"files": [], "skipped": [], "errors": [], "restoredFiles": []}

        bridge._set_window(_FakeWindow([str(sample)]))
        with (
            patch("desktop.main._push_ui_event", side_effect=_record_push),
            patch.object(bridge, "mask_files", side_effect=_record_mask),
            patch.object(bridge, "restore_files", side_effect=_record_restore),
        ):
            r_mask = bridge.pick_files("mask")
            self.assertFalse(r_mask["cancelled"])
            r_restore = bridge.pick_files("restore")
            self.assertFalse(r_restore["cancelled"])

        self.assertEqual(
            events_order,
            [
                ("push", "mask-start", {"count": 1}),
                ("mask", [str(sample)]),
                ("push", "restore-start", {"count": 1}),
                ("restore", [str(sample)]),
            ],
        )

    # ------------------------------------------------------------------
    # 12. 单条列表记录移除仅更新状态文件，不删除磁盘文件
    # ------------------------------------------------------------------
    def test_12_remove_single_list_item_preserves_disk_file(self) -> None:
        svc = PrivacyService(data_dir=self.base / "data_remove")
        bridge = DesktopBridge(svc)

        f1 = self.base / "one.txt"
        f2 = self.base / "two.txt"
        f1.write_text("联系人：张三", encoding="utf-8")
        f2.write_text("联系人：李四", encoding="utf-8")

        m_res = bridge.mask_files([str(f1), str(f2)])
        masked_items = m_res["maskedFiles"]
        self.assertEqual(len(masked_items), 2)
        target_masked = masked_items[0]["maskedPath"]
        other_masked = masked_items[1]["maskedPath"]

        r_remove_m = bridge.remove_list_item("masked", target_masked)
        self.assertEqual(len(r_remove_m["maskedFiles"]), 1)
        self.assertEqual(r_remove_m["maskedFiles"][0]["maskedPath"], other_masked)
        self.assertTrue(Path(target_masked).is_file())
        self.assertEqual(len(bridge.get_state()["maskedFiles"]), 1)

        r_res = bridge.restore_files([target_masked, other_masked])
        restored_items = r_res["restoredFiles"]
        self.assertEqual(len(restored_items), 2)
        target_restored = restored_items[0]["restoredPath"]
        other_restored = restored_items[1]["restoredPath"]

        r_remove_r = bridge.remove_list_item("restored", target_restored)
        self.assertEqual(len(r_remove_r["restoredFiles"]), 1)
        self.assertEqual(r_remove_r["restoredFiles"][0]["restoredPath"], other_restored)
        self.assertTrue(Path(target_restored).is_file())
        self.assertEqual(len(bridge.get_state()["restoredFiles"]), 1)

        with self.assertRaises(ValueError):
            bridge.remove_list_item("invalid", target_masked)


if __name__ == "__main__":
    unittest.main()
