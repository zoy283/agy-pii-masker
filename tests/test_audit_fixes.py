"""验收审查缺陷闭环与回归测试（P0-6 / P1-2 / P2-1 / P2-2 / scripts）。"""

from __future__ import annotations

import base64
import json
import os
import struct
import sys
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from docx import Document
from docx.oxml import parse_xml
from docx.oxml.ns import nsdecls, qn
from openpyxl import Workbook, load_workbook
from openpyxl.comments import Comment
from openpyxl.workbook.defined_name import DefinedName

from agy_plugin import mcp_server, post_invoc
from desktop.service import PrivacyService
from piimask import office_bridge, segmenter
from piimask.cli import cmd_restore
from piimask.engine import Masker
from piimask.handlers import FileResult, extract_all_text, process
from piimask.ner import NERDetector
from piimask.restore_service import file_needs_restore, restore_file_guarded, restore_file_to_dir
from piimask.service import apply_ner_review, mask_managed_file
from piimask.vault import Vault


def _build_minimal_ole2(streams: dict[str, bytes]) -> bytes:
    """构造最小合规 OLE2 复合文档（支持 MiniFAT 小流与常规 FAT 大流）。"""
    sec_size = 512
    mini_sec_size = 64
    mini_cutoff = 4096
    ENDOFCHAIN = 0xFFFFFFFE
    FREESECT = 0xFFFFFFFF
    FATSECT = 0xFFFFFFFD

    fat = [FREESECT] * 128
    # Sector 0: FAT, Sector 1: Dir, Sector 2: MiniFAT
    fat[0] = FATSECT
    fat[1] = ENDOFCHAIN
    fat[2] = ENDOFCHAIN

    minifat = [FREESECT] * 128
    mini_buf = bytearray()
    next_mini = 0

    next_sec = 3
    large_sectors: list[bytes] = []
    dir_specs: list[tuple[str, int, int, int]] = []

    def _alloc_fat_chain(payload: bytes) -> int:
        nonlocal next_sec
        if not payload:
            return ENDOFCHAIN
        start = next_sec
        chunks = [payload[i : i + sec_size].ljust(sec_size, b"\x00") for i in range(0, len(payload), sec_size)]
        for idx, ch in enumerate(chunks):
            sid = next_sec
            next_sec += 1
            large_sectors.append(ch)
            fat[sid] = (sid + 1) if idx + 1 < len(chunks) else ENDOFCHAIN
        return start

    for name, payload in streams.items():
        if len(payload) < mini_cutoff:
            start_m = next_mini if payload else ENDOFCHAIN
            n_m = (len(payload) + mini_sec_size - 1) // mini_sec_size
            for i in range(n_m):
                chunk = payload[i * mini_sec_size : (i + 1) * mini_sec_size].ljust(mini_sec_size, b"\x00")
                mini_buf.extend(chunk)
                mid = next_mini
                next_mini += 1
                minifat[mid] = (mid + 1) if i + 1 < n_m else ENDOFCHAIN
            dir_specs.append((name, 2, start_m, len(payload)))
        else:
            start_s = _alloc_fat_chain(payload)
            dir_specs.append((name, 2, start_s, len(payload)))

    root_start = _alloc_fat_chain(bytes(mini_buf)) if mini_buf else ENDOFCHAIN
    dir_specs.insert(0, ("Root Entry", 5, root_start, len(mini_buf)))

    def _pack_dir_entry(name: str, obj_type: int, start_sec: int, size: int) -> bytes:
        raw = bytearray(128)
        name_u16 = (name + "\x00").encode("utf-16-le")[:64]
        raw[: len(name_u16)] = name_u16
        struct.pack_into("<H", raw, 64, len(name_u16))
        raw[66] = obj_type
        raw[67] = 1  # black node
        struct.pack_into("<III", raw, 68, FREESECT, FREESECT, FREESECT)
        struct.pack_into("<II", raw, 116, start_sec, size)
        return bytes(raw)

    dir_bytes = bytearray()
    for name, otype, ssec, slen in dir_specs[:4]:
        dir_bytes.extend(_pack_dir_entry(name, otype, ssec, slen))
    while len(dir_bytes) < sec_size:
        dir_bytes.extend(b"\x00" * 128)

    hdr = bytearray(sec_size)
    hdr[0:8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    struct.pack_into("<HH", hdr, 24, 0x003E, 0x0003)  # v3
    struct.pack_into("<H", hdr, 28, 0xFFFE)  # little-endian
    struct.pack_into("<HH", hdr, 30, 9, 6)  # 512 / 64
    struct.pack_into("<I", hdr, 44, 1)  # 1 FAT sector
    struct.pack_into("<I", hdr, 48, 1)  # first dir sector = 1
    struct.pack_into("<I", hdr, 56, mini_cutoff)
    struct.pack_into("<II", hdr, 60, 2, 1)  # first minifat sector = 2, count = 1
    struct.pack_into("<II", hdr, 68, ENDOFCHAIN, 0)  # no extra DIFAT
    difat = [0] + [FREESECT] * 108
    struct.pack_into("<109I", hdr, 76, *difat)

    fat_sec = struct.pack("<128I", *fat)
    minifat_sec = struct.pack("<128I", *minifat)
    return bytes(hdr) + fat_sec + bytes(dir_bytes) + minifat_sec + b"".join(large_sectors)


class TestAuditFixes(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    # ------------------------------------------------------------------
    # 1. P0-6 端到端闭环：普通命名、正文仅含混淆文件名的还原不跳过不删档
    # ------------------------------------------------------------------
    def test_p0_6_filename_only_e2e_restore_mcp_and_desktop_service(self) -> None:
        data_dir = self.base / "data"
        data_dir.mkdir(parents=True)
        vault = Vault()
        vault.register_file(r"D:\Secret\内部采购合同_2026.docx")
        vp = data_dir / "vault.json"
        vault.save(str(vp))

        # 仅含混淆文件名、不含任何 [[TYPE_N]] 的普通命名 Word 与文本文件
        plain_doc = self.base / "summary_notes.docx"
        d = Document()
        d.add_paragraph("经核对，请查阅附件 masked_file_1.docx 中的第 3 条。")
        d.save(str(plain_doc))

        # Unregistered filename must still return False
        unreg_txt = self.base / "unrelated.txt"
        unreg_txt.write_text("请查阅未注册文件名 file_99.docx。\n", encoding="utf-8")

        loaded_vault = Vault.load_locked(vp)
        self.assertFalse(file_needs_restore(plain_doc, loaded_vault, include_body_filenames=False))
        self.assertTrue(file_needs_restore(plain_doc, loaded_vault, include_body_filenames=True))
        self.assertFalse(file_needs_restore(unreg_txt, loaded_vault, include_body_filenames=True))

        # PrivacyService.restore_files 不得跳过或误删
        svc = PrivacyService(data_dir=data_dir)
        svc_res = svc.restore_files([plain_doc])
        self.assertEqual(len(svc_res["files"]), 1)
        self.assertGreaterEqual(svc_res["files"][0]["restoredCount"], 1)
        out_svc = Path(svc_res["files"][0]["restoredPath"])
        self.assertTrue(out_svc.is_file())
        self.assertIn("内部采购合同_2026.docx", extract_all_text(str(out_svc)))

        # MCP app_restore_upload 端到端同样不跳过不删档
        note_bytes = "审阅结论已引用 masked_file_1.docx。\n".encode("utf-8")
        with patch.dict(os.environ, {"PII_MASKER_DATA_DIR": str(data_dir)}):
            mcp_res = mcp_server._handle_tool_call(
                "app_restore_upload",
                {
                    "filename": "review_memo.txt",
                    "content_base64": base64.b64encode(note_bytes).decode("ascii"),
                },
            )
        self.assertFalse(mcp_res["isError"])
        sc = mcp_res["structuredContent"]
        self.assertFalse(sc["skipped"])
        self.assertGreaterEqual(sc["restoredCount"], 1)
        out_mcp = Path(sc["restoredPath"])
        self.assertTrue(out_mcp.is_file())
        self.assertIn("内部采购合同_2026.docx", out_mcp.read_text(encoding="utf-8"))

    # ------------------------------------------------------------------
    # 2. P1-2: Office 次生提取、XLSX 跨表公式重写、安全截断、DOCX xml:space、白名单/CSV 补全
    # ------------------------------------------------------------------
    def test_p1_2_xlsx_cross_sheet_formula_truncation_extract_and_whitelist(self) -> None:
        src = self.base / "cross_sheet.xlsx"
        masked = self.base / "cross_sheet_masked.xlsx"
        restored = self.base / "cross_sheet_restored.xlsx"

        wb = Workbook()
        ws1 = wb.active
        ws1.title = "星辰科技有限公司汇总"
        ws1["A1"] = "单位名称"
        ws1["B1"] = "姓名"
        ws1["A2"] = "白名单示例单位"
        ws1["B2"] = "赵六"
        ws1["A3"] = "普通文本"
        ws1["A3"].comment = Comment("批注联系13911112222", "李四")
        ws1.oddHeader.center.text = "页眉：杭州远航科技有限公司"

        ws2 = wb.create_sheet("指标引用表")
        ws2["B1"] = "=星辰科技有限公司汇总!A2"
        ws2["B2"] = '="星辰科技有限公司汇总!A2"'
        wb.defined_names.add(DefinedName("TargetCell", attr_text="星辰科技有限公司汇总!$A$2"))
        wb.save(str(src))
        wb.close()

        vault = Vault()
        masker = Masker(vault, use_ner=False, audit_ner=False, whitelist={"白名单示例单位"})
        res_m = FileResult(str(src), str(masked), "xlsx", "mask")
        process(str(src), str(masked), masker, "mask", res_m)

        # 白名单在纯整列规则中被记录
        self.assertIn("白名单示例单位", {v for _, v in res_m.whitelisted})

        mwb = load_workbook(str(masked))
        masked_title = mwb.worksheets[0].title
        self.assertIn("【ORG_", masked_title)
        self.assertNotIn("星辰科技有限公司", masked_title)

        # 跨表公式同步改写为新表名（且引号字面量未被误改作表引用）
        f1 = str(mwb["指标引用表"]["B1"].value)
        self.assertNotIn("星辰科技有限公司汇总", f1)
        self.assertEqual(f1, f"='{masked_title}'!A2")
        self.assertEqual(mwb["指标引用表"]["B2"].value, '="星辰科技有限公司汇总!A2"')
        dn_attr = mwb.defined_names["TargetCell"].attr_text
        self.assertIn(masked_title, dn_attr)
        self.assertNotIn("星辰科技有限公司", dn_attr)
        mwb.close()

        # extract_all_text 完整提取表名、批注、页眉，支撑 file_needs_restore 判定
        extracted = extract_all_text(str(masked))
        self.assertIn(masked_title, extracted)
        self.assertIn("[[PHONE_", extracted)
        self.assertNotIn("13911112222", extracted)
        self.assertIn("[[ORG_", extracted)
        self.assertNotIn("杭州远航科技有限公司", extracted)

        # 构造仅批注含占位符的最小工作簿，确认 file_needs_restore 返回 True
        comment_only = self.base / "comment_only.xlsx"
        cwb = Workbook()
        cws = cwb.active
        cws["A1"] = "无占位符单元格"
        cws["A1"].comment = Comment(f"仅批注：{vault.get_or_create('NAME', '王五')}", "admin")
        cwb.save(str(comment_only))
        cwb.close()
        self.assertTrue(file_needs_restore(comment_only, vault))

        # 还原工作表名与跨表公式
        res_r = FileResult(str(masked), str(restored), "xlsx", "restore")
        process(str(masked), str(restored), masker, "restore", res_r)
        rwb = load_workbook(str(restored))
        self.assertEqual(rwb.worksheets[0].title, "星辰科技有限公司汇总")
        self.assertEqual(rwb["指标引用表"]["B1"].value, "=星辰科技有限公司汇总!A2")
        rwb.close()

        # >31 字符超长表名不截断全角占位符
        from piimask.handlers.xlsx_handler import _safe_xlsx_sheet_title

        long_masked = "前缀超长描述一二三四五六七八九十甲乙丙丁戊己_" + "【ORG_12】" + "_尾注"
        truncated = _safe_xlsx_sheet_title(long_masked, set(), "原表")
        self.assertLessEqual(len(truncated), 31)
        self.assertIn("【ORG_12】", truncated)

    def test_p1_2_docx_extract_secondary_and_xml_space_preserve(self) -> None:
        src = self.base / "sec_docx.docx"
        masked = self.base / "sec_docx_masked.docx"

        doc = Document()
        p = doc.add_paragraph()
        txbx_xml = (
            f'<w:drawing {nsdecls("w", "wp", "a", "pic")} '
            f'xmlns:wps="http://schemas.microsoft.com/office/word/2010/wordprocessingShape">'
            f'<wp:inline><a:graphic><a:graphicData><wps:wsp><wps:txbx>'
            f'<w:txbxContent><w:p>'
            f'<w:r><w:t> 联系人：张三，手机13812345678 </w:t></w:r>'
            f'</w:p></w:txbxContent>'
            f'</wps:txbx></wps:wsp></a:graphicData></a:graphic></wp:inline></w:drawing>'
        )
        p._p.append(parse_xml(txbx_xml))
        doc.save(str(src))

        vault = Vault()
        masker = Masker(vault, use_ner=False, audit_ner=False)
        process(str(src), str(masked), masker, "mask", FileResult(str(src), str(masked), "docx", "mask"))

        extracted = extract_all_text(str(masked))
        self.assertIn("[[NAME_", extracted)
        self.assertIn("[[PHONE_", extracted)
        self.assertTrue(file_needs_restore(masked, vault))

        xml_space_attr = "{http://www.w3.org/XML/1998/namespace}space"
        mdoc = Document(str(masked))
        tx_nodes = [nd for nd in mdoc.element.iter(qn("w:t")) if nd.text and "[[PHONE_" in nd.text]
        self.assertTrue(tx_nodes)
        self.assertEqual(tx_nodes[0].get(xml_space_attr), "preserve")

    def test_p1_2_csv_header_calls_finalize_ner_alerts(self) -> None:
        src = self.base / "tbl.csv"
        dst = self.base / "tbl_masked.csv"
        src.write_text("姓名,备注\n张三,普通备注\n", encoding="utf-8")
        masker = Masker(Vault(), use_ner=False, audit_ner=False)
        res = FileResult(str(src), str(dst), "csv", "mask")
        with patch("piimask.handlers.csv_handler._finalize_ner_alerts") as mock_fin:
            process(str(src), str(dst), masker, "mask", res)
        mock_fin.assert_called_once_with(res, masker)

    # ------------------------------------------------------------------
    # 3. P1-2: 加密 OLE2 旧版 Office 毫秒级预检快速失败
    # ------------------------------------------------------------------
    def test_p1_2_encrypted_ole_fast_fail(self) -> None:
        # 3a. 含 EncryptionInfo 的通用加密文档
        enc_doc = self.base / "encrypted.doc"
        enc_doc.write_bytes(_build_minimal_ole2({"EncryptionInfo": b"\x04\x00\x04\x00", "EncryptedPackage": b"cipher"}))
        self.assertTrue(office_bridge._is_encrypted_ole_office(enc_doc, ".doc"))

        # 3b. PowerPoint Current User 加密头标记 (headerToken = 0xF3D1C4DF)
        cu_enc = bytearray(32)
        struct.pack_into("<HHI", cu_enc, 0, 0x0000, 0x0FF6, 20)
        struct.pack_into("<II", cu_enc, 8, 20, 0xF3D1C4DF)
        enc_ppt = self.base / "locked.ppt"
        enc_ppt.write_bytes(_build_minimal_ole2({"Current User": bytes(cu_enc)}))
        self.assertTrue(office_bridge._is_encrypted_ole_office(enc_ppt, ".ppt"))

        with (
            patch.object(office_bridge, "_try_windows_com") as spy_com,
            patch.object(office_bridge, "_try_libreoffice") as spy_lo,
        ):
            with self.assertRaises(RuntimeError) as ctx:
                office_bridge.convert_legacy_office(enc_ppt, self.base / "out")
            self.assertIn("已加密", str(ctx.exception))
            spy_com.assert_not_called()
            spy_lo.assert_not_called()

        # 3c. 未加密 PowerPoint Current User (headerToken = 0xE391C05F) 返回 False
        cu_plain = bytearray(32)
        struct.pack_into("<HHI", cu_plain, 0, 0x0000, 0x0FF6, 20)
        struct.pack_into("<II", cu_plain, 8, 20, 0xE391C05F)
        plain_ppt = self.base / "plain.ppt"
        plain_ppt.write_bytes(_build_minimal_ole2({"Current User": bytes(cu_plain)}))
        self.assertFalse(office_bridge._is_encrypted_ole_office(plain_ppt, ".ppt"))

        # 3d. Word FIB fEncrypted (0x0100) 与 Excel BIFF FILEPASS (0x002F) 检测及未加密对照组
        wd_enc = bytearray(32)
        struct.pack_into("<H", wd_enc, 0, 0xA5EC)
        struct.pack_into("<H", wd_enc, 10, 0x0100)
        enc_word = self.base / "locked_fib.doc"
        enc_word.write_bytes(_build_minimal_ole2({"WordDocument": bytes(wd_enc)}))
        self.assertTrue(office_bridge._is_encrypted_ole_office(enc_word, ".doc"))

        wd_plain = bytearray(32)
        struct.pack_into("<H", wd_plain, 0, 0xA5EC)
        struct.pack_into("<H", wd_plain, 10, 0x0000)
        plain_word = self.base / "plain_fib.doc"
        plain_word.write_bytes(_build_minimal_ole2({"WordDocument": bytes(wd_plain)}))
        self.assertFalse(office_bridge._is_encrypted_ole_office(plain_word, ".doc"))

        xls_enc = struct.pack("<HH", 0x0809, 4) + b"\x00\x06\x05\x00" + struct.pack("<HH", 0x002F, 4) + b"\x01\x00\x00\x00"
        enc_xls = self.base / "locked_biff.xls"
        enc_xls.write_bytes(_build_minimal_ole2({"Workbook": xls_enc}))
        self.assertTrue(office_bridge._is_encrypted_ole_office(enc_xls, ".xls"))

        xls_plain = struct.pack("<HH", 0x0809, 4) + b"\x00\x06\x05\x00" + struct.pack("<HH", 0x000A, 0)
        plain_xls = self.base / "plain_biff.xls"
        plain_xls.write_bytes(_build_minimal_ole2({"Workbook": xls_plain}))
        self.assertFalse(office_bridge._is_encrypted_ole_office(plain_xls, ".xls"))

    # ------------------------------------------------------------------
    # 4. P2-2: 纯对话/剪贴板/CLI/文件名映射续期 + MCP/Desktop 内存缓存清空
    # ------------------------------------------------------------------
    def test_p2_2_chat_clipboard_filename_renewal_and_persistent_cache_clearing(self) -> None:
        data_dir = self.base / "p2_data"
        data_dir.mkdir(parents=True)
        old_ts = (datetime.now() - timedelta(days=60)).isoformat(timespec="seconds")

        v = Vault()
        tok_chat = v.get_or_create("NAME", "对话活跃张三")
        tok_clip = v.get_or_create("NAME", "剪贴板活跃李四")
        tok_cold = v.get_or_create("NAME", "长期沉睡王五")
        mfile_hot = v.register_file("热点密件.docx")
        mfile_cold = v.register_file("沉睡密件.docx")
        for e in v.entries:
            e["last_used"] = old_ts
        for meta in v.files.values():
            meta["last_used"] = old_ts
        vp = data_dir / "vault.json"
        v.save(str(vp))

        # 4a. PostInvocation 纯问答还原触发 tok_chat 与 mfile_hot 续期
        transcript = self.base / "transcript.jsonl"
        transcript.write_text(
            json.dumps({"type": "USER_INPUT", "step_index": 1, "content": "q"}) + "\n"
            + json.dumps(
                {
                    "type": "PLANNER_RESPONSE",
                    "step_index": 2,
                    "content": f"分析 {tok_chat} 与 {mfile_hot}。",
                },
                ensure_ascii=False,
            )
            + "\n",
            encoding="utf-8",
        )
        with patch.dict(os.environ, {"PII_MASKER_DATA_DIR": str(data_dir)}):
            post_invoc.process_hook_payload(
                {
                    "conversationId": "conv-renew",
                    "transcriptPath": str(transcript),
                    "workspacePaths": [str(self.base)],
                    "cwd": str(self.base),
                }
            )

        # 4b. Desktop PrivacyService.restore_text 触发 tok_clip 续期
        svc = PrivacyService(data_dir=data_dir)
        r_clip = svc.restore_text(f"负责人：{tok_clip}")
        self.assertEqual(r_clip["restoredText"], "负责人：剪贴板活跃李四")

        reloaded = Vault.load_locked(vp)
        rm_e, rm_f = reloaded.prune_stale(max_age_days=30)
        self.assertEqual(rm_e, 1)
        self.assertEqual(rm_f, 1)
        self.assertEqual(reloaded.value_of(tok_chat), "对话活跃张三")
        self.assertEqual(reloaded.value_of(tok_clip), "剪贴板活跃李四")
        self.assertIsNone(reloaded.value_of(tok_cold))
        self.assertIn(mfile_hot, reloaded.files)
        self.assertNotIn(mfile_cold, reloaded.files)

        # 4c. CLI cmd_restore 也应续期磁盘 vault
        cli_vp = self.base / "cli_vault.json"
        v_cli = Vault()
        tok_cli = v_cli.get_or_create("NAME", "命令行活跃赵六")
        v_cli.entries[0]["last_used"] = old_ts
        v_cli.save(str(cli_vp))
        cli_in = self.base / "cli_masked.txt"
        cli_in.write_text(f"姓名：{tok_cli}", encoding="utf-8")
        cli_out = self.base / "cli_restored"
        ns = type("Args", (), {
            "paths": [str(cli_in)],
            "output": str(cli_out),
            "vault": str(cli_vp),
            "all": False,
        })()
        rc = cmd_restore(ns)
        self.assertEqual(rc, 0)
        re_cli = Vault.load_locked(cli_vp)
        self.assertEqual(re_cli.prune_stale(max_age_days=30)[0], 0)

        # 4d. PrivacyService.mask_text 与 MCP _handle_mask_upload 结束后清空明文缓存
        segmenter.tokenize_with_offsets("张三与杭州星辰科技有限公司的敏感片段")
        self.assertGreater(segmenter.tokenize_with_offsets.cache_info().currsize, 0)
        svc.mask_text("联系李四，电话13800138000")
        self.assertEqual(segmenter.tokenize_with_offsets.cache_info().currsize, 0)
        self.assertEqual(NERDetector._infer_chunk_cached.cache_info().currsize, 0)

        segmenter.tokenize_with_offsets("另一段待清理缓存文本")
        self.assertGreater(segmenter.tokenize_with_offsets.cache_info().currsize, 0)
        with patch.dict(os.environ, {"PII_MASKER_DATA_DIR": str(data_dir)}):
            mcp_server._handle_tool_call(
                "app_mask_upload",
                {
                    "filename": "cache_test.txt",
                    "content_base64": base64.b64encode("王五 13900001111".encode("utf-8")).decode("ascii"),
                },
            )
        self.assertEqual(segmenter.tokenize_with_offsets.cache_info().currsize, 0)
        self.assertEqual(NERDetector._infer_chunk_cached.cache_info().currsize, 0)

    # ------------------------------------------------------------------
    # 5. P2-1 部署与安装脚本清理旧 handlers.py / rules.py
    # ------------------------------------------------------------------
    def test_p2_1_deploy_scripts_clean_obsolete_monoliths(self) -> None:
        sync_ps = (ROOT / "scripts" / "sync_plugin.ps1").read_text(encoding="utf-8")
        inst_ps = (ROOT / "scripts" / "install.ps1").read_text(encoding="utf-8")
        inst_sh = (ROOT / "install.sh").read_text(encoding="utf-8")
        deploy_py = (ROOT / "scripts" / "deploy_plugin.py").read_text(encoding="utf-8")

        for content in (sync_ps, inst_ps, inst_sh):
            self.assertIn("deploy_plugin.py", content)
        for obs in (
            "piimask/handlers.py",
            "piimask/rules.py",
            "piimask/mcp_server.py",
            "piimask/whitelist.py",
            "piimask/blacklist.py",
        ):
            self.assertIn(obs, deploy_py)

    # ------------------------------------------------------------------
    # 6. 精准服务层收敛：mask_managed_file / apply_ner_review / restore_file_guarded
    # ------------------------------------------------------------------
    def test_service_layer_convergence_use_cases(self) -> None:
        from piimask.wordlist import load_whitelist, save_blacklist, save_whitelist

        data_dir = self.base / "conv_data"
        masked_dir = data_dir / "masked"
        restored_dir = data_dir / "restored"
        vault_path = data_dir / "vault.json"
        wl_path = data_dir / "whitelist.json"
        bl_path = data_dir / "blacklist.json"
        masked_dir.mkdir(parents=True)

        save_whitelist(["白名单熟词有限公司"], wl_path)
        save_blacklist(["项目代号Alpha"], bl_path)

        src = self.base / "contract.txt"
        src.write_text(
            "甲方：白名单熟词有限公司；联系人：张三，手机13812345678；代号：项目代号Alpha。\n",
            encoding="utf-8",
        )

        # 6a. mask_managed_file 统一执行白名单/黑名单/脱敏 + 缓存清理
        segmenter.tokenize_with_offsets("预热分词缓存的测试文本")
        self.assertGreater(segmenter.tokenize_with_offsets.cache_info().currsize, 0)
        item = mask_managed_file(
            src,
            vault_path=vault_path,
            masked_dir=masked_dir,
            whitelist_path=wl_path,
            blacklist_path=bl_path,
        )
        self.assertEqual(segmenter.tokenize_with_offsets.cache_info().currsize, 0)
        self.assertEqual(NERDetector._infer_chunk_cached.cache_info().currsize, 0)
        masked_file = Path(item["maskedPath"])
        self.assertTrue(masked_file.is_file())
        masked_txt = masked_file.read_text(encoding="utf-8")
        self.assertIn("白名单熟词有限公司", masked_txt)
        self.assertIn("[[CUSTOM_1]]", masked_txt)
        self.assertIn("[[NAME_1]]", masked_txt)
        self.assertIn("[[PHONE_1]]", masked_txt)
        self.assertIn("白名单熟词有限公司", item["whitelisted"])

        # 追加一段含可二次补脱敏实体的文本，模拟 NER 复核（覆盖 Desktop actions 与 MCP kwargs 两种形态）
        masked_file.write_text(
            masked_txt + "补充单位：杭州新锐科技有限公司；放行词：参考公司；忽略词：备忘实体。\n",
            encoding="utf-8",
        )
        item["nerAlerts"] = [
            {"type": "ORG", "label": "单位", "value": "杭州新锐科技有限公司"},
            {"type": "ORG", "label": "单位", "value": "参考公司"},
            {"type": "ORG", "label": "单位", "value": "备忘实体"},
            {"type": "ORG", "label": "单位", "value": "遗留实体"},
        ]
        item["pendingReview"] = True

        # Desktop actions dict 形态
        updated_dsk = apply_ner_review(
            item,
            masked_dir=masked_dir,
            vault_path=vault_path,
            whitelist_path=wl_path,
            actions={
                "ignore": [{"type": "ORG", "value": "备忘实体"}],
                "whitelist": ["参考公司"],
                "mask": [{"type": "ORG", "value": "杭州新锐科技有限公司"}],
            },
        )
        self.assertGreater(updated_dsk["maskedCount"], item["maskedCount"])
        self.assertIn("参考公司", updated_dsk["whitelisted"])
        self.assertIn("参考公司", load_whitelist(wl_path))
        self.assertEqual([a["value"] for a in updated_dsk["nerAlerts"]], ["遗留实体"])
        self.assertTrue(updated_dsk["pendingReview"])
        self.assertNotIn("杭州新锐科技有限公司", masked_file.read_text(encoding="utf-8"))

        # MCP kwargs 形态（confirm_all=True）
        masked_file.write_text(
            masked_file.read_text(encoding="utf-8") + "另一主体：杭州清零科技有限公司。\n",
            encoding="utf-8",
        )
        updated_mcp = apply_ner_review(
            updated_dsk,
            masked_dir=masked_dir,
            vault_path=vault_path,
            whitelist_path=wl_path,
            mask_values=[{"type": "ORG", "value": "杭州清零科技有限公司"}],
            confirm_all=True,
        )
        self.assertEqual(updated_mcp["nerAlerts"], [])
        self.assertFalse(updated_mcp["pendingReview"])
        self.assertNotIn("杭州清零科技有限公司", masked_file.read_text(encoding="utf-8"))

        # 6c. restore_file_guarded：跳过无命中文件 + 0命中新建清理/已有保留 + 正常还原
        vault = Vault.load_locked(vault_path)
        clean_src = self.base / "clean_doc.txt"
        clean_src.write_text("无任何占位符或混淆名。\n", encoding="utf-8")
        skip_res = restore_file_guarded(clean_src, vault, restored_dir, vault_path=vault_path)
        self.assertTrue(skip_res["skipped"])
        self.assertFalse(restored_dir.exists())

        # 验证 0 处有效还原时清理新建空文件，但保留已存在文件
        restored_dir.mkdir(parents=True)
        existing_out = restored_dir / "existing_keep_已还原.txt"
        existing_out.write_text("已有历史文件不得误删", encoding="utf-8")
        phantom_new = restored_dir / "new_zero_已还原.txt"

        with (
            patch("piimask.restore_service.file_needs_restore", return_value=True),
            patch(
                "piimask.restore_service.restore_file_to_dir",
                side_effect=lambda *a, **kw: (
                    phantom_new.write_text("zero", encoding="utf-8"),
                    {
                        "restoredPath": str(phantom_new),
                        "restoredCount": 0,
                        "filenameRestored": False,
                        "missingCount": 0,
                        "missingTokens": [],
                    },
                )[1],
            ),
        ):
            zero_res = restore_file_guarded(clean_src, vault, restored_dir)
        self.assertTrue(zero_res["skipped"])
        self.assertFalse(phantom_new.exists())

        with (
            patch("piimask.restore_service.file_needs_restore", return_value=True),
            patch(
                "piimask.restore_service.restore_file_to_dir",
                return_value={
                    "restoredPath": str(existing_out),
                    "restoredCount": 0,
                    "filenameRestored": False,
                    "missingCount": 0,
                    "missingTokens": [],
                },
            ),
        ):
            zero_existing = restore_file_guarded(clean_src, vault, restored_dir)
        self.assertTrue(zero_existing["skipped"])
        self.assertTrue(existing_out.is_file())

        ok_res = restore_file_guarded(masked_file, vault, restored_dir, vault_path=vault_path)
        self.assertFalse(ok_res["skipped"])
        self.assertGreaterEqual(ok_res["restoredCount"], 4)
        self.assertIn("杭州新锐科技有限公司", Path(ok_res["restoredPath"]).read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
