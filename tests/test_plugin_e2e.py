"""PII-Masker MCP 重构版端到端集成测试（Stage 4）。

覆盖 5 类核心场景：
1. 扁平白名单增删 + 脱敏放行；
2. Vault / restore_service 精确名与派生文件名还原 + restoredCount 非 0；
3. MCP Server stdio 子进程全链路（隔离临时 PII_MASKER_DATA_DIR & PII_MASKER_WHITELIST_PATH）；
4. PostInvocation 对话对照还原（明文([[TYPE_N]])、原文件名(doc_1.docx)、systemMessage == ""、幂等、中间 tool_calls、无命中、transcript_full 优先）；
5. PostInvocation 文件旁路还原（双层引号 write_file、中文/空格 file:/// 链接重定向且不被 annotate 破坏、工作区原件只读不改、restored/ 纯明文、masked/ 排除）。
"""

from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from piimask.engine import Masker
from piimask.restore_service import (
    file_needs_restore,
    resolve_restored_filename,
    restore_file_to_dir,
)
from piimask.vault import Vault
from piimask.wordlist import (
    add_whitelist_word as add_word,
    load_whitelist,
    remove_whitelist_word as remove_word,
)


def _extract_md_links(md_text: str) -> list[tuple[str, str]]:
    """提取 Markdown 中的 [label](url)（支持 label 内嵌 [[TYPE_N]]）。"""
    links: list[tuple[str, str]] = []
    n = len(md_text)
    i = 0
    while i < n:
        if md_text[i] != "[":
            i += 1
            continue
        depth, j, close_b = 0, i, -1
        while j < n:
            if md_text[j] == "[":
                depth += 1
            elif md_text[j] == "]":
                depth -= 1
                if depth == 0:
                    close_b = j
                    break
            j += 1
        if close_b == -1 or close_b + 1 >= n or md_text[close_b + 1] != "(":
            i += 1
            continue
        k, p_depth, close_p = close_b + 2, 0, -1
        while k < n and md_text[k] != "\n":
            if md_text[k] == "(":
                p_depth += 1
            elif md_text[k] == ")":
                if p_depth == 0:
                    close_p = k
                    break
                p_depth -= 1
            k += 1
        if close_p == -1:
            i += 1
            continue
        links.append((md_text[i + 1 : close_b], md_text[close_b + 2 : close_p]))
        i = close_p + 1
    return links


class TestPluginE2E(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.base = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def _run_post_hook(self, payload: dict, data_dir: Path) -> dict:
        env = dict(os.environ)
        env["PII_MASKER_DATA_DIR"] = str(data_dir)
        env["PLUGIN_DATA"] = str(data_dir)
        env["PYTHONUTF8"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"
        proc = subprocess.run(
            [sys.executable, str(ROOT / "agy_plugin" / "post_invoc.py")],
            input=json.dumps(payload, ensure_ascii=False),
            capture_output=True,
            text=True,
            encoding="utf-8",
            env=env,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, f"Hook failed: {proc.stderr}")
        return json.loads(proc.stdout)

    # ------------------------------------------------------------------
    # 测试 1：扁平白名单增删 + 脱敏放行
    # ------------------------------------------------------------------
    def test_1_flat_whitelist_crud_and_bypass(self):
        wl_path = self.base / "whitelist.json"
        self.assertTrue(add_word("管理组", wl_path))
        self.assertTrue(add_word("星辰外设门市部", wl_path))
        self.assertFalse(add_word("管理组", wl_path))

        raw_json = json.loads(wl_path.read_text(encoding="utf-8"))
        self.assertIsInstance(raw_json, list)
        self.assertEqual(set(raw_json), {"管理组", "星辰外设门市部"})

        words = load_whitelist(wl_path)
        vault = Vault()
        masker = Masker(vault, use_ner=False, whitelist=words)
        text = "联系人：张三，手机号 13800138000，由星辰外设门市部负责送达通知书。"
        res = masker.mask_text(text)

        self.assertIn("[[NAME_1]]", res.text)
        self.assertIn("[[PHONE_1]]", res.text)
        self.assertNotIn("张三", res.text)
        self.assertNotIn("13800138000", res.text)
        self.assertIn("星辰外设门市部", res.text)
        self.assertIn("星辰外设门市部", [v for _, v in masker.whitelisted_hits])

        self.assertTrue(remove_word("管理组", wl_path))
        self.assertFalse(remove_word("不存在词条", wl_path))
        self.assertEqual(load_whitelist(wl_path), {"星辰外设门市部"})

    # ------------------------------------------------------------------
    # 测试 2：Vault / restore_service 默认 masked_file_N.ext、历史 file_N / doc_N 与纯数字 N 兼容 + 编号列表防误伤 + restoredCount > 0
    # ------------------------------------------------------------------
    def test_2_vault_and_restore_service(self):
        vault = Vault()
        m1 = vault.register_file(r"D:\Secret\张三_合同.docx")
        m2 = vault.register_file(r"D:\Secret\李四_扫描件.pdf")
        m10 = vault.register_file(r"D:\Secret\十号协议.docx", masked_name="masked_file_10.docx")
        m_legacy_file = vault.register_file(r"D:\Secret\旧版文件.docx", masked_name="file_4.docx")
        m_legacy_doc = vault.register_file(r"D:\Secret\历史协议.docx", masked_name="doc_3.docx")
        m_legacy_num = vault.register_file(r"D:\Secret\数字旧件.docx", masked_name="1.docx")
        self.assertEqual(m1, "masked_file_1.docx")
        self.assertEqual(m2, "masked_file_2.txt")
        self.assertEqual(m10, "masked_file_10.docx")
        self.assertEqual(m_legacy_file, "file_4.docx")
        self.assertEqual(m_legacy_doc, "doc_3.docx")
        self.assertEqual(m_legacy_num, "1.docx")

        t_name = vault.get_or_create("NAME", "张三")
        t_phone = vault.get_or_create("PHONE", "13800138000")

        # masked_file_N 精确名/派生名 + 防 masked_file_1 误伤 masked_file_10 + 历史 file_N / doc_N 与纯数字 N 兼容 + 编号列表防误伤
        sample = (
            "查看 masked_file_1.docx、masked_file_1_修订版.docx、masked_file_1_分析.md、masked_file_10.docx、masked_file_10_修订版.docx，"
            "以及历史 file_4.docx、doc_3.docx、doc_3_修改版.docx 与 1.docx、1_旧版.md。\n"
            "1. 第一点\n2. 第二点\n第 1 条与 1.5 倍、2025-1.docx、1-2.5 不得误伤。"
        )
        plain_out = vault.restore_filenames(sample, annotate=False)
        self.assertIn("张三_合同.docx", plain_out)
        self.assertIn("张三_合同_修订版.docx", plain_out)
        self.assertIn("张三_合同_分析.md", plain_out)
        self.assertIn("十号协议.docx", plain_out)
        self.assertIn("十号协议_修订版.docx", plain_out)
        self.assertIn("旧版文件.docx", plain_out)
        self.assertIn("历史协议.docx", plain_out)
        self.assertIn("历史协议_修改版.docx", plain_out)
        self.assertIn("数字旧件.docx", plain_out)
        self.assertIn("数字旧件_旧版.md", plain_out)
        # 关键防线：编号列表 / 裸数字 / 小数 / 日期前缀绝不可误替换
        self.assertIn("1. 第一点\n2. 第二点\n第 1 条与 1.5 倍、2025-1.docx、1-2.5 不得误伤。", plain_out)
        self.assertNotIn("张三_合同0", plain_out)

        ann_out = vault.restore_filenames(sample, annotate=True)
        self.assertIn("张三_合同.docx(masked_file_1.docx)", ann_out)
        self.assertIn("张三_合同_修订版.docx(masked_file_1_修订版.docx)", ann_out)
        self.assertIn("十号协议.docx(masked_file_10.docx)", ann_out)
        self.assertIn("旧版文件.docx(file_4.docx)", ann_out)
        self.assertIn("历史协议.docx(doc_3.docx)", ann_out)
        self.assertIn("数字旧件.docx(1.docx)", ann_out)
        self.assertIn("1. 第一点\n2. 第二点\n第 1 条", ann_out)
        # annotate 幂等
        self.assertEqual(vault.restore_filenames(ann_out, annotate=True), ann_out)

        # resolve_restored_filename 覆盖精确名、PDF 转录稿、派生名、历史 file_N / doc_N / 纯数字 N、普通名
        self.assertEqual(resolve_restored_filename("masked_file_1.docx", vault), "张三_合同.docx")
        self.assertEqual(resolve_restored_filename("masked_file_1_修订版.docx", vault), "张三_合同_修订版.docx")
        self.assertEqual(resolve_restored_filename("masked_file_1_分析.md", vault), "张三_合同_分析.md")
        self.assertEqual(resolve_restored_filename("masked_file_2.txt", vault), "李四_扫描件_已还原.txt")
        self.assertEqual(resolve_restored_filename("file_4.docx", vault), "旧版文件.docx")
        self.assertEqual(resolve_restored_filename("doc_3.docx", vault), "历史协议.docx")
        self.assertEqual(resolve_restored_filename("1.docx", vault), "数字旧件.docx")
        self.assertEqual(resolve_restored_filename("分析报告.md", vault), "分析报告_已还原.md")

        # file_needs_restore + restore_file_to_dir（含 restoredCount 非 0 & filenameRestored & 只读不改 & 碰撞防覆盖）
        src_dir_a = self.base / "dir_a"
        src_dir_b = self.base / "dir_b"
        restored_dir = self.base / "restored"
        src_dir_a.mkdir()
        src_dir_b.mkdir()

        derived_src = src_dir_a / "masked_file_1_修订版.txt"
        derived_text = f"甲方：{t_name}，电话：{t_phone}，未知：[[ORG_99]]。\n"
        derived_src.write_text(derived_text, encoding="utf-8")

        clean_src = src_dir_a / "clean.txt"
        clean_src.write_text("无占位符普通文本，但提到 file_1.docx 和 [[ORG_99]]。\n", encoding="utf-8")
        self.assertTrue(file_needs_restore(derived_src, vault))
        self.assertFalse(file_needs_restore(clean_src, vault))

        info = restore_file_to_dir(derived_src, vault, restored_dir)
        self.assertEqual(derived_src.read_text(encoding="utf-8"), derived_text)  # 源文件不动
        self.assertEqual(info["restoredName"], "张三_合同_修订版.txt")
        self.assertTrue(info["filenameRestored"])
        self.assertEqual(info["restoredCount"], 2)
        self.assertEqual(info["missingCount"], 1)
        self.assertIn("[[ORG_99]]", info["missingTokens"])
        self.assertNotIn("\\", info["restoredPath"])
        self.assertNotIn("\\", info["restoredDir"])

        out_text = Path(info["restoredPath"]).read_text(encoding="utf-8")
        self.assertIn("张三", out_text)
        self.assertIn("13800138000", out_text)
        self.assertNotIn("([[NAME_1]])", out_text)  # 纯干净明文

        # 跨源路径同名碰撞不互覆盖 + 普通文件名 filenameRestored=False
        f_a = src_dir_a / "report.txt"
        f_b = src_dir_b / "report.txt"
        f_a.write_text(f"A:{t_name}\n", encoding="utf-8")
        f_b.write_text(f"B:{t_phone}\n", encoding="utf-8")
        info_a = restore_file_to_dir(f_a, vault, restored_dir)
        info_b = restore_file_to_dir(f_b, vault, restored_dir)
        self.assertFalse(info_a["filenameRestored"])
        self.assertNotEqual(info_a["restoredPath"], info_b["restoredPath"])
        self.assertIn("A:张三", Path(info_a["restoredPath"]).read_text(encoding="utf-8"))
        self.assertIn("B:13800138000", Path(info_b["restoredPath"]).read_text(encoding="utf-8"))

    # ------------------------------------------------------------------
    # 测试 3：MCP Server stdio 子进程端到端测试
    # ------------------------------------------------------------------
    def test_3_mcp_server_stdio_e2e(self):
        data_dir = self.base / "mcp_data"
        wl_file = self.base / "mcp_whitelist.json"
        env = dict(os.environ)
        env["PII_MASKER_DATA_DIR"] = str(data_dir)
        env["PLUGIN_DATA"] = str(data_dir)
        env["PII_MASKER_WHITELIST_PATH"] = str(wl_file)
        env["PYTHONUTF8"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"

        proc = subprocess.Popen(
            [sys.executable, "-u", str(ROOT / "agy_plugin" / "mcp_server.py")],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        req_seq = 0

        def rpc(method: str, params: dict | None = None) -> dict:
            nonlocal req_seq
            req_seq += 1
            msg = {"jsonrpc": "2.0", "id": req_seq, "method": method}
            if params is not None:
                msg["params"] = params
            line = (json.dumps(msg, ensure_ascii=False) + "\n").encode("utf-8")
            assert proc.stdin and proc.stdout
            proc.stdin.write(line)
            proc.stdin.flush()
            raw = proc.stdout.readline()
            self.assertTrue(raw, f"MCP EOF on {method}")
            resp = json.loads(raw.decode("utf-8"))
            self.assertEqual(resp.get("id"), req_seq)
            self.assertNotIn("error", resp, f"RPC error on {method}: {resp}")
            return resp["result"]

        try:
            # 1) initialize
            init_res = rpc("initialize", {"protocolVersion": "2025-03-26"})
            self.assertEqual(init_res["serverInfo"]["name"], "pii-masker")

            # 2) tools/list
            tools = rpc("tools/list")["tools"]
            tool_map = {t["name"]: t for t in tools}
            expected_app_tools = {
                "app_get_state",
                "app_mask_upload",
                "app_remove_attached",
                "app_restore_upload",
                "app_open_local_path",
                "app_whitelist_add",
                "app_whitelist_remove",
                "app_resolve_ner_alerts",
            }
            self.assertIn("open_pii_masker", tool_map)
            for name in expected_app_tools:
                self.assertIn(name, tool_map)
                self.assertEqual(tool_map[name]["_meta"]["ui"]["visibility"], ["app"])

            # 3) app_whitelist_add / remove（完全隔离在临时 wl_file）
            wl_add = rpc("tools/call", {"name": "app_whitelist_add", "arguments": {"word": "星辰外设门市部"}})
            self.assertFalse(wl_add["isError"])
            self.assertTrue(wl_add["structuredContent"]["added"])
            self.assertIn("星辰外设门市部", wl_add["structuredContent"]["whitelist"])

            # 4) app_mask_upload（返回会话私有 file，不返回全局 attachedFiles / modelContext）
            raw_content = "联系人：张三，联系电话 13800138000，由星辰外设门市部负责送达。\n"
            mask_res = rpc(
                "tools/call",
                {
                    "name": "app_mask_upload",
                    "arguments": {
                        "filename": "张三_税务通知.txt",
                        "content_base64": base64.b64encode(raw_content.encode("utf-8")).decode("ascii"),
                        "size": len(raw_content.encode("utf-8")),
                    },
                },
            )
            self.assertFalse(mask_res["isError"])
            sc = mask_res["structuredContent"]
            self.assertNotIn("attachedFiles", sc)
            self.assertNotIn("modelContext", sc)
            lm = sc["file"]
            self.assertEqual(lm["maskedName"], "masked_file_1.txt")
            self.assertEqual(lm["resourceUri"], "pii://masked/masked_file_1.txt")
            self.assertGreaterEqual(lm["maskedCount"], 2)
            self.assertIn("星辰外设门市部", lm["whitelisted"])

            # 会话隔离：新会话调用 app_get_state 绝不返回其他会话的 attachedFiles 或 modelContext
            st_new = rpc("tools/call", {"name": "app_get_state", "arguments": {}})["structuredContent"]
            self.assertNotIn("attachedFiles", st_new)
            self.assertNotIn("modelContext", st_new)
            self.assertIn("whitelist", st_new)
            self.assertIn("vaultStats", st_new)
            self.assertIn("recentRestored", st_new)

            # 5) resources/read (pii://masked/masked_file_1.txt)
            read_res = rpc("resources/read", {"uri": "pii://masked/masked_file_1.txt"})
            masked_text = read_res["contents"][0]["text"]
            self.assertIn("[[NAME_1]]", masked_text)
            self.assertIn("[[PHONE_1]]", masked_text)
            self.assertIn("星辰外设门市部", masked_text)
            self.assertNotIn("张三", masked_text)
            self.assertNotIn("13800138000", masked_text)

            # 6) app_restore_upload（验证 restoredCount > 0 且输出纯明文）
            draft_text = f"修订稿：{masked_text}"
            rst_res = rpc(
                "tools/call",
                {
                    "name": "app_restore_upload",
                    "arguments": {
                        "filename": "masked_file_1_修订版.txt",
                        "content_base64": base64.b64encode(draft_text.encode("utf-8")).decode("ascii"),
                    },
                },
            )
            self.assertFalse(rst_res["isError"])
            rsc = rst_res["structuredContent"]
            self.assertFalse(rsc["skipped"])
            self.assertEqual(rsc["restoredName"], "张三_税务通知_修订版.txt")
            self.assertGreaterEqual(rsc["restoredCount"], 2)
            self.assertEqual(rsc["missingCount"], 0)
            restored_file = Path(rsc["restoredPath"])
            self.assertTrue(restored_file.is_file())
            restored_body = restored_file.read_text(encoding="utf-8")
            self.assertIn("张三", restored_body)

            # 6b) app_clear_recent_restored 清空列表但不删磁盘文件
            clr_res = rpc("tools/call", {"name": "app_clear_recent_restored", "arguments": {}})
            self.assertFalse(clr_res["isError"])
            self.assertEqual(clr_res["structuredContent"]["recentRestored"], [])
            self.assertTrue(restored_file.is_file(), "清空列表绝不可删除磁盘已还原文件")
            self.assertIn("13800138000", restored_body)
            self.assertNotIn("[[NAME_1]]", restored_body)
            self.assertNotIn("([[NAME_1]])", restored_body)

            # 7) app_whitelist_remove & app_remove_attached（兼容接口仅返回全局状态）
            wl_rm = rpc("tools/call", {"name": "app_whitelist_remove", "arguments": {"word": "星辰外设门市部"}})
            self.assertTrue(wl_rm["structuredContent"]["removed"])
            self.assertNotIn("星辰外设门市部", wl_rm["structuredContent"]["whitelist"])

            rm_res = rpc("tools/call", {"name": "app_remove_attached", "arguments": {"masked_name": "file_1.txt"}})
            self.assertFalse(rm_res["isError"])
            self.assertNotIn("attachedFiles", rm_res["structuredContent"])
            self.assertNotIn("modelContext", rm_res["structuredContent"])
        finally:
            if proc.stdin:
                proc.stdin.close()
            proc.wait(timeout=10)
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()

    # ------------------------------------------------------------------
    # 测试 4：PostInvocation 对话对照还原
    # ------------------------------------------------------------------
    def test_4_post_invocation_chat_restore(self):
        data_dir = self.base / "hook_chat_data"
        data_dir.mkdir()
        vault = Vault()
        vault.get_or_create("NAME", "张三")
        vault.get_or_create("PHONE", "13800138000")
        vault.register_file(r"D:\Docs\张三_合同.docx")
        vault.save(str(data_dir / "vault.json"))

        log_dir = self.base / "logs"
        log_dir.mkdir()
        t_short = log_dir / "transcript.jsonl"
        t_full = log_dir / "transcript_full.jsonl"

        def write_jsonl(path: Path, steps: list[dict]) -> None:
            path.write_text(
                "\n".join(json.dumps(s, ensure_ascii=False) for s in steps) + "\n",
                encoding="utf-8",
            )

        base_payload = {
            "conversationId": "conv-chat-1",
            "transcriptPath": str(t_short),
            "workspacePaths": [str(self.base)],
            "cwd": str(self.base),
        }

        # 4a) 中间 tool_calls 非空时不触发
        steps = [
            {"step_index": 1, "type": "USER_INPUT", "content": "请审核 doc_1.docx"},
            {
                "step_index": 2,
                "type": "PLANNER_RESPONSE",
                "content": "正在检查 [[NAME_1]]",
                "tool_calls": [{"name": "read_file", "args": {"Path": "a.txt"}}],
            },
        ]
        write_jsonl(t_full, steps)
        write_jsonl(t_short, steps)
        self.assertEqual(self._run_post_hook(base_payload, data_dir), {})

        # 4b) 最终回复触发对照还原（优先读 transcript_full.jsonl，且不误伤编号列表 1. / 2.）
        steps.append(
            {
                "step_index": 3,
                "type": "PLANNER_RESPONSE",
                "content": "根据 masked_file_1.docx：\n1. 甲方 [[NAME_1]]（电话 [[PHONE_1]]）需要补充签字。\n2. 请核对第 1 条。",
                "tool_calls": [],
            }
        )
        write_jsonl(t_full, steps)
        write_jsonl(
            t_short,
            steps[:-1]
            + [{"step_index": 3, "type": "PLANNER_RESPONSE", "content": "已截断预览...", "truncated_fields": ["content"]}],
        )

        resp = self._run_post_hook(base_payload, data_dir)
        self.assertIn("injectSteps", resp)
        sm = resp["injectSteps"][0]["systemMessage"]
        self.assertEqual(sm["systemMessage"], "")  # 0 明文回流云端
        user_md = sm["metadata"]["user_markdown"]
        self.assertIn("张三([[NAME_1]])", user_md)
        self.assertIn("13800138000([[PHONE_1]])", user_md)
        self.assertIn("张三_合同.docx(masked_file_1.docx)", user_md)
        self.assertIn("1. 甲方", user_md)
        self.assertIn("2. 请核对第 1 条。", user_md)

        # 4c) 严格幂等：相同 step_index 再次调用返回 {}
        self.assertEqual(self._run_post_hook(base_payload, data_dir), {})

        # 4d) 新一轮无占位符/无混淆文件名时不注入
        steps.extend(
            [
                {"step_index": 4, "type": "USER_INPUT", "content": "今天天气怎么样"},
                {"step_index": 5, "type": "PLANNER_RESPONSE", "content": "天气晴朗，适合工作。", "tool_calls": []},
            ]
        )
        write_jsonl(t_full, steps)
        self.assertEqual(self._run_post_hook(base_payload, data_dir), {})

    # ------------------------------------------------------------------
    # 测试 5：PostInvocation 文件旁路还原 + 链接防破坏重定向
    # ------------------------------------------------------------------
    def test_5_post_invocation_file_bypass_and_link_redirect(self):
        data_dir = self.base / "hook_file_data"
        masked_dir = data_dir / "masked"
        restored_dir = data_dir / "restored"
        ws_dir = self.base / "workspace"
        sub_dir = ws_dir / "审查 输出"
        masked_dir.mkdir(parents=True)
        sub_dir.mkdir(parents=True)

        vault = Vault()
        vault.get_or_create("NAME", "张三")
        vault.get_or_create("ORG", "北京华远科技有限公司")
        vault.register_file(r"D:\Docs\张三_合同.docx")
        vault.save(str(data_dir / "vault.json"))

        # masked/ 中的只读脱敏副本（必须被排除，不得触发旁路还原）
        masked_copy = masked_dir / "file_1.txt"
        masked_copy.write_text("脱敏输入副本 [[NAME_1]]\n", encoding="utf-8")

        # 工作区写出文件（含中文、空格路径 + 派生 masked_file_N 混淆名）
        ws_file = sub_dir / "masked_file_1_修订版.md"
        ws_orig_content = "# 审查意见\n\n甲方 [[NAME_1]] 与 [[ORG_1]] 达成一致。\n"
        ws_file.write_text(ws_orig_content, encoding="utf-8")

        # 严格文件名门禁测试：普通源码文件即使正文含当前 vault 中真实存在的 [[NAME_1]]，也不得被自动还原
        normal_src = sub_dir / "test_plugin_e2e.py"
        normal_src.write_text("SAMPLE = '[[NAME_1]]'\n", encoding="utf-8")

        ws_url_raw = f"file:///{str(ws_file).replace(os.sep, '/')}"
        masked_url = f"file:///{str(masked_copy).replace(os.sep, '/')}"

        # 模拟 transcript_full.jsonl 中双层 JSON 引号编码的 write_file Path
        t_full = self.base / "transcript_full.jsonl"
        steps = [
            {"step_index": 1, "type": "USER_INPUT", "content": "帮我把修订意见写入工作区"},
            {
                "step_index": 2,
                "type": "PLANNER_RESPONSE",
                "content": "",
                "tool_calls": [
                    {
                        "name": "write_file",
                        "args": {"Path": json.dumps(str(ws_file), ensure_ascii=False)},
                    },
                    {
                        "name": "write_file",
                        "args": {"Path": json.dumps(str(masked_copy), ensure_ascii=False)},
                    },
                    {
                        "name": "write_file",
                        "args": {"Path": json.dumps(str(normal_src), ensure_ascii=False)},
                    },
                ],
            },
            {
                "step_index": 3,
                "type": "PLANNER_RESPONSE",
                "content": (
                    f"已写出 [masked_file_1_修订版.md]({ws_url_raw})，"
                    f"原始副本 [masked_file_1.txt]({masked_url})，"
                    f"外部参考 [规范说明](https://example.com/masked_file_1.docx)。"
                    "请 [[NAME_1]] 审阅。"
                ),
                "tool_calls": [],
            },
        ]
        t_full.write_text(
            "\n".join(json.dumps(s, ensure_ascii=False) for s in steps) + "\n",
            encoding="utf-8",
        )

        resp = self._run_post_hook(
            {
                "conversationId": "conv-file-1",
                "transcriptPath": str(self.base / "transcript.jsonl"),
                "workspacePaths": [str(ws_dir)],
                "cwd": str(ws_dir),
            },
            data_dir,
        )

        self.assertIn("injectSteps", resp)
        sm = resp["injectSteps"][0]["systemMessage"]
        self.assertEqual(sm["systemMessage"], "")
        user_md = sm["metadata"]["user_markdown"]

        # 1) 工作区原文件保持占位符未被原地覆盖
        self.assertEqual(ws_file.read_text(encoding="utf-8"), ws_orig_content)
        self.assertNotIn("张三", ws_file.read_text(encoding="utf-8"))

        # 2) restored/ 生成干净纯明文且文件名还原
        expected_restored = restored_dir / "张三_合同_修订版.md"
        self.assertTrue(expected_restored.is_file(), f"Missing restored file: {list(restored_dir.iterdir())}")
        clean_body = expected_restored.read_text(encoding="utf-8")
        self.assertIn("张三", clean_body)
        self.assertIn("北京华远科技有限公司", clean_body)
        self.assertNotIn("[[NAME_1]]", clean_body)
        self.assertNotIn("([[NAME_1]])", clean_body)

        # 3) masked/ 副本被排除（restored/ 中只有 1 个产物）
        restored_files = [p.name for p in restored_dir.iterdir() if p.is_file()]
        self.assertEqual(restored_files, ["张三_合同_修订版.md"])

        # 4) 回复中正文对照还原，链接重定向到 restored/ 且 URL 未被 annotate 破坏
        self.assertIn("张三([[NAME_1]])", user_md)
        links = _extract_md_links(user_md)
        redirected = [url for label, url in links if "张三_合同_修订版.md" in label]
        self.assertTrue(redirected, f"Expected redirected link in: {links}")
        for url in redirected:
            self.assertTrue(url.startswith("file:///"))
            self.assertNotIn(" ", url)
            self.assertNotIn("(file_1", url)
            decoded_url = urllib.parse.unquote(url)
            self.assertIn("/restored/", decoded_url)
            self.assertTrue(decoded_url.endswith("张三_合同_修订版.md"))

        # 外部 URL 与 masked/ URL 均未被 annotate=True 破坏
        ext_urls = [url for label, url in links if label == "规范说明"]
        self.assertEqual(ext_urls, ["https://example.com/masked_file_1.docx"])
        masked_links = [url for _, url in links if "/masked/" in urllib.parse.unquote(url)]
        self.assertTrue(masked_links)
        for murl in masked_links:
            self.assertNotIn("(file_1", murl)

    # ------------------------------------------------------------------
    # 测试 6：文件名内 [[TYPE_N]] 占位符还原 + Windows 非法字符清洗
    # ------------------------------------------------------------------
    def test_6_filename_token_restore_and_sanitize(self):
        vault = Vault()
        vault.get_or_create("ORG", '北京/华远:科技*?"<>|有限公司')
        vault.get_or_create("NAME", "张三")

        out1 = resolve_restored_filename("[[ORG_1]]_[[NAME_1]]_审查.md", vault)
        self.assertEqual(out1, "北京_华远_科技______有限公司_张三_审查.md")
        self.assertIsNone(re.search(r'[\\/:*?"<>|]', out1))

        out2 = resolve_restored_filename("[[NAME_1]]_清单.docx", vault)
        self.assertEqual(out2, "张三_清单.docx")

        # 仅文件名含 [[NAME_1]]、正文无占位符也应被 file_needs_restore 识别并正确还原文件名
        src_dir = self.base / "fn_tokens"
        restored_dir = self.base / "fn_restored"
        src_dir.mkdir()
        only_name_file = src_dir / "[[NAME_1]]_清单.txt"
        only_name_file.write_text("普通正文内容，不含占位符。\n", encoding="utf-8")
        self.assertTrue(file_needs_restore(only_name_file, vault))

        info = restore_file_to_dir(only_name_file, vault, restored_dir)
        self.assertEqual(info["restoredName"], "张三_清单.txt")
        self.assertTrue(Path(info["restoredPath"]).is_file())

    # ------------------------------------------------------------------
    # 测试 7：PostInvocation 自动写入 recent_restored + MCP 同步与去重
    # ------------------------------------------------------------------
    def test_7_recent_restored_auto_and_manual_sync(self):
        data_dir = self.base / "recent_data"
        wl_file = self.base / "recent_wl.json"
        ws_dir = self.base / "recent_ws"
        data_dir.mkdir()
        ws_dir.mkdir()

        vault = Vault()
        vault.get_or_create("NAME", "张三")
        vault.register_file(r"D:\Docs\张三_合同.docx")
        vault.save(str(data_dir / "vault.json"))

        ws_file = ws_dir / "masked_file_1_修订版.md"
        ws_file.write_text("甲方：[[NAME_1]]\n", encoding="utf-8")

        recent_log_dir = self.base / "recent_logs"
        recent_log_dir.mkdir()
        t_full = recent_log_dir / "transcript_full.jsonl"
        steps = [
            {"step_index": 1, "type": "USER_INPUT", "content": "保存修订稿"},
            {
                "step_index": 2,
                "type": "PLANNER_RESPONSE",
                "content": "",
                "tool_calls": [{"name": "write_file", "args": {"Path": json.dumps(str(ws_file), ensure_ascii=False)}}],
            },
            {"step_index": 3, "type": "PLANNER_RESPONSE", "content": "已为 [[NAME_1]] 保存。", "tool_calls": []},
        ]
        t_full.write_text("\n".join(json.dumps(s, ensure_ascii=False) for s in steps) + "\n", encoding="utf-8")

        # 1) PostInvocation 自动旁路还原写入 recent_restored (source="auto") 且保留 restored_steps
        resp = self._run_post_hook(
            {
                "conversationId": "conv-recent-1",
                "transcriptPath": str(recent_log_dir / "transcript.jsonl"),
                "workspacePaths": [str(ws_dir)],
                "cwd": str(ws_dir),
            },
            data_dir,
        )
        self.assertIn("injectSteps", resp)
        state_disk = json.loads((data_dir / "state.json").read_text(encoding="utf-8"))
        self.assertEqual(state_disk["restored_steps"].get("conv-recent-1"), 3)
        self.assertEqual(len(state_disk["recent_restored"]), 1)
        self.assertEqual(state_disk["recent_restored"][0]["source"], "auto")
        self.assertEqual(state_disk["recent_restored"][0]["restoredName"], "张三_合同_修订版.md")

        # 2) MCP Server 读取 app_get_state 与执行 app_restore_upload 验证去重与已删文件过滤
        env = dict(os.environ)
        env["PII_MASKER_DATA_DIR"] = str(data_dir)
        env["PLUGIN_DATA"] = str(data_dir)
        env["PII_MASKER_WHITELIST_PATH"] = str(wl_file)
        env["PYTHONUTF8"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"

        proc = subprocess.Popen(
            [sys.executable, "-u", str(ROOT / "agy_plugin" / "mcp_server.py")],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        req_seq = 0

        def rpc(method: str, params: dict | None = None) -> dict:
            nonlocal req_seq
            req_seq += 1
            msg = {"jsonrpc": "2.0", "id": req_seq, "method": method}
            if params is not None:
                msg["params"] = params
            assert proc.stdin and proc.stdout
            proc.stdin.write((json.dumps(msg, ensure_ascii=False) + "\n").encode("utf-8"))
            proc.stdin.flush()
            resp_obj = json.loads(proc.stdout.readline().decode("utf-8"))
            self.assertNotIn("error", resp_obj, f"RPC error: {resp_obj}")
            return resp_obj["result"]

        try:
            rpc("initialize", {"protocolVersion": "2025-03-26"})
            st = rpc("tools/call", {"name": "app_get_state", "arguments": {}})["structuredContent"]
            self.assertEqual(len(st["recentRestored"]), 1)
            self.assertEqual(st["recentRestored"][0]["source"], "auto")

            # 手动还原另一个文件 -> 置顶 source="manual"，共 2 条
            rst1 = rpc(
                "tools/call",
                {
                    "name": "app_restore_upload",
                    "arguments": {
                        "filename": "masked_file_1_手动版.txt",
                        "content_base64": base64.b64encode("手动：[[NAME_1]]\n".encode("utf-8")).decode("ascii"),
                    },
                },
            )["structuredContent"]
            self.assertFalse(rst1["skipped"])
            self.assertEqual(len(rst1["recentRestored"]), 2)
            self.assertEqual(rst1["recentRestored"][0]["source"], "manual")
            self.assertEqual(rst1["recentRestored"][0]["restoredName"], "张三_合同_手动版.txt")
            self.assertEqual(rst1["recentRestored"][1]["source"], "auto")

            # 再次手动还原同一文件（file_1_手动版.txt）-> 相同 restoredPath 应去重并保持 2 条
            rst2 = rpc(
                "tools/call",
                {
                    "name": "app_restore_upload",
                    "arguments": {
                        "filename": "masked_file_1_手动版.txt",
                        "content_base64": base64.b64encode("覆写手动：[[NAME_1]]\n".encode("utf-8")).decode("ascii"),
                    },
                },
            )["structuredContent"]
            self.assertEqual(rst2["restoredPath"], rst1["restoredPath"])
            self.assertEqual(len(rst2["recentRestored"]), 2)
            self.assertEqual(rst2["recentRestored"][0]["restoredName"], "张三_合同_手动版.txt")
            self.assertEqual(rst2["recentRestored"][0]["source"], "manual")
            self.assertEqual(rst2["recentRestored"][1]["source"], "auto")

            # 删除磁盘上一个已还原文件，app_get_state 应自动过滤掉
            Path(rst1["restoredPath"]).unlink()
            st2 = rpc("tools/call", {"name": "app_get_state", "arguments": {}})["structuredContent"]
            self.assertEqual(len(st2["recentRestored"]), 1)
            self.assertEqual(st2["recentRestored"][0]["restoredName"], "张三_合同_修订版.md")
        finally:
            if proc.stdin:
                proc.stdin.close()
            proc.wait(timeout=10)
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()

    # ------------------------------------------------------------------
    # 测试 8：NER 疑似遗漏暂缓挂入 + app_resolve_ner_alerts 全流程
    # ------------------------------------------------------------------
    def test_8_ner_audit_pending_review_and_resolve(self):
        from unittest.mock import patch
        from agy_plugin import mcp_server

        data_dir = self.base / "ner_review_data"
        wl_file = self.base / "ner_review_wl.json"
        data_dir.mkdir()

        raw_text = "联系人：张三，手机 13800138000，涉及复核代号甲与内部专班的待审词条乙。\n"
        captured_audit_flags: list[bool] = []

        def fake_audit(self_masker: Masker, text: str, max_chars: int = 50000):
            captured_audit_flags.append(bool(self_masker.audit_ner))
            if not self_masker.audit_ner:
                return []
            return [("ORG", "复核代号甲"), ("ORG", "内部专班"), ("PLACE", "待审词条乙")]

        env_patch = {
            "PII_MASKER_DATA_DIR": str(data_dir),
            "PLUGIN_DATA": str(data_dir),
            "PII_MASKER_WHITELIST_PATH": str(wl_file),
        }
        with patch.dict(os.environ, env_patch, clear=False), patch.object(
            Masker, "audit_ner_entities", fake_audit
        ):
            up = mcp_server._handle_mask_upload(
                {
                    "filename": "张三_复核样例.txt",
                    "content_base64": base64.b64encode(raw_text.encode("utf-8")).decode("ascii"),
                    "size": len(raw_text.encode("utf-8")),
                }
            )
        self.assertTrue(any(captured_audit_flags), "app_mask_upload 必须开启 audit_ner=True")
        self.assertNotIn("attachedFiles", up)
        self.assertNotIn("modelContext", up)
        lm = up["file"]
        self.assertEqual(lm["maskedName"], "masked_file_1.txt")
        self.assertTrue(lm["pendingReview"])
        self.assertEqual([a["value"] for a in lm["nerAlerts"]], ["复核代号甲", "内部专班", "待审词条乙"])
        # 首次脱敏尚未脱掉「复核代号甲」
        self.assertIn("复核代号甲", (data_dir / "masked" / "masked_file_1.txt").read_text(encoding="utf-8"))
        initial_masked_count = lm["maskedCount"]

        # 切换到真实 MCP Server stdio 子进程验证 app_resolve_ner_alerts 全套动作
        env = dict(os.environ)
        env.update(env_patch)
        env["PYTHONUTF8"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"

        proc = subprocess.Popen(
            [sys.executable, "-u", str(ROOT / "agy_plugin" / "mcp_server.py")],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        req_seq = 0

        def rpc(method: str, params: dict | None = None) -> dict:
            nonlocal req_seq
            req_seq += 1
            msg = {"jsonrpc": "2.0", "id": req_seq, "method": method}
            if params is not None:
                msg["params"] = params
            assert proc.stdin and proc.stdout
            proc.stdin.write((json.dumps(msg, ensure_ascii=False) + "\n").encode("utf-8"))
            proc.stdin.flush()
            resp_obj = json.loads(proc.stdout.readline().decode("utf-8"))
            self.assertNotIn("error", resp_obj, f"RPC error: {resp_obj}")
            return resp_obj["result"]

        try:
            rpc("initialize", {"protocolVersion": "2025-03-26"})

            # 动作 1：补脱敏「复核代号甲」（confirm_attach=False）-> 更新 masked/file_1.txt 与 vault.json，仍 pendingReview=True
            r1 = rpc(
                "tools/call",
                {
                    "name": "app_resolve_ner_alerts",
                    "arguments": {
                        "masked_name": "masked_file_1.txt",
                        "mask_values": [{"type": "ORG", "value": "复核代号甲"}],
                        "whitelist_values": [],
                        "ignore_values": [],
                        "confirm_attach": False,
                    },
                },
            )
            self.assertFalse(r1["isError"])
            sc1 = r1["structuredContent"]
            self.assertNotIn("attachedFiles", sc1)
            self.assertNotIn("modelContext", sc1)
            item1 = sc1["file"]
            self.assertTrue(item1["pendingReview"])
            self.assertEqual([a["value"] for a in item1["nerAlerts"]], ["内部专班", "待审词条乙"])
            masked_disk = (data_dir / "masked" / "masked_file_1.txt").read_text(encoding="utf-8")
            self.assertNotIn("复核代号甲", masked_disk)
            vault_after = Vault.load(str(data_dir / "vault.json"))
            self.assertIsNotNone(vault_after.token_of("ORG", "复核代号甲"))
            self.assertGreater(item1["maskedCount"], initial_masked_count)

            # 动作 2：加白名单「内部专班」（confirm_attach=False）-> 持久化白名单，仍剩 1 项待复核
            r2 = rpc(
                "tools/call",
                {
                    "name": "app_resolve_ner_alerts",
                    "arguments": {
                        "masked_name": "masked_file_1.txt",
                        "mask_values": [],
                        "whitelist_values": ["内部专班"],
                        "ignore_values": [],
                        "confirm_attach": False,
                    },
                },
            )
            self.assertFalse(r2["isError"])
            sc2 = r2["structuredContent"]
            self.assertIn("内部专班", sc2["whitelist"])
            self.assertIn("内部专班", load_whitelist(wl_file))
            self.assertEqual([a["value"] for a in sc2["file"]["nerAlerts"]], ["待审词条乙"])
            self.assertTrue(sc2["file"]["pendingReview"])

            # 动作 3：忽略「待审词条乙」并确认挂入（confirm_attach=True）-> pendingReview=False，可由前端安全构建上下文
            r3 = rpc(
                "tools/call",
                {
                    "name": "app_resolve_ner_alerts",
                    "arguments": {
                        "masked_name": "masked_file_1.txt",
                        "mask_values": [],
                        "whitelist_values": [],
                        "ignore_values": ["待审词条乙"],
                        "confirm_attach": True,
                    },
                },
            )
            self.assertFalse(r3["isError"])
            sc3 = r3["structuredContent"]
            item3 = sc3["file"]
            self.assertFalse(item3["pendingReview"])
            self.assertEqual(item3["nerAlerts"], [])
            # 验证 _build_model_context 仅纳入非 pendingReview 文件且含 file_N_ 前缀引导
            self.assertEqual(mcp_server._build_model_context([item1]), [])
            ctx_json = json.dumps(mcp_server._build_model_context([item3]), ensure_ascii=False)
            self.assertIn("pii://masked/masked_file_1.txt", ctx_json)
            self.assertIn("file_1_修订版.docx", ctx_json)
            self.assertNotIn("张三", ctx_json)
            self.assertNotIn("复核代号甲", ctx_json)
        finally:
            if proc.stdin:
                proc.stdin.close()
            proc.wait(timeout=10)
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()

    # ------------------------------------------------------------------
    # 测试 9：0 处还原误触发防护（源码注释文件不被自动还原 + 手动还原 skipped=True）
    # ------------------------------------------------------------------
    def test_9_zero_restore_false_positive_guard(self):
        data_dir = self.base / "zero_guard_data"
        wl_file = self.base / "zero_guard_wl.json"
        restored_dir = data_dir / "restored"
        ws_dir = self.base / "zero_guard_ws"
        data_dir.mkdir()
        ws_dir.mkdir()

        vault = Vault()
        vault.get_or_create("NAME", "张三")
        vault.register_file(r"D:\Docs\张三_合同.docx")  # 1.docx
        vault.register_file(r"D:\Docs\旧版_合同.docx", masked_name="doc_2.docx")
        vault.save(str(data_dir / "vault.json"))

        # 模拟源码文件：含 doc_2.docx / 1.docx / 未入库的 [[NAME_99]] / [[ORG_99]] 注释，但不含当前 vault 的实际占位符
        py_session = ws_dir / "session.py"
        py_session.write_text('# 注释：混淆文件如 1.docx 或 doc_2.docx，占位符示例 [[ORG_99]]\n', encoding="utf-8")
        py_mcp = ws_dir / "mcp_server.py"
        py_mcp.write_text('"""MCP Server 示例：1.md / [[NAME_99]]"""\n', encoding="utf-8")

        self.assertFalse(file_needs_restore(py_session, vault))
        self.assertFalse(file_needs_restore(py_mcp, vault))

        url_session = f"file:///{str(py_session).replace(os.sep, '/')}"
        url_mcp = f"file:///{str(py_mcp).replace(os.sep, '/')}"

        log_dir = self.base / "zero_logs"
        log_dir.mkdir()
        t_full = log_dir / "transcript_full.jsonl"
        steps = [
            {"step_index": 1, "type": "USER_INPUT", "content": "排查代码"},
            {
                "step_index": 2,
                "type": "PLANNER_RESPONSE",
                "content": "",
                "tool_calls": [
                    {"name": "edit_file", "args": {"Path": json.dumps(str(py_session), ensure_ascii=False)}},
                    {"name": "edit_file", "args": {"Path": json.dumps(str(py_mcp), ensure_ascii=False)}},
                ],
            },
            {
                "step_index": 3,
                "type": "PLANNER_RESPONSE",
                "content": (
                    f"已检查 [session.py]({url_session}) 与 [mcp_server.py]({url_mcp})，"
                    "另外确认 [[NAME_1]] 的 1.docx 无误。"
                ),
                "tool_calls": [],
            },
        ]
        t_full.write_text("\n".join(json.dumps(s, ensure_ascii=False) for s in steps) + "\n", encoding="utf-8")

        resp = self._run_post_hook(
            {
                "conversationId": "conv-zero-1",
                "transcriptPath": str(log_dir / "transcript.jsonl"),
                "workspacePaths": [str(ws_dir)],
                "cwd": str(ws_dir),
            },
            data_dir,
        )
        self.assertIn("injectSteps", resp)
        user_md = resp["injectSteps"][0]["systemMessage"]["metadata"]["user_markdown"]
        self.assertIn("张三([[NAME_1]])", user_md)

        # 1) restored/ 中绝无任何源码文件副本，state.json["recent_restored"] 为空
        restored_files = [p.name for p in restored_dir.iterdir() if p.is_file()] if restored_dir.exists() else []
        self.assertEqual(restored_files, [])
        state_disk = json.loads((data_dir / "state.json").read_text(encoding="utf-8"))
        self.assertEqual(state_disk.get("recent_restored", []), [])

        # 2) 回复中 session.py / mcp_server.py 链接未被误重定向至 restored/
        links = _extract_md_links(user_md)
        for label, url in links:
            if label in ("session.py", "mcp_server.py"):
                self.assertNotIn("/restored/", urllib.parse.unquote(url))

        # 3) MCP 手动调用 app_restore_upload 传无有效占位符普通文件 -> skipped=True 且不写入 recent_restored
        env = dict(os.environ)
        env["PII_MASKER_DATA_DIR"] = str(data_dir)
        env["PLUGIN_DATA"] = str(data_dir)
        env["PII_MASKER_WHITELIST_PATH"] = str(wl_file)
        env["PYTHONUTF8"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"

        proc = subprocess.Popen(
            [sys.executable, "-u", str(ROOT / "agy_plugin" / "mcp_server.py")],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        try:
            assert proc.stdin and proc.stdout
            for mid, method, params in [
                (1, "initialize", {"protocolVersion": "2025-03-26"}),
                (
                    2,
                    "tools/call",
                    {
                        "name": "app_restore_upload",
                        "arguments": {
                            "filename": "normal_notes.txt",
                            "content_base64": base64.b64encode("普通笔记，无有效占位符，仅含 [[ORG_99]]\n".encode("utf-8")).decode("ascii"),
                        },
                    },
                ),
            ]:
                proc.stdin.write((json.dumps({"jsonrpc": "2.0", "id": mid, "method": method, "params": params}) + "\n").encode("utf-8"))
                proc.stdin.flush()
                raw = json.loads(proc.stdout.readline().decode("utf-8"))
                if mid == 2:
                    sc = raw["result"]["structuredContent"]
                    self.assertTrue(sc["skipped"])
                    self.assertEqual(sc["restoredCount"], 0)
                    self.assertEqual(sc["restoredPath"], "")
                    self.assertEqual(sc["recentRestored"], [])
        finally:
            if proc.stdin:
                proc.stdin.close()
            proc.wait(timeout=10)
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()

        restored_after = [p.name for p in restored_dir.iterdir() if p.is_file()] if restored_dir.exists() else []
        self.assertEqual(restored_after, [])

    # ------------------------------------------------------------------
    # 测试 10：前端 agy_plugin/ui/app.html 会话隔离与安全静态契约校验
    # ------------------------------------------------------------------
    def test_10_ui_session_isolation_static_contract(self):
        html = (ROOT / "agy_plugin" / "ui" / "app.html").read_text(encoding="utf-8")
        # 禁用残留检查
        for forbidden in ("mockFiles", "mockWhitelist", "UI 预览", "清空映射库", "innerHTML", "data.attachedFiles", "data.modelContext", "refreshRestored", "↻"):
            self.assertNotIn(forbidden, html, f"Forbidden token found in agy_plugin/ui/app.html: {forbidden}")

        # init() 与 refreshState() 中绝不可调用 syncModelContext 或 ui/update-model-context
        init_m = re.search(r"async function init\(\)\s*\{(.*?)initPromise = init\(\);", html, re.S)
        refresh_m = re.search(r"async function refreshState\([^)]*\)\s*\{(.*?)(?:async function |function |window\.addEventListener)", html, re.S)
        self.assertIsNotNone(init_m)
        self.assertIsNotNone(refresh_m)
        assert init_m and refresh_m
        self.assertNotIn("syncModelContext", init_m.group(1))
        self.assertNotIn("ui/update-model-context", init_m.group(1))
        self.assertNotIn("syncModelContext", refresh_m.group(1))
        self.assertNotIn("ui/update-model-context", refresh_m.group(1))

        # 必须包含前端 buildModelContext、masked_file_N 示例、常驻「打开目录」与「清空列表」、skipped 处理、60s 超时、分块 Base64
        self.assertIn("function buildModelContext(", html)
        self.assertIn("masked_file_N → 原名", html)
        self.assertIn("masked_file_1_修订版.docx", html)
        self.assertIn("打开目录", html)
        self.assertIn("清空列表", html)
        self.assertIn("app_open_local_path", html)
        self.assertIn("app_clear_recent_restored", html)
        self.assertIn("data.skipped === true", html)
        self.assertIn("60000", html)
        self.assertIn("B64_CHUNK_SIZE", html)


if __name__ == "__main__":
    unittest.main()
