"""P0 缺陷修复专项回归测试（对应 docs/roadmap.md P0-1 ~ P0-6）。"""

from __future__ import annotations

import json
import os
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

from docx import Document
from openpyxl import Workbook
from pptx import Presentation

from hooks import post_invoc
from piimask import mcp_server
from piimask.engine import Masker
from piimask.handlers import FileResult, extract_all_text, process
from piimask.ner import NERDetector
from piimask.session import cleanup_stale_data, load_shared_state, save_shared_state
from piimask.vault import Vault


class TestP0Fixes(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    # ------------------------------------------------------------------
    # P0-1: MCP 读取脱敏 .pptx 资源返回抽取后的可读文本
    # ------------------------------------------------------------------
    def test_p0_1_mcp_read_masked_pptx_returns_text(self) -> None:
        data_dir = self.base / "mcp_data"
        masked_dir = data_dir / "masked"
        masked_dir.mkdir(parents=True)

        prs = Presentation()
        slide = prs.slides.add_slide(prs.slide_layouts[1])
        slide.shapes.title.text = "项目汇报 [[ORG_1]]"
        slide.placeholders[1].text = "联系人：[[NAME_1]]"
        slide.notes_slide.notes_text_frame.text = "备注：[[PHONE_1]]"
        pptx_path = masked_dir / "masked_file_1.pptx"
        prs.save(str(pptx_path))

        with patch.dict(os.environ, {"PII_MASKER_DATA_DIR": str(data_dir)}):
            resp = mcp_server._handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "resources/read",
                    "params": {"uri": "pii://masked/masked_file_1.pptx"},
                }
            )
        self.assertIsNotNone(resp)
        assert resp is not None
        self.assertIn("result", resp)
        text = resp["result"]["contents"][0]["text"]
        self.assertFalse(text.startswith("PK"))
        self.assertIn("项目汇报 [[ORG_1]]", text)
        self.assertIn("联系人：[[NAME_1]]", text)
        self.assertIn("备注：[[PHONE_1]]", text)

    # ------------------------------------------------------------------
    # P0-2: PostInvocation 使用 Vault.load_locked 与 update_shared_state
    # ------------------------------------------------------------------
    def test_p0_2_post_invoc_uses_locked_vault_and_transactional_state(self) -> None:
        data_dir = self.base / "hook_data"
        data_dir.mkdir(parents=True)

        vault = Vault()
        tok = vault.get_or_create("NAME", "张三")
        vault.save(str(data_dir / "vault.json"))
        save_shared_state(
            {"attached_files": [], "restored_steps": {}, "recent_restored": []},
            data_dir=data_dir,
        )

        transcript = self.base / "transcript.jsonl"
        steps = [
            {"type": "USER_INPUT", "step_index": 1, "content": "你好"},
            {
                "type": "PLANNER_RESPONSE",
                "step_index": 2,
                "content": f"已核实 {tok} 的信息。",
            },
        ]
        transcript.write_text(
            "\n".join(json.dumps(s, ensure_ascii=False) for s in steps) + "\n",
            encoding="utf-8",
        )

        orig_load_locked = Vault.load_locked
        orig_update_state = post_invoc.update_shared_state
        calls = {"load_locked": 0, "update_state": 0}

        def spy_load_locked(path, *args, **kwargs):
            calls["load_locked"] += 1
            return orig_load_locked(path, *args, **kwargs)

        def spy_update_state(mutator, *args, **kwargs):
            calls["update_state"] += 1
            return orig_update_state(mutator, *args, **kwargs)

        payload = {
            "conversationId": "conv-p0-2",
            "transcriptPath": str(transcript),
            "workspacePaths": [str(self.base)],
            "cwd": str(self.base),
        }

        with (
            patch.dict(os.environ, {"PII_MASKER_DATA_DIR": str(data_dir)}),
            patch.object(post_invoc.Vault, "load_locked", side_effect=spy_load_locked),
            patch.object(post_invoc, "update_shared_state", side_effect=spy_update_state),
        ):
            res = post_invoc.process_hook_payload(payload)

        self.assertGreaterEqual(calls["load_locked"], 1)
        self.assertGreaterEqual(calls["update_state"], 1)
        user_md = res["injectSteps"][0]["systemMessage"]["metadata"]["user_markdown"]
        self.assertIn(f"张三({tok})", user_md)
        state = load_shared_state(data_dir=data_dir)
        self.assertEqual(state["restored_steps"].get("conv-p0-2"), 2)

    # ------------------------------------------------------------------
    # P0-3: DOCX 表格整格脱敏遵守白名单放行与黑名单 [[CUSTOM_N]]
    # ------------------------------------------------------------------
    def test_p0_3_docx_table_cell_honors_whitelist_and_blacklist(self) -> None:
        src = self.base / "tbl.docx"
        dst = self.base / "tbl_masked.docx"

        doc = Document()
        tbl = doc.add_table(rows=4, cols=2)
        tbl.rows[0].cells[0].text = "姓名"
        tbl.rows[0].cells[1].text = "单位名称"
        tbl.rows[1].cells[0].text = "白名单人员"
        tbl.rows[1].cells[1].text = "常规科技有限公司"
        tbl.rows[2].cells[0].text = "黑名单敏感词"
        tbl.rows[2].cells[1].text = "白名单机构"
        tbl.rows[3].cells[0].text = "王五"
        tbl.rows[3].cells[1].text = "黑名单敏感词"
        doc.save(str(src))

        vault = Vault()
        masker = Masker(
            vault,
            use_ner=False,
            audit_ner=False,
            whitelist={"白名单人员", "白名单机构"},
            blacklist={"黑名单敏感词"},
        )
        res = FileResult(src=str(src), dst=str(dst), fmt="docx", action="mask")
        process(str(src), str(dst), masker, "mask", res)

        out_doc = Document(str(dst))
        out_tbl = out_doc.tables[0]
        self.assertEqual(out_tbl.rows[1].cells[0].text, "白名单人员")
        self.assertEqual(out_tbl.rows[2].cells[1].text, "白名单机构")
        self.assertTrue(out_tbl.rows[2].cells[0].text.startswith("[[CUSTOM_"))
        self.assertTrue(out_tbl.rows[3].cells[1].text.startswith("[[CUSTOM_"))
        self.assertTrue(out_tbl.rows[3].cells[0].text.startswith("[[NAME_"))
        self.assertTrue(out_tbl.rows[1].cells[1].text.startswith("[[ORG_"))
        wl_vals = {v for _, v in res.whitelisted}
        self.assertIn("白名单人员", wl_vals)
        self.assertIn("白名单机构", wl_vals)

    # ------------------------------------------------------------------
    # P0-4: Masker.mask_cell 命中缓存，且已移除死代码 _restore_regex
    # ------------------------------------------------------------------
    def test_p0_4_mask_cell_uses_cached_vault_map_and_no_restore_regex(self) -> None:
        self.assertFalse(hasattr(Masker, "_restore_regex"))

        vault = Vault()
        vault.get_or_create("ORG", "杭州星辰科技有限公司")
        vault.get_or_create("NAME", "欧阳测试")
        masker = Masker(vault, use_ner=False, audit_ner=False, use_vault_terms=True)

        call_count = 0
        orig_build = masker._vault_term_map

        def spy_build():
            nonlocal call_count
            call_count += 1
            return orig_build()

        with patch.object(masker, "_vault_term_map", side_effect=spy_build):
            for _ in range(10):
                masker.mask_cell("杭州星辰科技有限公司", "ORG")
                masker.mask_cell("欧阳测试", "NAME")

        self.assertEqual(call_count, 1)

    # ------------------------------------------------------------------
    # P0-5: NERDetector.get_instance() 多线程并发只初始化一次
    # ------------------------------------------------------------------
    def test_p0_5_ner_get_instance_thread_safe(self) -> None:
        prev_inst = NERDetector._instance
        NERDetector._instance = None
        init_calls = 0
        init_lock = threading.Lock()

        def fake_init(self_det) -> bool:
            nonlocal init_calls
            time.sleep(0.05)
            with init_lock:
                init_calls += 1
            return True

        results: list[NERDetector | None] = []
        results_lock = threading.Lock()
        barrier = threading.Barrier(8)

        def worker() -> None:
            barrier.wait()
            inst = NERDetector.get_instance()
            with results_lock:
                results.append(inst)

        try:
            with (
                patch("piimask.ner.is_ner_available", return_value=True),
                patch.object(NERDetector, "_init_model", fake_init),
            ):
                threads = [threading.Thread(target=worker) for _ in range(8)]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join(timeout=5)
        finally:
            NERDetector._instance = prev_inst

        self.assertEqual(init_calls, 1)
        self.assertEqual(len(results), 8)
        self.assertTrue(all(r is results[0] and r is not None for r in results))

    # ------------------------------------------------------------------
    # P0-6: 仅含混淆文件名段落/单元格还原 + file_meta/restored_steps 清理
    # ------------------------------------------------------------------
    def test_p0_6_filename_only_restore_across_docx_xlsx_csv(self) -> None:
        vault = Vault()
        masked_name = vault.register_file("客户原件合同.docx")
        self.assertEqual(masked_name, "masked_file_1.docx")
        masker = Masker(vault, use_ner=False, audit_ner=False)

        # DOCX（含正文段落与文本框/脚注等 XML 路径均可覆盖，此处测正文段落）
        docx_src = self.base / "in.docx"
        docx_dst = self.base / "out.docx"
        doc = Document()
        doc.add_paragraph(f"请审阅 {masked_name} 后反馈。")
        doc.save(str(docx_src))
        process(str(docx_src), str(docx_dst), masker, "restore", FileResult(str(docx_src), str(docx_dst), "docx", "restore"))
        self.assertIn("客户原件合同.docx", extract_all_text(str(docx_dst)))
        self.assertNotIn(masked_name, extract_all_text(str(docx_dst)))

        # XLSX
        xlsx_src = self.base / "in.xlsx"
        xlsx_dst = self.base / "out.xlsx"
        wb = Workbook()
        ws = wb.active
        ws["A1"] = f"附件：{masked_name}"
        wb.save(str(xlsx_src))
        process(str(xlsx_src), str(xlsx_dst), masker, "restore", FileResult(str(xlsx_src), str(xlsx_dst), "xlsx", "restore"))
        self.assertIn("客户原件合同.docx", extract_all_text(str(xlsx_dst)))

        # CSV
        csv_src = self.base / "in.csv"
        csv_dst = self.base / "out.csv"
        csv_src.write_text(f"文档,说明\n{masked_name},无占位符仅文件名\n", encoding="utf-8")
        process(str(csv_src), str(csv_dst), masker, "restore", FileResult(str(csv_src), str(csv_dst), "csv", "restore"))
        csv_out = csv_dst.read_text(encoding="utf-8")
        self.assertIn("客户原件合同.docx", csv_out)
        self.assertNotIn(masked_name, csv_out)

    def test_p0_6_cleanup_stale_data_prunes_file_meta_and_caps_restored_steps(self) -> None:
        data_dir = self.base / "cleanup_data"
        masked_dir = data_dir / "masked"
        masked_dir.mkdir(parents=True)

        existing_file = masked_dir / "masked_file_1.txt"
        existing_file.write_text("ok", encoding="utf-8")
        missing_file = masked_dir / "masked_file_2.txt"

        steps = {f"conv_{i}": i for i in range(250)}
        save_shared_state(
            {
                "attached_files": [],
                "restored_steps": steps,
                "recent_restored": [],
                "file_meta": {
                    "masked_file_1.txt": {"maskedPath": str(existing_file)},
                    "masked_file_2.txt": {"maskedPath": str(missing_file)},
                },
            },
            data_dir=data_dir,
        )

        cleanup_stale_data(data_dir=data_dir, masked_ttl_days=0, vault_ttl_days=0)
        state = load_shared_state(data_dir=data_dir)
        self.assertIn("masked_file_1.txt", state["file_meta"])
        self.assertNotIn("masked_file_2.txt", state["file_meta"])
        self.assertEqual(len(state["restored_steps"]), 200)
        self.assertNotIn("conv_0", state["restored_steps"])
        self.assertIn("conv_249", state["restored_steps"])


if __name__ == "__main__":
    unittest.main()
