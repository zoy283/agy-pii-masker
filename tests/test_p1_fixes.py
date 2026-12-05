"""P1 阶段演进回归测试（对应 docs/roadmap.md P1-1 ~ P1-3）。"""

from __future__ import annotations

import base64
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from docx import Document
from docx.oxml import parse_xml
from docx.oxml.ns import nsdecls
from openpyxl import Workbook, load_workbook
from openpyxl.comments import Comment
from pptx import Presentation

from agy_plugin import mcp_server, post_invoc
from piimask.engine import Masker
from piimask.handlers import FileResult, extract_all_text, process
from piimask.vault import Vault
from piimask.wordlist import (
    add_whitelist_word as wl_add,
    load_blacklist,
    load_whitelist,
    remove_whitelist_word as wl_remove,
)


class TestP1Fixes(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    # ------------------------------------------------------------------
    # P1-1: wordlist 统一、whitelist 环境变量、MCP 黑名单与原子脱敏、UI 零 innerHTML
    # ------------------------------------------------------------------
    def test_p1_1_whitelist_env_and_mcp_blacklist_and_ui_security(self) -> None:
        wl_path = self.base / "wl.json"
        bl_path = self.base / "bl.json"
        data_dir = self.base / "mcp_data"
        data_dir.mkdir(parents=True)

        env = {
            "PII_MASKER_WHITELIST_PATH": str(wl_path),
            "PII_MASKER_BLACKLIST_PATH": str(bl_path),
            "PII_MASKER_DATA_DIR": str(data_dir),
        }
        with patch.dict(os.environ, env):
            self.assertTrue(wl_add("放行词A"))
            self.assertEqual(load_whitelist(), {"放行词A"})
            self.assertTrue(wl_remove("放行词A"))
            self.assertEqual(load_whitelist(), set())

            res_add = mcp_server._handle_tool_call("app_blacklist_add", {"word": "绝密代号Alpha"})
            self.assertFalse(res_add["isError"])
            self.assertEqual(res_add["structuredContent"]["blacklist"], ["绝密代号Alpha"])
            self.assertEqual(load_blacklist(), {"绝密代号Alpha"})

            state_res = mcp_server._handle_tool_call("app_get_state", {})
            self.assertEqual(state_res["structuredContent"]["blacklist"], ["绝密代号Alpha"])

            raw_bytes = "请核查 绝密代号Alpha 的进度。".encode("utf-8")
            up_res = mcp_server._handle_tool_call(
                "app_mask_upload",
                {
                    "filename": "note.txt",
                    "content_base64": base64.b64encode(raw_bytes).decode("ascii"),
                },
            )
            self.assertFalse(up_res["isError"])
            masked_path = Path(up_res["structuredContent"]["file"]["maskedPath"])
            masked_text = masked_path.read_text(encoding="utf-8")
            self.assertIn("[[CUSTOM_1]]", masked_text)
            self.assertNotIn("绝密代号Alpha", masked_text)

            res_rm = mcp_server._handle_tool_call("app_blacklist_remove", {"word": "绝密代号Alpha"})
            self.assertEqual(res_rm["structuredContent"]["blacklist"], [])

        ui_html = (ROOT / "agy_plugin" / "ui" / "app.html").read_text(encoding="utf-8")
        self.assertNotIn("innerHTML", ui_html)
        self.assertIn("app_blacklist_add", ui_html)
        self.assertIn("app_blacklist_remove", ui_html)
        self.assertIn('id="blForm"', ui_html)

    # ------------------------------------------------------------------
    # P1-2: DOCX 跨 run 文本框、XLSX 表名/批注/页眉/公式提示、PPTX 样式保留与 KV 表
    # ------------------------------------------------------------------
    def test_p1_2_docx_cross_run_textbox(self) -> None:
        src = self.base / "box.docx"
        masked = self.base / "box_masked.docx"
        restored = self.base / "box_restored.docx"

        doc = Document()
        p = doc.add_paragraph()
        txbx_xml = (
            f'<w:drawing {nsdecls("w", "wp", "a", "pic")} '
            f'xmlns:wps="http://schemas.microsoft.com/office/word/2010/wordprocessingShape">'
            f'<wp:inline><a:graphic><a:graphicData><wps:wsp><wps:txbx>'
            f'<w:txbxContent><w:p>'
            f'<w:r><w:t>联系人：张</w:t></w:r>'
            f'<w:r><w:t>三，手机13812345678</w:t></w:r>'
            f'</w:p></w:txbxContent>'
            f'</wps:txbx></wps:wsp></a:graphicData></a:graphic></wp:inline></w:drawing>'
        )
        p._p.append(parse_xml(txbx_xml))
        doc.save(str(src))

        vault = Vault()
        masker = Masker(vault, use_ner=False, audit_ner=False)
        res = FileResult(str(src), str(masked), "docx", "mask")
        process(str(src), str(masked), masker, "mask", res)

        masked_doc = Document(str(masked))
        xml_str = masked_doc.element.xml
        self.assertNotIn("13812345678", xml_str)
        self.assertNotIn("张三", xml_str)
        self.assertIn("[[NAME_", xml_str)
        self.assertIn("[[PHONE_", xml_str)

        res_r = FileResult(str(masked), str(restored), "docx", "restore")
        process(str(masked), str(restored), masker, "restore", res_r)
        restored_xml = Document(str(restored)).element.xml
        self.assertIn("张", restored_xml)
        self.assertIn("13812345678", restored_xml)

    def test_p1_2_xlsx_sheet_title_comment_header_and_formula_note(self) -> None:
        src = self.base / "sec.xlsx"
        masked = self.base / "sec_masked.xlsx"
        restored = self.base / "sec_restored.xlsx"

        wb = Workbook()
        ws = wb.active
        ws.title = "星辰科技有限公司汇总"
        ws["A1"] = "普通项"
        ws["A1"].comment = Comment("联系手机13900001111", "李四")
        ws["B1"] = '="甲方：杭州远航科技有限公司"'
        ws.oddHeader.center.text = "编制单位：杭州远航科技有限公司"
        wb.save(str(src))

        vault = Vault()
        masker = Masker(vault, use_ner=False, audit_ner=False)
        res = FileResult(str(src), str(masked), "xlsx", "mask")
        process(str(src), str(masked), masker, "mask", res)

        mwb = load_workbook(str(masked))
        mws = mwb.worksheets[0]
        self.assertNotIn("星辰科技有限公司", mws.title)
        self.assertIn("【ORG_", mws.title)
        self.assertNotIn("13900001111", mws["A1"].comment.text)
        self.assertNotIn("李四", mws["A1"].comment.author)
        self.assertNotIn("杭州远航科技有限公司", mws.oddHeader.center.text)
        self.assertTrue(any("公式内含" in n for n in res.notes))

        res_r = FileResult(str(masked), str(restored), "xlsx", "restore")
        process(str(masked), str(restored), masker, "restore", res_r)
        rwb = load_workbook(str(restored))
        rws = rwb.worksheets[0]
        self.assertEqual(rws.title, "星辰科技有限公司汇总")
        self.assertIn("13900001111", rws["A1"].comment.text)
        self.assertEqual(rws["A1"].comment.author, "李四")
        self.assertIn("杭州远航科技有限公司", rws.oddHeader.center.text)

    def test_p1_2_pptx_preserves_run_formatting_and_kv_table(self) -> None:
        src = self.base / "deck.pptx"
        masked = self.base / "deck_masked.pptx"
        restored = self.base / "deck_restored.pptx"

        prs = Presentation()
        slide = prs.slides.add_slide(prs.slide_layouts[5])
        tb = slide.shapes.add_textbox(100000, 100000, 5000000, 1000000)
        p = tb.text_frame.paragraphs[0]
        r1 = p.add_run()
        r1.text = "普通前缀 "
        r1.font.bold = False
        r2 = p.add_run()
        r2.text = "手机13811112222"
        r2.font.bold = True

        tbl_shape = slide.shapes.add_table(2, 2, 100000, 1200000, 5000000, 1000000)
        tbl = tbl_shape.table
        tbl.cell(0, 0).text = "姓名"
        tbl.cell(0, 1).text = "欧阳测试"
        tbl.cell(1, 0).text = "单位名称"
        tbl.cell(1, 1).text = "杭州明珠置业有限公司"
        prs.save(str(src))

        vault = Vault()
        masker = Masker(vault, use_ner=False, audit_ner=False)
        res = FileResult(str(src), str(masked), "pptx", "mask")
        process(str(src), str(masked), masker, "mask", res)

        mprs = Presentation(str(masked))
        mp = mprs.slides[0].shapes[1].text_frame.paragraphs[0]
        self.assertEqual(mp.runs[0].text, "普通前缀 ")
        self.assertFalse(mp.runs[0].font.bold)
        self.assertTrue(mp.runs[1].text.startswith("手机[[PHONE_"))
        self.assertTrue(mp.runs[1].font.bold)

        mtbl = mprs.slides[0].shapes[2].table
        self.assertTrue(mtbl.cell(0, 1).text.startswith("[[NAME_"))
        self.assertTrue(mtbl.cell(1, 1).text.startswith("[[ORG_"))

        res_r = FileResult(str(masked), str(restored), "pptx", "restore")
        process(str(masked), str(restored), masker, "restore", res_r)
        r_text = extract_all_text(str(restored))
        self.assertIn("13811112222", r_text)
        self.assertIn("欧阳测试", r_text)
        self.assertIn("杭州明珠置业有限公司", r_text)

    # ------------------------------------------------------------------
    # P1-3: PostInvocation 逆向分块读取大 transcript_full.jsonl
    # ------------------------------------------------------------------
    def test_p1_3_post_invoc_backwards_transcript_reader(self) -> None:
        t_full = self.base / "transcript_full.jsonl"
        t_compact = self.base / "transcript.jsonl"
        t_compact.write_text("", encoding="utf-8")

        filler = "历史对话填充内容_" * 40
        with open(t_full, "w", encoding="utf-8") as fh:
            for i in range(1500):
                fh.write(json.dumps({"type": "USER_INPUT", "step_index": i * 2, "content": f"q{i}"}) + "\n")
                fh.write(json.dumps({"type": "PLANNER_RESPONSE", "step_index": i * 2 + 1, "content": filler}) + "\n")
            fh.write(json.dumps({"type": "USER_INPUT", "step_index": 9000, "content": "final"}) + "\n")
            fh.write(
                json.dumps(
                    {
                        "type": "PLANNER_RESPONSE",
                        "step_index": 9001,
                        "content": "这是最后一轮 [[NAME_1]] 回复。",
                    },
                    ensure_ascii=False,
                )
                + "\n"
            )

        t0 = time.perf_counter()
        turn_steps = post_invoc._load_last_turn_steps(str(t_compact), chunk_size=4096)
        elapsed_ms = (time.perf_counter() - t0) * 1000

        self.assertEqual(len(turn_steps), 1)
        self.assertEqual(turn_steps[0]["step_index"], 9001)
        self.assertIn("[[NAME_1]]", turn_steps[0]["content"])
        self.assertLess(elapsed_ms, 500.0)

    def test_xlsx_org_column_personal_name_fallback(self) -> None:
        """收款单位等 ORG 列中混入 2~3 字姓氏开头的个人姓名时，不开 NER 也应降级为 NAME 脱敏。"""
        src = self.base / "org_person.xlsx"
        masked = self.base / "org_person_masked.xlsx"

        wb = Workbook()
        ws = wb.active
        ws.title = "明细"
        ws.append(["序号", "内容摘要", "收款单位", "发票代码", "金额"])
        ws.append([1, "代垫款", "杭州测试科技有限公司", "3300191130", 1000])
        ws.append([2, "个人报销", "郑义美", "3300191131", 34065])
        ws.append([3, "其他", "高明", "3300191132", 200])
        ws.append([4, "空值", "无", "3300191133", 0])
        ws.append([5, "标签", "合计", "3300191134", 35265])
        wb.save(str(src))

        vault = Vault()
        masker = Masker(vault, use_ner=False, audit_ner=False, whitelist=set(), blacklist=set())
        res = FileResult(str(src), str(masked), "xlsx", "mask")
        process(str(src), str(masked), masker, "mask", res)

        mwb = load_workbook(str(masked))
        mws = mwb["明细"]
        self.assertTrue(str(mws["C2"].value).startswith("[[ORG_"))
        self.assertEqual(mws["C3"].value, "[[NAME_1]]")
        self.assertEqual(mws["C4"].value, "高明")
        self.assertEqual(mws["C5"].value, "无")
        self.assertEqual(mws["C6"].value, "合计")
        self.assertEqual(masker.restore_text(mws["C3"].value), "郑义美")


if __name__ == "__main__":
    unittest.main()
