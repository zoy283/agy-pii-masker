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

    def test_wordlist_regex_support(self) -> None:
        """黑白名单支持 re:/regex:/...//i 正则语法，黑名单优先级高于白名单，非法正则不崩溃。"""
        from piimask.wordlist import parse_wordlist_entry, validate_wordlist_entry

        self.assertIsNone(validate_wordlist_entry("普通词条"))
        self.assertIsNone(validate_wordlist_entry("re:HT-\\d{4}"))
        self.assertIsNone(validate_wordlist_entry("regex:proj_[a-z]+"))
        self.assertIsNone(validate_wordlist_entry("/secret-\\d+/i"))
        self.assertIsNotNone(validate_wordlist_entry("re:"))
        self.assertIsNotNone(validate_wordlist_entry("re:[unclosed"))
        self.assertIsNotNone(validate_wordlist_entry("//i"))
        self.assertFalse(parse_wordlist_entry("//")[0])
        self.assertFalse(parse_wordlist_entry("A+级(测试)")[0])

        # 1) 黑名单正则（re:/regex:/...//i）+ 字面量元字符 + 已脱敏占位符保护 + 还原
        vault = Vault()
        m_bl = Masker(
            vault,
            use_ner=False,
            audit_ner=False,
            whitelist=set(),
            blacklist={"re:HT-\\d{4}-\\d{2}", "regex:PRJ_[A-Z]+", "/secret-\\d+/i", "A+级(测试)"},
        )
        raw = "合同 HT-2025-01、代号 PRJ_ALPHA、口令 Secret-99 与 A+级(测试)，另有 [[CUSTOM_99]]。"
        res = m_bl.mask_text(raw)
        self.assertIn("[[CUSTOM_1]]", res.text)
        self.assertNotIn("HT-2025-01", res.text)
        self.assertNotIn("PRJ_ALPHA", res.text)
        self.assertNotIn("Secret-99", res.text)
        self.assertNotIn("A+级(测试)", res.text)
        self.assertIn("[[CUSTOM_99]]", res.text)
        self.assertEqual(m_bl.restore_text(res.text), raw)

        # mask_cell 黑名单正则强制 CUSTOM
        cell_res = m_bl.mask_cell("HT-2025-88", "PROJCODE")
        self.assertTrue(cell_res.text.startswith("[[CUSTOM_"))

        # 2) 白名单正则放行 + 黑名单优先级高于白名单
        m_wl = Masker(
            Vault(),
            use_ner=False,
            audit_ner=False,
            whitelist={"re:^杭州.*示范区$", "/1380000\\d{4}/"},
            blacklist={"/13800009999/"},
        )
        txt = "地点：杭州测试示范区；测试号13800001234；特例13800009999。"
        res_wl = m_wl.mask_text(txt)
        self.assertIn("13800001234", res_wl.text)
        self.assertNotIn("13800009999", res_wl.text)
        self.assertIn("[[CUSTOM_", res_wl.text)
        self.assertEqual(m_wl.mask_cell("杭州测试示范区", "ADDRESS").text, "杭州测试示范区")
        self.assertTrue(any(val == "13800001234" for _, val in m_wl.whitelisted_hits))

        # 3) 非法正则不导致 Masker 崩溃，正常完成其余脱敏
        m_bad = Masker(
            Vault(),
            use_ner=False,
            audit_ner=False,
            whitelist={"re:[unclosed", "re:"},
            blacklist={"re:[bad", "绝密X"},
        )
        res_bad = m_bad.mask_text("绝密X 与 13911112222")
        self.assertNotIn("绝密X", res_bad.text)
        self.assertNotIn("13911112222", res_bad.text)

    def test_xlsx_partial_token_cell_remasking(self) -> None:
        """含局部占位符的混合单元格（如 项目编码：Z... 项目名称：[[PROJECT_1]]）应继续走自由文本脱敏。"""
        src = self.base / "partial_tok.xlsx"
        masked = self.base / "partial_tok_masked.xlsx"

        wb = Workbook()
        ws = wb.active
        ws.title = "底稿"
        ws["A1"] = "底稿"
        ws["A2"] = "项目编码：Z33068320220023          项目名称：[[PROJECT_1]]          金额单位:人民币元"
        ws.append(["序号", "收款单位", "发票代码"])
        ws.append([1, "[[ORG_1]]", "3300191130"])
        wb.save(str(src))

        masker = Masker(
            Vault(),
            use_ner=False,
            audit_ner=False,
            whitelist=set(),
            blacklist={"/(?<![A-Za-z0-9])Z\\d{6}(?:19|20)\\d{6}(?![A-Za-z0-9])/i"},
        )
        res = FileResult(str(src), str(masked), "xlsx", "mask")
        process(str(src), str(masked), masker, "mask", res)

        mwb = load_workbook(str(masked))
        mws = mwb["底稿"]
        a2_val = str(mws["A2"].value)
        self.assertNotIn("Z33068320220023", a2_val)
        self.assertIn("[[CUSTOM_1]]", a2_val)
        self.assertIn("[[PROJECT_1]]", a2_val)
        self.assertEqual(mws["B4"].value, "[[ORG_1]]")

    def test_xlsx_external_links_mask_restore_and_extract(self) -> None:
        """xl/externalLinks/externalLink*.xml 中的缓存值应支持脱敏、还原与文本提取，并保留原命名空间。"""
        import zipfile

        src = self.base / "extlink.xlsx"
        masked = self.base / "extlink_masked.xlsx"
        restored = self.base / "extlink_restored.xlsx"

        wb = Workbook()
        ws = wb.active
        ws.title = "底稿"
        ws["A1"] = "外链测试"
        wb.save(str(src))
        wb.close()

        ext_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<externalLink xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" '
            'xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006" mc:Ignorable="x14">'
            '<externalBook r:id="rId1">'
            '<sheetNames><sheetName val="T20000审核结论表"/></sheetNames>'
            '<sheetDataSet><sheetData sheetId="0"><row r="5">'
            '<cell r="B5" t="str"><v>[[PROJECT_1]]</v></cell>'
            '<cell r="H5" t="str"><v>Z33068320220023</v></cell>'
            '</row></sheetData></sheetDataSet>'
            '</externalBook></externalLink>'
        )
        ext_rels_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/externalLinkPath" '
            'Target="source.xlsx" TargetMode="External"/></Relationships>'
        )
        tmp_zip = self.base / "extlink_tmp.xlsx"
        with zipfile.ZipFile(str(src), "r") as zin, zipfile.ZipFile(
            str(tmp_zip), "w", compression=zipfile.ZIP_DEFLATED
        ) as zout:
            for item in zin.infolist():
                data = zin.read(item.filename)
                if item.filename == "[Content_Types].xml":
                    ct = data.decode("utf-8").replace(
                        "</Types>",
                        '<Override PartName="/xl/externalLinks/externalLink1.xml" '
                        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.externalLink+xml"/></Types>',
                    )
                    data = ct.encode("utf-8")
                elif item.filename == "xl/_rels/workbook.xml.rels":
                    rels = data.decode("utf-8").replace(
                        "</Relationships>",
                        '<Relationship Id="rId99" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/externalLink" '
                        'Target="externalLinks/externalLink1.xml"/></Relationships>',
                    )
                    data = rels.encode("utf-8")
                elif item.filename == "xl/workbook.xml":
                    wb_xml = data.decode("utf-8").replace(
                        "</sheets>",
                        '</sheets><externalReferences><externalReference '
                        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" '
                        'r:id="rId99"/></externalReferences>',
                    )
                    data = wb_xml.encode("utf-8")
                zout.writestr(item, data)
            zout.writestr("xl/externalLinks/externalLink1.xml", ext_xml.encode("utf-8"))
            zout.writestr("xl/externalLinks/_rels/externalLink1.xml.rels", ext_rels_xml.encode("utf-8"))
        os.replace(tmp_zip, src)

        self.assertIn("Z33068320220023", extract_all_text(str(src)))

        masker = Masker(
            Vault(),
            use_ner=False,
            audit_ner=False,
            whitelist=set(),
            blacklist={"/(?<![A-Za-z0-9])Z\\d{6}(?:19|20)\\d{6}(?![A-Za-z0-9])/i"},
        )
        res_m = FileResult(str(src), str(masked), "xlsx", "mask")
        process(str(src), str(masked), masker, "mask", res_m)

        with zipfile.ZipFile(str(masked), "r") as zf:
            masked_ext = zf.read("xl/externalLinks/externalLink1.xml").decode("utf-8")
        self.assertNotIn("Z33068320220023", masked_ext)
        self.assertIn("<v>[[CUSTOM_1]]</v>", masked_ext)
        self.assertIn("<v>[[PROJECT_1]]</v>", masked_ext)

        # 验证 _process_xlsx_external_links 原样保留外链 XML 中的命名空间属性
        from piimask.handlers.xlsx_handler import _process_xlsx_external_links

        raw_only = self.base / "extlink_raw_ns.xlsx"
        with zipfile.ZipFile(str(raw_only), "w", compression=zipfile.ZIP_DEFLATED) as zout:
            zout.writestr("xl/externalLinks/externalLink1.xml", ext_xml.encode("utf-8"))
        _process_xlsx_external_links(
            str(raw_only),
            Masker(Vault(), use_ner=False, audit_ner=False, whitelist=set(), blacklist={"Z33068320220023"}),
            "mask",
            FileResult(str(raw_only), str(raw_only), "xlsx", "mask"),
        )
        with zipfile.ZipFile(str(raw_only), "r") as zf:
            raw_masked_ext = zf.read("xl/externalLinks/externalLink1.xml").decode("utf-8")
        self.assertIn('mc:Ignorable="x14"', raw_masked_ext)
        self.assertIn("<v>[[CUSTOM_1]]</v>", raw_masked_ext)

        # 确保重写后的 xlsx 仍可被 openpyxl 正常加载
        check_wb = load_workbook(str(masked))
        check_wb.close()

        res_r = FileResult(str(masked), str(restored), "xlsx", "restore")
        process(str(masked), str(restored), masker, "restore", res_r)
        with zipfile.ZipFile(str(restored), "r") as zf:
            restored_ext = zf.read("xl/externalLinks/externalLink1.xml").decode("utf-8")
        self.assertIn("<v>Z33068320220023</v>", restored_ext)
        self.assertIn("<v>[[PROJECT_1]]</v>", restored_ext)


if __name__ == "__main__":
    unittest.main()
