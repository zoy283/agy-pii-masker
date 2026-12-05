"""P0 CRAP 优化验证单测：覆盖 DOCX 扩展文本、残留审计、NER 复核解析与过期数据清理。"""

from __future__ import annotations

import os
import sys
import tempfile
import time
import unittest
import zipfile
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from piimask.engine import Masker
from piimask.handlers import FileResult
from piimask.handlers.docx_handler import extract_docx_text, process_docx
from piimask.service import apply_ner_review
from piimask.session import (
    cleanup_stale_data,
    get_masked_dir,
    get_restored_dir,
    get_shared_state_path,
    get_shared_vault_path,
    load_shared_state,
    save_shared_state,
)
from piimask.vault import Vault


class TestDocxExtraCoverage(unittest.TestCase):
    """覆盖修订痕迹、文本框、批注及脚注/尾注在 extract/scan/mask/restore 下的处理。"""

    def _build_rich_docx(self, path: Path) -> None:
        from docx import Document
        from docx.oxml import parse_xml
        from docx.oxml.ns import nsdecls, qn
        from lxml import etree

        doc = Document()
        doc.add_paragraph("正文联系人张三，手机13812345678。")

        # 文本框（含段落文本与直接挂在 txbxContent 下的孤立 w:t）
        txbx_xml = (
            f'<w:p {nsdecls("w")}>'
            "  <w:r><w:pict><v:shape xmlns:v=\"urn:schemas-microsoft-com:vml\">"
            "    <v:textbox><w:txbxContent>"
            "      <w:p><w:r><w:t>文本框邮箱box_user@example.com</w:t></w:r></w:p>"
            "      <w:t>文本框孤立手机13911112222</w:t>"
            "    </w:txbxContent></v:textbox>"
            "  </v:shape></w:pict></w:r>"
            "</w:p>"
        )
        doc.element.body.append(parse_xml(txbx_xml))

        # 修订插入/删除（含具名作者与通用作者 admin）+ 孤立 w:delText
        rev_xml = (
            f'<w:p {nsdecls("w")}>'
            '  <w:ins w:id="1" w:author="王小明" w:date="2026-01-01T00:00:00Z">'
            "    <w:r><w:t>新增联系人王小明13722223333</w:t></w:r>"
            "  </w:ins>"
            '  <w:del w:id="2" w:author="李小红" w:date="2026-01-01T00:00:00Z">'
            "    <w:r><w:delText>删除电话13633334444</w:delText></w:r>"
            "  </w:del>"
            '  <w:ins w:id="3" w:author="admin" w:date="2026-01-01T00:00:00Z">'
            "    <w:r><w:t>通用作者段落</w:t></w:r>"
            "  </w:ins>"
            "  <w:r><w:delText>孤立删除邮箱orphan@example.com</w:delText></w:r>"
            "</w:p>"
        )
        doc.element.body.append(parse_xml(rev_xml))

        # 若 python-docx 版本支持 add_comment，则一并测试 doc.comments
        if hasattr(doc, "add_comment"):
            p_comment = doc.add_paragraph("批注锚点段落")
            if p_comment.runs:
                doc.add_comment(p_comment.runs, text="批注电话13544445555", author="赵批注")

        raw_docx = path.with_suffix(".raw.docx")
        doc.save(str(raw_docx))

        # 挂载 word/footnotes.xml 并注册关系与 Content_Types
        fn_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<w:footnotes xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            '  <w:footnote w:id="1">'
            "    <w:p><w:r><w:t>脚注联系人13455556666</w:t></w:r></w:p>"
            "    <w:t>脚注孤立邮箱fn_orphan@example.com</w:t>"
            "    <w:delText>脚注删除文本13366667777</w:delText>"
            "  </w:footnote>"
            "</w:footnotes>"
        )
        with zipfile.ZipFile(raw_docx, "r") as zin, zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zout:
            for item in zin.infolist():
                data = zin.read(item.filename)
                if item.filename == "[Content_Types].xml":
                    root = etree.fromstring(data)
                    ns = root.nsmap[None]
                    ov = etree.SubElement(root, f"{{{ns}}}Override")
                    ov.set("PartName", "/word/footnotes.xml")
                    ov.set(
                        "ContentType",
                        "application/vnd.openxmlformats-officedocument.wordprocessingml.footnotes+xml",
                    )
                    data = etree.tostring(root, xml_declaration=True, encoding="UTF-8")
                elif item.filename == "word/_rels/document.xml.rels":
                    root = etree.fromstring(data)
                    ns = root.nsmap[None]
                    rel = etree.SubElement(root, f"{{{ns}}}Relationship")
                    rel.set("Id", "rId99")
                    rel.set(
                        "Type",
                        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/footnotes",
                    )
                    rel.set("Target", "footnotes.xml")
                    data = etree.tostring(root, xml_declaration=True, encoding="UTF-8")
                zout.writestr(item, data)
            zout.writestr("word/footnotes.xml", fn_xml.encode("utf-8"))
        raw_docx.unlink(missing_ok=True)
        _ = qn

    def test_docx_extra_extract_scan_mask_restore(self) -> None:
        from docx import Document
        from docx.oxml.ns import qn

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            src = tmp_dir / "rich.docx"
            masked = tmp_dir / "masked.docx"
            restored = tmp_dir / "restored.docx"
            self._build_rich_docx(src)

            extracted = extract_docx_text(str(src))
            for expected in (
                "13812345678",
                "box_user@example.com",
                "13911112222",
                "13722223333",
                "13633334444",
                "orphan@example.com",
                "13455556666",
                "fn_orphan@example.com",
                "13366667777",
            ):
                self.assertIn(expected, extracted)

            vault = Vault()
            masker = Masker(vault, use_ner=False)

            scan_res = FileResult(src=str(src), dst="", fmt="docx", action="scan", size=src.stat().st_size)
            process_docx(str(src), "", masker, "scan", scan_res)
            self.assertGreater(scan_res.total, 0)

            mask_res = FileResult(src=str(src), dst=str(masked), fmt="docx", action="mask", size=src.stat().st_size)
            process_docx(str(src), str(masked), masker, "mask", mask_res)
            masked_text = extract_docx_text(str(masked))
            for secret in (
                "13812345678",
                "box_user@example.com",
                "13911112222",
                "13722223333",
                "13633334444",
                "orphan@example.com",
                "13455556666",
                "fn_orphan@example.com",
            ):
                self.assertNotIn(secret, masked_text)

            # 校验具名修订作者被脱敏，而通用作者 "admin" 保持不变
            masked_doc = Document(str(masked))
            authors: list[str] = []
            for part in masked_doc.part.package.iter_parts():
                el = getattr(part, "element", None)
                if el is None:
                    continue
                for tag in (qn("w:del"), qn("w:ins"), qn("w:comment")):
                    for node in el.iter(tag):
                        a = node.get(qn("w:author"))
                        if a:
                            authors.append(a)
            self.assertNotIn("王小明", authors)
            self.assertNotIn("李小红", authors)
            self.assertIn("admin", authors)

            restore_res = FileResult(
                src=str(masked), dst=str(restored), fmt="docx", action="restore", size=masked.stat().st_size
            )
            process_docx(str(masked), str(restored), masker, "restore", restore_res)
            restored_text = extract_docx_text(str(restored))
            for secret in (
                "13812345678",
                "box_user@example.com",
                "13911112222",
                "13722223333",
                "13633334444",
                "orphan@example.com",
                "13455556666",
                "fn_orphan@example.com",
            ):
                self.assertIn(secret, restored_text)


class TestEngineAuditCoverage(unittest.TestCase):
    """覆盖 Masker.audit 与 audit_split 全部类型与校验位分支。"""

    def test_audit_all_entity_branches_and_enabled_filter(self) -> None:
        m = Masker(Vault(), use_ner=False)
        text = " | ".join(
            [
                "110105199001011232",  # valid 18-digit IDCARD
                "110105199001011239",  # invalid checksum 18-digit IDCARD (suspect)
                "91330100MA27ABCDEL",  # valid 18-char USCC
                "21010519900101123X",  # 18-char alnum not starting with 159Y -> IDCARD suspect
                "13812345678",         # valid PHONE
                "6222021001112221",    # valid Luhn 16-digit BANKCARD
                "6222021001112229",    # invalid Luhn 16-digit BANKCARD (suspect)
                "110105710923582",     # valid 15-digit IDCARD
                "audit_case@example.com",  # EMAIL
            ]
        )
        hits = m.audit(text)
        self.assertIn(("IDCARD", "110105199001011232", True), hits)
        self.assertIn(("IDCARD", "110105199001011239", False), hits)
        self.assertIn(("USCC", "91330100MA27ABCDEL", True), hits)
        self.assertIn(("IDCARD", "21010519900101123X", False), hits)
        self.assertIn(("PHONE", "13812345678", True), hits)
        self.assertIn(("BANKCARD", "6222021001112221", True), hits)
        self.assertIn(("BANKCARD", "6222021001112229", False), hits)
        self.assertIn(("IDCARD", "110105710923582", True), hits)
        self.assertIn(("EMAIL", "audit_case@example.com", True), hits)

        confident, suspects = m.audit_split(text)
        self.assertEqual(len(confident), 6)
        self.assertEqual(suspects, 3)

        m_email_only = Masker(Vault(), use_ner=False, enabled_types={"EMAIL"})
        filtered = m_email_only.audit(text)
        self.assertEqual(filtered, [("EMAIL", "audit_case@example.com", True)])


class TestServiceApplyNerReviewCoverage(unittest.TestCase):
    """覆盖 apply_ner_review 校验异常、dict/list/传统参数与二次补脱敏。"""

    def test_apply_ner_review_validation_and_action_variants(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            masked_dir = root / "masked"
            masked_dir.mkdir()
            vault_path = root / "vault.json"
            wl_path = root / "whitelist.json"

            # 越权路径与不存在文件校验
            outside = root / "outside.txt"
            outside.write_text("x", encoding="utf-8")
            with self.assertRaises(ValueError):
                apply_ner_review(
                    {"maskedPath": str(outside), "maskedName": "outside.txt"},
                    masked_dir=masked_dir,
                    vault_path=vault_path,
                )

            missing = masked_dir / "missing.txt"
            with self.assertRaises(FileNotFoundError):
                apply_ner_review(
                    {"maskedPath": str(missing), "maskedName": "missing.txt"},
                    masked_dir=masked_dir,
                    vault_path=vault_path,
                )

            doc = masked_dir / "doc_1.txt"
            doc.write_text("项目单位：星辰智能有限公司，联系人：陈老师，内部代号：AlphaProject。", encoding="utf-8")
            base_item = {
                "maskedPath": str(doc),
                "maskedName": "doc_1.txt",
                "maskedCount": 1,
                "stats": {"PHONE": 1},
                "whitelisted": [],
                "nerAlerts": [
                    {"type": "ORG", "value": "星辰智能有限公司"},
                    {"type": "NAME", "value": "陈老师"},
                    {"type": "ORG", "value": "AlphaProject"},
                    {"type": "ORG", "value": "未处理公司"},
                    "invalid-non-dict",
                ],
            }

            # 1) dict 形态 actions + 混合传统参数
            res1 = apply_ner_review(
                base_item,
                masked_dir=masked_dir,
                vault_path=vault_path,
                whitelist_path=wl_path,
                actions={
                    "ignore": [{"type": "NAME", "value": "陈老师"}, "冗余忽略"],
                    "whitelist": [{"value": "AlphaProject"}],
                    "mask": [{"type": "ORG", "value": "星辰智能有限公司"}],
                },
                ignore_values=["不存在但合法"],
                whitelist_values=["额外白名单词"],
                mask_values=["冗余词"],
            )
            self.assertNotIn("星辰智能有限公司", doc.read_text(encoding="utf-8"))
            self.assertGreater(res1["maskedCount"], 1)
            self.assertIn("ORG", res1["stats"])
            self.assertIn("AlphaProject", res1["whitelisted"])
            self.assertIn("额外白名单词", res1["whitelisted"])
            self.assertEqual([a["value"] for a in res1["nerAlerts"]], ["未处理公司"])
            self.assertTrue(res1["pendingReview"])

            # 2) list 形态 actions + confirm_all=True
            res2 = apply_ner_review(
                res1,
                masked_dir=masked_dir,
                vault_path=vault_path,
                whitelist_path=wl_path,
                actions=[
                    "skip-non-dict",
                    {"action": "ignore", "value": ""},
                    {"action": "ignore", "type": "ORG", "value": "未处理公司"},
                    {"action": "whitelist", "value": "白名单二"},
                    {"action": "mask", "value": "不存在词"},
                ],
                confirm_all=True,
            )
            self.assertEqual(res2["nerAlerts"], [])
            self.assertFalse(res2["pendingReview"])
            self.assertIn("白名单二", res2["whitelisted"])


class TestSessionCleanupStaleDataCoverage(unittest.TestCase):
    """覆盖 cleanup_stale_data 对 masked/state/vault 的清理与 TTL=0 保护。"""

    def test_cleanup_stale_data_prunes_expired_and_preserves_restored(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            masked_dir = get_masked_dir(data_dir)
            restored_dir = get_restored_dir(data_dir)
            masked_dir.mkdir(parents=True, exist_ok=True)
            restored_dir.mkdir(parents=True, exist_ok=True)

            old_masked = masked_dir / "doc_old.txt"
            fresh_masked = masked_dir / "doc_fresh.txt"
            old_restored = restored_dir / "plain_old.txt"
            old_masked.write_text("old", encoding="utf-8")
            fresh_masked.write_text("fresh", encoding="utf-8")
            old_restored.write_text("keep", encoding="utf-8")

            old_ts = time.time() - 10 * 86400
            os.utime(old_masked, (old_ts, old_ts))
            os.utime(old_restored, (old_ts, old_ts))

            # state.json: 含已删除与仍存在的记录 + 超过 200 条 restored_steps
            state_path = get_shared_state_path(data_dir)
            steps = {f"step_{i}": {"ts": i} for i in range(210)}
            save_shared_state(
                {
                    "attached_files": [
                        {"maskedPath": str(masked_dir / "gone.txt")},
                        {"maskedPath": str(fresh_masked)},
                    ],
                    "file_meta": {
                        "gone": {"maskedPath": str(masked_dir / "gone.txt")},
                        "fresh": {"maskedPath": str(fresh_masked)},
                    },
                    "restored_steps": steps,
                },
                data_dir=data_dir,
            )
            self.assertTrue(state_path.is_file())

            # vault.json: 1 条 40 天前旧条目 + 1 条近期条目
            vault_path = get_shared_vault_path(data_dir)
            v = Vault()
            v.get_or_create("NAME", "旧人名")
            v.get_or_create("NAME", "新人名")
            v.entries[0]["last_used"] = (datetime.now() - timedelta(days=40)).isoformat(timespec="seconds")
            v.save(str(vault_path))

            stats = cleanup_stale_data(data_dir, masked_ttl_days=7, vault_ttl_days=30)
            self.assertEqual(stats["masked_removed"], 1)
            self.assertEqual(stats["vault_entries_removed"], 1)
            self.assertFalse(old_masked.exists())
            self.assertTrue(fresh_masked.exists())
            self.assertTrue(old_restored.exists())

            st = load_shared_state(data_dir)
            self.assertEqual(len(st["attached_files"]), 1)
            self.assertEqual(list(st["file_meta"].keys()), ["fresh"])
            self.assertEqual(len(st["restored_steps"]), 200)
            self.assertNotIn("step_0", st["restored_steps"])
            self.assertIn("step_209", st["restored_steps"])

            reloaded_v = Vault.load(str(vault_path))
            self.assertEqual(len(reloaded_v.entries), 1)
            self.assertEqual(reloaded_v.entries[0]["value"], "新人名")

            # TTL=0 时不执行任何删除
            noop = cleanup_stale_data(data_dir, masked_ttl_days=0, vault_ttl_days=0)
            self.assertEqual(noop, {"masked_removed": 0, "vault_entries_removed": 0, "vault_files_removed": 0})
            self.assertTrue(fresh_masked.exists())
