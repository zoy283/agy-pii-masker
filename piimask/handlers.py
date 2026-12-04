"""文件处理器：按格式读取 -> 扫描/脱敏/还原 -> 写回。

支持：
* 纯文本族：txt / md / csv / json / log / 代码 / 配置 ...
* Word：.docx（正文、表格按列识别、页眉页脚、文档属性）
* Excel：.xlsx / .xlsm（按表头识别整列隐私，单元格级处理）
* PDF：抽取文字层生成 .txt 转录稿（原 PDF 不离开本地，上传用转录稿）
"""

from __future__ import annotations

import codecs
import csv
import io
import os
import re
import tempfile
import warnings
import zipfile
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from .engine import Masker, consolidate_ner_alerts
from .office_bridge import LEGACY_OFFICE_MAP, convert_legacy_office, target_modern_ext
from .rules import is_token, looks_like_name

warnings.filterwarnings("ignore", module="openpyxl")

TEXT_EXTS = {
    ".txt", ".md", ".markdown", ".log", ".json", ".jsonl", ".xml", ".yaml", ".yml",
    ".ini", ".cfg", ".conf", ".properties", ".sql", ".html", ".htm", ".py", ".js",
    ".ts", ".tsx", ".jsx", ".java", ".go", ".rs", ".cs", ".c", ".h", ".cpp", ".ps1",
    ".sh", ".bat", ".tex", ".rst", ".toml", ".env", ".srt", ".vtt",
}
CSV_EXTS = {".csv", ".tsv"}
DOCX_EXTS = {".docx"}
XLSX_EXTS = {".xlsx", ".xlsm"}
PPTX_EXTS = {".pptx"}
PDF_EXTS = {".pdf"}
LEGACY_OFFICE_EXTS = set(LEGACY_OFFICE_MAP.keys())

ALL_EXTS = TEXT_EXTS | CSV_EXTS | DOCX_EXTS | XLSX_EXTS | PPTX_EXTS | PDF_EXTS | LEGACY_OFFICE_EXTS

# 表头 -> 隐私类型（顺序敏感：先匹配更具体的）
HEADER_RULES: Tuple[Tuple[Tuple[str, ...], str], ...] = (
    (("统一社会信用代码", "信用代码", "纳税人识别号", "税号", "税务登记号"), "USCC"),
    (("身份证", "证件号码", "证件号"), "IDCARD"),
    (("护照",), "PASSPORT"),
    (("发票代码",), "INVOICECODE"),
    (("发票号码",), "INVOICENO"),
    (("税务机关代码", "税务机构代码"), "TAXCODE"),
    (("投资项目代码", "项目编码", "项目代码"), "PROJCODE"),
    (("产权证", "不动产权", "房产证", "房产编号", "房源编号", "税源编号"), "PROPERTY"),
    (("许可证", "营业执照"), "LICENSE"),
    (("税务机关", "税务局", "税务所"), "TAXORG"),
    (("银行卡", "银行账号", "账号", "账户", "卡号"), "BANKCARD"),
    (("开户行", "开户银行"), "BANKNAME"),
    (("邮箱", "email", "e-mail", "电子邮件"), "EMAIL"),
    (("手机", "电话", "联系方式", "联系电话"), "PHONE"),
    (("地址", "住址", "通讯地址", "联系地址"), "ADDRESS"),
    (("车牌", "牌照"), "PLATE"),
    (("公司", "单位", "企业名称", "客户名称", "供应商名称", "纳税人名称", "机构名称"), "ORG"),
    (("姓名", "名字", "联系人", "负责人", "法定代表人", "法人", "户名", "经办人", "审核人", "复核人", "签字人", "申请人", "收款人", "付款人", "委托人", "办税员"), "NAME"),
)

_EMPTY_MARKERS = {"", "无", "暂无", "-", "--", "/", "n/a", "na", "null", "none", "nan"}
_PERSON_ATTRS = {"author", "last_modified_by", "creator", "lastModifiedBy"}
_GENERIC_AUTHORS = {"admin", "administrator", "user", "microsoft", "wps", "office", "unknown", "openpyxl", "python-docx"}


_NON_PII_HEADER_SUFFIXES = (
    "数据", "情况", "金额", "面积", "比例", "合计", "小计", "单价",
    "税率", "征收率", "方法", "规模", "日期", "时间", "报告", "是否",
)


def classify_header(text: object) -> Optional[str]:
    h = re.sub(r"[\s（）()【】\[\]·•:：]", "", str(text)).lower()
    if not h:
        return None
    if h.startswith("是否") or h.endswith(_NON_PII_HEADER_SUFFIXES):
        return None
    for keys, type_ in HEADER_RULES:
        for k in keys:
            if k in h:
                return type_
    # 组合判断：发票(凭据)代码 / 发票(凭据)号码 这类带括号的写法
    if ("发票" in h or "票据" in h) and "代码" in h:
        return "INVOICECODE"
    if ("发票" in h or "票据" in h) and "号码" in h:
        return "INVOICENO"
    if "税务" in h and "代码" in h:
        return "TAXCODE"
    if "不动产" in h and "单元" in h:
        return "PROPERTY"
    if "项目" in h and "代码" in h:
        return "PROJCODE"
    if "项目" in h and "名称" in h:
        return "PROJECT"
    return None


def _looks_like_header(cells: Sequence[object]) -> bool:
    """表头行特征：都是短文本，且不含长数字或已脱敏占位符（排除把数据行误判成表头）。"""
    values = [str(c).strip() for c in cells if c is not None and str(c).strip()]
    if not values:
        return False
    for v in values:
        if is_token(v) or "[[" in v:
            return False
        if v.count("\n") > 1 or len(v.replace("\n", "")) > 14 or re.search(r"\d{4,}", v):
            return False
    return True


@dataclass
class FileResult:
    src: str
    dst: str
    fmt: str
    action: str
    stats: Dict[str, int] = field(default_factory=dict)
    residual: List[Tuple[str, str]] = field(default_factory=list)
    ner_alerts: List[Tuple[str, str]] = field(default_factory=list)
    whitelisted: List[Tuple[str, str]] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    ms: float = 0.0
    size: int = 0
    restored: int = 0
    missing: int = 0
    missing_tokens: List[str] = field(default_factory=list)
    suspect: int = 0

    @property
    def total(self) -> int:
        return sum(self.stats.values())


# ---------------------------------------------------------------------------
# 基础 IO
# ---------------------------------------------------------------------------


def decode_bytes(data: bytes) -> Tuple[str, str]:
    if data.startswith(codecs.BOM_UTF8):
        return data.decode("utf-8-sig"), "utf-8-sig"
    for enc in ("utf-8", "gb18030"):
        try:
            return data.decode(enc), enc
        except UnicodeDecodeError:
            continue
    return data.decode("latin-1"), "latin-1"


def read_text(path: str) -> Tuple[str, str]:
    with open(path, "rb") as fh:
        data = fh.read()
    return decode_bytes(data)


def write_text(path: str, text: str, encoding: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding=encoding, newline="") as fh:
        fh.write(text)


def looks_binary(data: bytes) -> bool:
    return b"\x00" in data[:8192]


def _scan_text(text: str, masker: Masker, res: FileResult) -> None:
    for _, _, type_ in masker.detect(text):
        res.stats[type_] = res.stats.get(type_, 0) + 1


def _audit(text: str, masker: Masker, res: FileResult) -> None:
    """脱敏后自检：高置信残留进 residual（会阻断），低置信只计数提示，NER 二次审查记录 alerts。"""
    confident, suspects = masker.audit_split(text)
    if confident:
        res.residual.extend(confident)
    if suspects:
        res.suspect += suspects
    ner_hits = masker.audit_ner_entities(text)
    if ner_hits:
        seen_alerts = set(res.ner_alerts)
        for item in ner_hits:
            if item not in seen_alerts:
                seen_alerts.add(item)
                res.ner_alerts.append(item)
    if masker.whitelisted_hits:
        res.whitelisted.extend(masker.whitelisted_hits)
        masker.whitelisted_hits = []


def _finalize_ner_alerts(res: FileResult, masker: Masker) -> None:
    if res.ner_alerts:
        res.ner_alerts = consolidate_ner_alerts(
            res.ner_alerts,
            masked_compacts=masker._masked_compact_set(),
        )


_EMBEDDED_IMAGE_EXTS = (
    ".png", ".jpg", ".jpeg", ".bmp", ".gif", ".tif", ".tiff", ".webp", ".emf", ".wmf",
)


def _embedded_image_note(count: int) -> str:
    return f"文档包含 {count} 张内嵌图片（未自动脱敏，请人工核查是否含证照/印章/截图）"


def _count_zip_media_images(src: str, prefix: str) -> int:
    try:
        with zipfile.ZipFile(src, "r") as zf:
            found = {
                name.lower()
                for name in zf.namelist()
                if name.lower().startswith(prefix) and name.lower().endswith(_EMBEDDED_IMAGE_EXTS)
            }
            return len(found)
    except Exception:
        return 0


def _count_pdf_images(reader) -> int:
    seen_refs: set[Tuple[int, int]] = set()
    inline_or_direct = 0

    def _walk_xobjects(resources, depth: int = 0) -> None:
        nonlocal inline_or_direct
        if not resources or depth > 2:
            return
        try:
            res_obj = resources.get_object() if hasattr(resources, "get_object") else resources
            xobjs = res_obj.get("/XObject") if hasattr(res_obj, "get") else None
            if not xobjs:
                return
            xobjs_dict = xobjs.get_object() if hasattr(xobjs, "get_object") else xobjs
            for _, raw_ref in xobjs_dict.items():
                ref_key = None
                idnum = getattr(raw_ref, "idnum", None)
                gen = getattr(raw_ref, "generation", 0)
                if idnum is not None:
                    ref_key = (int(idnum), int(gen or 0))
                obj = raw_ref.get_object() if hasattr(raw_ref, "get_object") else raw_ref
                subtype = str(obj.get("/Subtype", "")) if hasattr(obj, "get") else ""
                if subtype == "/Image":
                    if ref_key is not None:
                        seen_refs.add(ref_key)
                    else:
                        inline_or_direct += 1
                elif subtype == "/Form" and hasattr(obj, "get"):
                    _walk_xobjects(obj.get("/Resources"), depth + 1)
        except Exception:
            return

    try:
        for page in reader.pages:
            _walk_xobjects(page.get("/Resources"))
    except Exception:
        return len(seen_refs) + inline_or_direct
    return len(seen_refs) + inline_or_direct


# ---------------------------------------------------------------------------
# 文本族
# ---------------------------------------------------------------------------


def process_text(src: str, dst: str, masker: Masker, action: str, res: FileResult) -> None:
    text, enc = read_text(src)
    if action == "scan":
        _scan_text(text, masker, res)
        return
    if action == "mask":
        masker.preseed_document_terms(text)
        try:
            out = masker.mask_text(text, res.stats).text
            _audit(out, masker, res)
        finally:
            masker.clear_document_terms()
    else:
        out = masker.restore_text(text)
    write_text(dst, out, enc)


# ---------------------------------------------------------------------------
# CSV / TSV
# ---------------------------------------------------------------------------

_CSV_DELIMS = ",;\t|"


def _read_csv(src: str) -> Tuple[List[List[str]], str, str, object]:
    text, enc = read_text(src)
    sample = text[:8192]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=_CSV_DELIMS)
    except csv.Error:
        dialect = csv.excel_tab if src.lower().endswith(".tsv") else csv.excel
    rows = list(csv.reader(io.StringIO(text, newline=""), dialect))
    return rows, enc, text, dialect


def process_csv(src: str, dst: str, masker: Masker, action: str, res: FileResult) -> None:
    rows, enc, text, dialect = _read_csv(src)
    if not rows:
        if action != "scan":
            write_text(dst, text, enc)
        return

    col_types = [classify_header(c) for c in rows[0]]
    header_ok = any(col_types)

    if action == "scan":
        for r, row in enumerate(rows):
            for c, cell in enumerate(row):
                if not cell:
                    continue
                t = col_types[c] if c < len(col_types) else None
                if t and r > 0 and cell.strip().lower() not in _EMPTY_MARKERS and not is_token(cell.strip()):
                    res.stats[t] = res.stats.get(t, 0) + 1
                else:
                    _scan_text(cell, masker, res)
        return

    if not header_ok:
        if action == "mask":
            masker.preseed_document_terms(text)
            try:
                out = masker.mask_text(text, res.stats).text
                _audit(out, masker, res)
                _finalize_ner_alerts(res, masker)
            finally:
                masker.clear_document_terms()
        else:
            out = masker.restore_text(text)
        write_text(dst, out, enc)
        res.notes.append("未识别到表头，按纯文本处理")
        return

    lineterm = "\r\n" if "\r\n" in text else "\n"
    if action == "mask":
        masker.preseed_document_terms(text)
        try:
            for r, row in enumerate(rows):
                for c, cell in enumerate(row):
                    if not cell:
                        continue
                    t = col_types[c] if c < len(col_types) else None
                    if t and r > 0 and cell.strip().lower() not in _EMPTY_MARKERS and not is_token(cell.strip()):
                        row[c] = masker.mask_cell(cell, t, res.stats).text
                    else:
                        masked = masker.mask_text(cell, res.stats).text
                        if masked != cell:
                            row[c] = masked
            buf = io.StringIO(newline="")
            csv.writer(buf, dialect=dialect, lineterminator=lineterm).writerows(rows)
            out = buf.getvalue()
            _audit(out, masker, res)
        finally:
            masker.clear_document_terms()
    else:
        for row in rows:
            for c, cell in enumerate(row):
                if cell and masker.needs_restore(cell):
                    row[c] = masker.restore_text(cell)
        buf = io.StringIO(newline="")
        csv.writer(buf, dialect=dialect, lineterminator=lineterm).writerows(rows)
        out = buf.getvalue()
    write_text(dst, out, enc)


# ---------------------------------------------------------------------------
# Word
# ---------------------------------------------------------------------------


def _all_paragraphs(doc) -> Iterable:
    """抽取全部段落（含表格、页眉页脚），供文本提取/审计使用。"""
    def gen(obj):
        if obj is None:
            return
        for p in obj.paragraphs:
            if p.runs:
                yield p
        for table in getattr(obj, "tables", []):
            for row in table.rows:
                for cell in row.cells:
                    yield from gen(cell)

    yield from gen(doc)
    for section in doc.sections:
        for part in (
            section.header, section.footer,
            section.first_page_header, section.first_page_footer,
            section.even_page_header, section.even_page_footer,
        ):
            yield from gen(part)


def _run_spans(runs, edits: Sequence[Tuple[int, int, str]]) -> None:
    """把 (start, end, replacement) 按字符偏移映射回各个 run。

    从后往前替换：靠后的改动不影响靠前的偏移。跨 run 的命中把占位符放进起始 run，
    并把后续 run 中被覆盖的字符删掉，尽量保留其余 run 的格式。
    """
    for start, end, repl in sorted(edits, key=lambda s: s[0], reverse=True):
        offsets: List[Tuple[int, int]] = []
        pos = 0
        for r in runs:
            offsets.append((pos, pos + len(r.text)))
            pos += len(r.text)

        i = next((k for k, (s, e) in enumerate(offsets) if s <= start < e), None)
        j = next((k for k, (s, e) in enumerate(offsets) if s < end <= e), None)
        if i is None or j is None:
            continue
        if i == j:
            t = runs[i].text
            ls = start - offsets[i][0]
            le = end - offsets[i][0]
            runs[i].text = t[:ls] + repl + t[le:]
        else:
            runs[i].text = runs[i].text[: start - offsets[i][0]] + repl
            for k in range(i + 1, j):
                runs[k].text = ""
            runs[j].text = runs[j].text[end - offsets[j][0]:]


def _handle_paragraph(p, masker: Masker, action: str, res: FileResult) -> None:
    full = "".join(r.text for r in p.runs)
    if not full:
        return
    if action == "scan":
        _scan_text(full, masker, res)
        return
    if action == "mask":
        spans = masker.detect(full)
        if not spans:
            if masker.use_ner or len(full.strip()) >= 4:
                _audit(full, masker, res)
            return
        edits = [(s, e, masker.token_for(full[s:e], t, res.stats)) for s, e, t in spans]
        _run_spans(p.runs, edits)
        _audit("".join(r.text for r in p.runs), masker, res)
    else:
        if not masker.needs_restore(full):
            return
        has_fname = (
            hasattr(masker.vault, "contains_masked_filename")
            and masker.vault.contains_masked_filename(full)
        )
        if not has_fname:
            edits = [(m.start(), m.end(), masker.restore_text(m.group(0))) for m in masker.iter_tokens(full)]
            _run_spans(p.runs, edits)
        else:
            restored = masker.restore_text(full)
            if restored != full and p.runs:
                p.runs[0].text = restored
                for r in p.runs[1:]:
                    r.text = ""


def _mask_cell_text(cell, type_: str, masker: Masker, res: FileResult) -> None:
    """整格脱敏：按段落分别替换，保留段落结构，方便原样还原。"""
    for p in cell.paragraphs:
        if not p.runs:
            continue
        full = "".join(r.text for r in p.runs)
        if len(full.strip()) < 2:
            continue
        masked = masker.mask_cell(full, type_, res.stats).text
        if masked != full:
            p.runs[0].text = masked
            for r in p.runs[1:]:
                r.text = ""
            _audit(masked, masker, res)
        elif masker.whitelisted_hits:
            res.whitelisted.extend(masker.whitelisted_hits)
            masker.whitelisted_hits = []


def _handle_table(table, masker: Masker, action: str, res: FileResult) -> None:
    rows = list(table.rows)
    if not rows:
        return

    header_row = 0
    header_types: List[Optional[str]] = [None] * len(rows[0].cells)
    for idx, row in enumerate(rows[:3]):
        if idx + 1 >= len(rows):
            continue
        row_texts = [cell.text for cell in row.cells]
        if not _looks_like_header(row_texts):
            continue
        types = [classify_header(txt) for txt in row_texts]
        typed_cols = [c for c, t in enumerate(types) if t]
        if len(typed_cols) < 2:
            continue
        # 键值对表单（如“纳税人名称 | 值 | 纳税人识别号 | 值”，下一行仍是“纳税人地址 | 值”）不是多列数据表头
        if idx + 1 < len(rows):
            next_cells = rows[idx + 1].cells
            next_labelish = sum(
                1 for c in typed_cols
                if c < len(next_cells) and _is_labelish(next_cells[c].text)
            )
            if next_labelish >= 1 and next_labelish * 2 >= len(typed_cols):
                continue
        header_row, header_types = idx, types
        break

    is_kv_form = not any(header_types)
    kv_handled_tcs: set = set()
    handled_cell_tcs: set = set()

    for r, row in enumerate(rows):
        if is_kv_form and action in ("mask", "scan"):
            uniq_cells = []
            prev_tc = None
            for cell in row.cells:
                if cell._tc is not prev_tc:
                    uniq_cells.append(cell)
                    prev_tc = cell._tc
            for idx_c in range(len(uniq_cells) - 1):
                lbl_cell = uniq_cells[idx_c]
                val_cell = uniq_cells[idx_c + 1]
                lbl_t = _label_type(lbl_cell.text)
                if not lbl_t:
                    continue
                val_text = val_cell.text.strip()
                if (
                    not val_text
                    or val_text.lower() in _EMPTY_MARKERS
                    or is_token(val_text)
                    or masker.has_tokens(val_text)
                    or _is_labelish(val_text)
                    or val_cell.tables
                    or not _cell_fits(val_text, lbl_t)
                ):
                    continue
                # 若 PROJECT 单元格已可通过正文预收集核名精准部分脱敏（如“天章华府项目”只脱“天章华府”），交由段落替换统一编号
                if lbl_t == "PROJECT" and any(st == "PROJECT" for _, _, st in masker.detect(val_text)):
                    continue
                kv_handled_tcs.add(val_cell._tc)
                if action == "scan":
                    res.stats[lbl_t] = res.stats.get(lbl_t, 0) + 1
                else:
                    _mask_cell_text(val_cell, lbl_t, masker, res)

        for c, cell in enumerate(row.cells):
            tc = cell._tc
            if tc in kv_handled_tcs or tc in handled_cell_tcs:
                continue
            handled_cell_tcs.add(tc)
            t = header_types[c] if c < len(header_types) else None
            text = cell.text.strip()
            use_cell_rule = r > header_row and bool(t) and text.lower() not in _EMPTY_MARKERS and len(text) >= 2 and not is_token(text) and not masker.has_tokens(text)
            if action == "scan":
                if use_cell_rule:
                    res.stats[t] = res.stats.get(t, 0) + 1
                for p in cell.paragraphs:
                    _handle_paragraph(p, masker, action, res)
            elif action == "mask" and use_cell_rule:
                _mask_cell_text(cell, t, masker, res)
            else:
                for p in cell.paragraphs:
                    _handle_paragraph(p, masker, action, res)
            for inner in cell.tables:
                _handle_table(inner, masker, action, res)


def _mask_xml_node(node, masker: Masker, action: str, res: FileResult) -> None:
    text = node.text
    if not text:
        return
    if action == "scan":
        _scan_text(text, masker, res)
        return
    if action == "mask":
        new = masker.mask_text(text, res.stats).text
        if new != text:
            node.text = new
            _audit(new, masker, res)
    elif masker.needs_restore(text):
        node.text = masker.restore_text(text)


def _handle_xml_text_nodes(nodes: Sequence[Any], masker: Masker, action: str, res: FileResult) -> bool:
    """按段落/修订块聚合 XML 文本节点并偏移回写，避免跨 run 切分导致漏脱。"""
    text_nodes = [nd for nd in nodes if nd.text]
    if not text_nodes:
        return False
    full = "".join(nd.text or "" for nd in text_nodes)
    if not full:
        return False
    if action == "scan":
        _scan_text(full, masker, res)
        return False
    if action == "mask":
        spans = masker.detect(full)
        if not spans:
            if masker.use_ner or len(full.strip()) >= 4:
                _audit(full, masker, res)
            return False
        edits = [(s, e, masker.token_for(full[s:e], t, res.stats)) for s, e, t in spans]
        _run_spans(text_nodes, edits)
        _audit("".join(nd.text or "" for nd in text_nodes), masker, res)
        return True
    if not masker.needs_restore(full):
        return False
    has_fname = (
        hasattr(masker.vault, "contains_masked_filename")
        and masker.vault.contains_masked_filename(full)
    )
    if not has_fname:
        edits = [(m.start(), m.end(), masker.restore_text(m.group(0))) for m in masker.iter_tokens(full)]
        if not edits:
            return False
        _run_spans(text_nodes, edits)
        return True
    restored = masker.restore_text(full)
    if restored == full:
        return False
    text_nodes[0].text = restored
    for nd in text_nodes[1:]:
        nd.text = ""
    return True


def _handle_docx_extra(doc, masker: Masker, action: str, res: FileResult) -> None:
    """处理 python-docx 默认读不到的文本：修订痕迹、文本框、批注、脚注/尾注。

    修订里“被删除的文字”在 Word 里会以删除线显示，python-docx 的 paragraph.text
    却读不到 —— 这是最容易被忽略的泄露点。
    """
    try:
        from docx.oxml.ns import qn
    except Exception:
        return

    w_p = qn("w:p")
    w_t = qn("w:t")
    w_del = qn("w:del")
    w_del_text = qn("w:delText")
    w_ins = qn("w:ins")
    w_txbx = qn("w:txbxContent")

    for part in doc.part.package.iter_parts():
        element = getattr(part, "element", None)
        if element is None:
            continue
        seen_node_ids: set[int] = set()

        for del_el in element.iter(w_del):
            nodes = [nd for nd in del_el.iter(w_del_text) if nd.text and id(nd) not in seen_node_ids]
            for nd in nodes:
                seen_node_ids.add(id(nd))
            _handle_xml_text_nodes(nodes, masker, action, res)
        for node in element.iter(w_del_text):
            if node.text and id(node) not in seen_node_ids:
                seen_node_ids.add(id(node))
                _mask_xml_node(node, masker, action, res)

        for box in element.iter(w_txbx):
            for p_el in box.iter(w_p):
                nodes = [nd for nd in p_el.iter(w_t) if nd.text and id(nd) not in seen_node_ids]
                for nd in nodes:
                    seen_node_ids.add(id(nd))
                _handle_xml_text_nodes(nodes, masker, action, res)
            for node in box.iter(w_t):
                if node.text and id(node) not in seen_node_ids:
                    seen_node_ids.add(id(node))
                    _mask_xml_node(node, masker, action, res)

        for ins in element.iter(w_ins):
            nodes = [nd for nd in ins.iter(w_t) if nd.text and id(nd) not in seen_node_ids]
            for nd in nodes:
                seen_node_ids.add(id(nd))
            _handle_xml_text_nodes(nodes, masker, action, res)

        author_attr = qn("w:author")
        for rev_tag in (w_del, w_ins, qn("w:comment")):
            for rev_node in element.iter(rev_tag):
                author_val = rev_node.get(author_attr)
                if not author_val or not author_val.strip():
                    continue
                if action == "scan":
                    _scan_text(author_val, masker, res)
                elif action == "mask":
                    if author_val.strip().lower() not in _GENERIC_AUTHORS and not is_token(author_val.strip()):
                        masked_a = masker.mask_cell(author_val, "NAME", res.stats).text
                        if masked_a != author_val:
                            rev_node.set(author_attr, masked_a)
                else:
                    restored_a = masker.restore_text(author_val)
                    if restored_a != author_val:
                        rev_node.set(author_attr, restored_a)

    try:
        for comment in doc.comments:
            for p in getattr(comment, "paragraphs", []):
                _handle_paragraph(p, masker, action, res)
    except Exception:
        pass

    try:
        from lxml import etree
    except Exception:
        etree = None
    if etree is not None:
        for part in doc.part.package.iter_parts():
            name = str(part.partname)
            if not (name.endswith("footnotes.xml") or name.endswith("endnotes.xml")):
                continue
            try:
                root = etree.fromstring(part.blob)
            except Exception:
                continue
            changed = False
            seen_fn_ids: set[int] = set()
            for p_el in root.iter(w_p):
                nodes = [nd for nd in p_el.iter(w_t) if nd.text and id(nd) not in seen_fn_ids]
                for nd in nodes:
                    seen_fn_ids.add(id(nd))
                if _handle_xml_text_nodes(nodes, masker, action, res):
                    changed = True
            for node in root.iter(w_t):
                if node.text and id(node) not in seen_fn_ids:
                    seen_fn_ids.add(id(node))
                    before = node.text
                    _mask_xml_node(node, masker, action, res)
                    if node.text != before:
                        changed = True
            if changed and action != "scan":
                part._blob = etree.tostring(
                    root, xml_declaration=True, encoding="UTF-8", standalone=True
                )


def _docx_props(doc) -> List[Tuple[str, str]]:
    cp = doc.core_properties
    return [
        ("author", cp.author or ""),
        ("last_modified_by", cp.last_modified_by or ""),
        ("title", cp.title or ""),
        ("subject", cp.subject or ""),
        ("comments", cp.comments or ""),
        ("keywords", cp.keywords or ""),
        ("category", cp.category or ""),
    ]


def process_docx(src: str, dst: str, masker: Masker, action: str, res: FileResult) -> None:
    from docx import Document

    doc = Document(src)
    if action in ("mask", "scan"):
        img_count = _count_zip_media_images(src, "word/media/")
        if img_count > 0:
            res.notes.append(_embedded_image_note(img_count))

    if action == "mask":
        all_doc_text = "\n".join("".join(r.text for r in p.runs) for p in _all_paragraphs(doc))
        masker.preseed_document_terms(all_doc_text)
        for tbl in doc.tables:
            for row in tbl.rows:
                prev_tc = None
                uniq_cells = []
                for cell in row.cells:
                    if cell._tc is not prev_tc:
                        uniq_cells.append(cell)
                        prev_tc = cell._tc
                for idx_c in range(len(uniq_cells) - 1):
                    lt = _label_type(uniq_cells[idx_c].text)
                    if lt in ("PROJECT", "ORG", "TAXORG"):
                        vt = uniq_cells[idx_c + 1].text.strip()
                        if (
                            vt
                            and vt.lower() not in _EMPTY_MARKERS
                            and not is_token(vt)
                            and not masker.has_tokens(vt)
                            and not _is_labelish(vt)
                            and not uniq_cells[idx_c + 1].tables
                            and _cell_fits(vt, lt)
                        ):
                            masker.register_document_term(vt, lt)

    try:
        for p in doc.paragraphs:
            _handle_paragraph(p, masker, action, res)
        for table in doc.tables:
            _handle_table(table, masker, action, res)
        for section in doc.sections:
            for part in (
                section.header, section.footer,
                section.first_page_header, section.first_page_footer,
                section.even_page_header, section.even_page_footer,
            ):
                if part is None:
                    continue
                for p in part.paragraphs:
                    _handle_paragraph(p, masker, action, res)
                for table in part.tables:
                    _handle_table(table, masker, action, res)

        cp = doc.core_properties
        for attr, value in _docx_props(doc):
            if not value:
                continue
            if action == "scan":
                _scan_text(value, masker, res)
            elif action == "mask":
                if attr in _PERSON_ATTRS and value.strip().lower() not in _GENERIC_AUTHORS and not is_token(value.strip()):
                    masked = masker.mask_cell(value, "NAME", res.stats).text
                else:
                    masked = masker.mask_text(value, res.stats).text
                if masked != value:
                    setattr(cp, attr, masked)
            else:
                restored = masker.restore_text(value)
                if restored != value:
                    setattr(cp, attr, restored)

        _handle_docx_extra(doc, masker, action, res)
        if action == "mask":
            _finalize_ner_alerts(res, masker)
    finally:
        if action == "mask":
            masker.clear_document_terms()

    if action == "scan":
        return
    os.makedirs(os.path.dirname(os.path.abspath(dst)), exist_ok=True)
    doc.save(dst)


# ---------------------------------------------------------------------------
# Excel
# ---------------------------------------------------------------------------


def _xlsx_header(ws) -> Tuple[int, Dict[int, str]]:
    """返回 (表头所在行号, 列类型)。没有可信表头时返回 (0, {})。"""
    max_row = min(ws.max_row or 0, 10)
    max_col = min(ws.max_column or 0, 100)
    for row in ws.iter_rows(min_row=1, max_row=max_row, max_col=max_col):
        if not _looks_like_header([c.value for c in row]):
            continue
        hits = {c.column: classify_header(c.value) for c in row if c.value is not None}
        hits = {k: v for k, v in hits.items() if v}
        if len(hits) >= 2:
            return row[0].row, hits
    return 0, {}


def _cell_text(cell) -> Optional[str]:
    value = cell.value
    if value is None:
        return None
    if isinstance(value, str):
        return None if value.startswith("=") else value
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return str(int(value)) if float(value).is_integer() else str(value)
    return None


# “标签独立成格”的中文表头 -> 类型（用于 标签在左/上、值在右/下 的版式）
_CELL_LABELS: Dict[str, str] = {
    "纳税人识别号": "USCC", "统一社会信用代码": "USCC", "税号": "USCC",
    "纳税人名称": "ORG", "单位名称": "ORG", "公司名称": "ORG", "客户名称": "ORG",
    "项目名称": "PROJECT", "建设项目名称": "PROJECT", "用地项目名称": "PROJECT", "工程名称": "PROJECT", "清算项目名称": "PROJECT",
    "项目地址": "ADDRESS", "地址": "ADDRESS", "注册地址": "ADDRESS", "项目所在地": "ADDRESS", "纳税人地址": "ADDRESS", "清算项目地址": "ADDRESS",
    "主管税务机关": "TAXORG", "项目所在地主管税务机关": "TAXORG", "税务机关": "TAXORG",
    "投资项目代码": "PROJCODE", "项目代码": "PROJCODE", "项目编码": "PROJCODE",
    "不动产权证号": "PROPERTY", "不动产权证书号": "PROPERTY", "不动产单元号": "PROPERTY",
    "房产证号": "PROPERTY", "土地证号": "PROPERTY",
    "建设用地规划许可证编号": "LICENSE", "建设工程规划许可证编号": "LICENSE",
    "许可证编号": "LICENSE", "许可证号": "LICENSE", "营业执照号": "LICENSE",
    "发票代码": "INVOICECODE", "发票号码": "INVOICENO",
    "开户行": "BANKNAME", "开户银行": "BANKNAME",
    "姓名": "NAME", "联系人": "NAME", "法定代表人": "NAME",
    "法定代表人（负责人）姓名": "NAME", "法定代表人(负责人)姓名": "NAME", "法定代表人姓名": "NAME",
    "财务负责人姓名": "NAME", "财务负责人": "NAME",
    "清算小组组长": "NAME", "清算小组成员": "NAME", "审核小组组长": "NAME", "审核小组成员": "NAME",
    "身份证号": "IDCARD", "身份证号码": "IDCARD",
    "联系电话": "PHONE", "手机号": "PHONE", "电话": "PHONE",
}


def _norm_label(text: str) -> str:
    t = str(text).strip().lstrip("*＊").strip()
    return re.sub(r"[\s:：]+$", "", t)


def _label_type(text: str) -> Optional[str]:
    """判断单元格是不是“纯标签格”（整格只有标签，没有值）。"""
    t = _norm_label(text)
    if not t or ":" in t or "：" in t or len(t) > 16:
        return None
    if t in _CELL_LABELS:
        return _CELL_LABELS[t]
    if t.startswith("是否") or t.endswith((
        "费", "税", "类型", "车位", "面积", "金额", "单价", "成本", "价格", "合计", "小计", "比例",
        "日期", "时间", "年限", "规模", "数量", "方法", "状态", "说明", "报告", "是否", "数据", "情况", "征收率",
    )):
        return None
    if t.endswith(("姓名", "组长", "成员")) and any(
        k in t for k in ("法定代表人", "负责人", "财务", "清算", "审核", "联系", "经办")
    ):
        return "NAME"
    # 兼容 “建筑工程施工许可证编号”“预售许可证编号” 这类长标签
    if "发票" in t or "票据" in t:
        if "代码" in t:
            return "INVOICECODE"
        if "号码" in t or "编号" in t:
            return "INVOICENO"
    if "税务" in t and "代码" in t:
        return "TAXCODE"
    if "许可证" in t or "执照" in t:
        return "LICENSE"
    if "备案" in t and ("编号" in t or "号" in t or "码" in t):
        return "LICENSE"
    if t.endswith(("证书编号", "证号", "证书号")):
        return "LICENSE"
    if any(k in t for k in ("不动产权证", "不动产证", "不动产单元", "房产证", "房屋所有权证", "土地使用权证", "土地证号", "产权证", "房产编号", "房源编号", "税源编号", "不动产编号")):
        return "PROPERTY"
    if t.endswith(("地址", "地点", "位置")):
        return "ADDRESS"
    if "项目" in t and ("代码" in t or "编码" in t):
        return "PROJCODE"
    if t.endswith("名称") and any(k in t for k in ("项目", "工程", "楼盘", "小区")):
        return "PROJECT"
    if t.endswith("名称") and any(k in t for k in ("单位", "公司", "客户", "企业")):
        return "ORG"
    return None


def _cell_fits(value: str, type_: str) -> bool:
    """列/标签指向的单元格，内容是否像该类型（避免把表头残留的 * / 编号当数据）。"""
    v = value.strip()
    if not v or v in {"*", "＊"} or v.lower() in _EMPTY_MARKERS:
        return False
    if type_ == "NAME":
        return 2 <= len(v) <= 8 and bool(re.search(r"[\u4e00-\u9fff]", v))
    if type_ in ("ORG", "PROJECT", "ADDRESS", "BANKNAME", "TAXORG"):
        if len(v) < 4:
            return False
        if re.fullmatch(r"[\d.,\-+\s]+", v) or re.fullmatch(r"\d{4}[-/年]\d{1,2}[-/月]\d{1,2}日?", v):
            return False
        if v.startswith(("金额单位", "面积单位")):
            return False
        return True
    if type_ == "IDCARD":
        return bool(re.fullmatch(r"\d{15}[\dXx]?", v))
    if type_ == "USCC":
        return bool(re.fullmatch(r"[0-9A-Za-z]{15,18}", v))
    if type_ == "PHONE":
        return bool(re.fullmatch(r"[\d+\- ]{7,20}", v))
    if type_ == "EMAIL":
        return "@" in v
    if type_ == "BANKCARD":
        return bool(re.fullmatch(r"[\d ]{12,25}", v))
    if type_ in ("INVOICECODE", "INVOICENO", "TAXCODE"):
        return bool(re.fullmatch(r"\d{4,20}", v))
    if type_ in ("LICENSE", "PROPERTY", "PROJCODE"):
        if re.fullmatch(r"\d{4}[-/]\d{1,2}[-/]\d{1,2}", v):
            return False
        return len(v) >= 4 and "." not in v and any(ch.isdigit() for ch in v) and not re.fullmatch(r"\d{1,6}", v)
    if type_ == "PLATE":
        return len(v) >= 6
    return len(v) >= 2


_LABEL_TAILS = (
    "名称", "编号", "代码", "编码", "证号", "证书", "日期", "时间", "金额", "面积",
    "位置", "单位", "类型", "状态", "方式", "地点", "期限", "说明", "备注", "序号",
    "文号", "帐号", "账号", "电话", "邮箱", "性质", "率", "地址",
    "规模", "方法", "报告", "是否", "数据", "情况", "总额", "合计", "小计", "税率", "征收率",
)


def _is_labelish(text: str) -> bool:
    """粗判“这是字段名而不是值”，避免把“合同开工日期”“用地位置”“分配方法”当数据脱敏。"""
    t = _norm_label(text)
    if not t or len(t) > 16 or re.search(r"\d", t):
        return False
    if t.startswith(("是否", "金额单位", "面积单位")):
        return True
    if t in _CELL_LABELS or _label_type(t):
        return True
    if t.endswith(_LABEL_TAILS):
        return True
    if t.endswith("人") and len(t) <= 6:
        return True
    if t.endswith("号") and len(t) <= 5:
        return True
    return False


def _xlsx_label_plan(ws, header_row: int = 0) -> Dict[Tuple[int, int], str]:
    """由“标签格”推断出要整格脱敏的数据格：先看右邻，再看下方。"""
    max_row = ws.max_row or 0
    max_col = ws.max_column or 0
    if not max_row or not max_col:
        return {}
    texts: Dict[Tuple[int, int], str] = {}
    formula_cells: set[Tuple[int, int]] = set()
    for row in ws.iter_rows(min_row=1, max_row=max_row, max_col=max_col):
        for cell in row:
            if cell.value is None:
                continue
            if isinstance(cell.value, str) and cell.value.startswith("="):
                formula_cells.add((cell.row, cell.column))
                continue
            text = _cell_text(cell)
            if text:
                texts[(cell.row, cell.column)] = text

    labels = {pos: _label_type(text) for pos, text in texts.items()}
    labels = {pos: t for pos, t in labels.items() if t}
    plan: Dict[Tuple[int, int], str] = {}
    for (r, c), t in labels.items():
        target = None
        if not (header_row and r == header_row):
            for cc in range(c + 1, min(c + 7, max_col + 1)):
                pos = (r, cc)
                if pos in formula_cells:
                    break  # 右侧公式即标签对应值，绝不越过公式继续右找去吃其他列说明
                if pos not in texts:
                    continue
                if pos in labels or _is_labelish(texts[pos]):
                    break  # 右边还是字段名，说明这是表头行，改看下一行
                target = pos
                break
        if target is not None:
            if target not in plan and _cell_fits(texts[target], t):
                plan[target] = t
            continue
        # 只有“表头行”（同一行至少两个标签）才向下延伸，避免单标签误吃整列
        if sum(1 for pos in labels if pos[0] == r) < 2:
            continue
        rr = r + 1
        blanks = 0
        while rr <= max_row:
            pos = (rr, c)
            if pos not in texts:
                blanks += 1
                if blanks > 2:
                    break
                rr += 1
                continue
            if pos in labels or _is_labelish(texts[pos]) or not _cell_fits(texts[pos], t):
                break
            plan.setdefault(pos, t)
            blanks = 0
            rr += 1
    return plan


def _data_start_row(ws, header_row: int) -> int:
    """跳过表头下面那些 '* ' 或 1~2 位编号的残留行。"""
    r = header_row + 1
    limit = min((ws.max_row or 0), header_row + 3)
    while r <= limit:
        vals = [_cell_text(c) for c in ws[r] if c.value is not None]
        vals = [v for v in vals if v]
        if not vals:
            r += 1
            continue
        if all(v.strip() in {"*", "＊"} or re.fullmatch(r"\d{1,2}", v.strip()) for v in vals):
            r += 1
            continue
        break
    return r


def _is_safe_numeric_cell(cell, type_hint: Optional[str]) -> bool:
    """未被表头/标签命中时，判断数值型单元格（小数或绝对值 < 1,000,000 的整数）可直接跳过扫描。"""
    if type_hint is not None:
        return False
    val = cell.value
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return False
    try:
        fval = float(val)
    except Exception:
        return False
    if not fval.is_integer():
        return True
    return abs(fval) < 1_000_000


_XLSX_INVALID_SHEET_RE = re.compile(r"[:\\/?*\[\]]")
_FORMULA_STR_RE = re.compile(r'"([^"\r\n]{2,})"')


def _safe_xlsx_sheet_title(candidate: str, existing_titles: set[str], current_title: str) -> str:
    """将工作表名转换为 Excel 合法名称（[[X]] -> 【X】、去非法字符、限 31 字符、防重名）。"""
    safe = str(candidate or "").replace("[[", "【").replace("]]", "】")
    safe = _XLSX_INVALID_SHEET_RE.sub("_", safe).strip("'")
    if not safe:
        safe = "Sheet"
    safe = safe[:31]
    others = {t for t in existing_titles if t != current_title}
    if safe not in others:
        return safe
    idx = 2
    while True:
        suffix = f"_{idx}"
        cand = safe[: max(1, 31 - len(suffix))] + suffix
        if cand not in others:
            return cand
        idx += 1


def _handle_xlsx_comment(cell, masker: Masker, action: str, res: FileResult) -> None:
    comment = getattr(cell, "comment", None)
    if comment is None:
        return
    ctext = getattr(comment, "text", None)
    if ctext:
        if action == "scan":
            _scan_text(ctext, masker, res)
        elif action == "mask":
            masked = masker.mask_text(ctext, res.stats).text
            if masked != ctext:
                comment.text = masked
                _audit(masked, masker, res)
        elif masker.needs_restore(ctext):
            restored = masker.restore_text(ctext)
            if restored != ctext:
                comment.text = restored
    author = getattr(comment, "author", None)
    if author and str(author).strip():
        sauthor = str(author)
        if action == "scan":
            _scan_text(sauthor, masker, res)
        elif action == "mask":
            if sauthor.strip().lower() not in _GENERIC_AUTHORS and not is_token(sauthor.strip()):
                masked_a = masker.mask_cell(sauthor, "NAME", res.stats).text
                if masked_a != sauthor:
                    comment.author = masked_a
        elif masker.needs_restore(sauthor):
            restored_a = masker.restore_text(sauthor)
            if restored_a != sauthor:
                comment.author = restored_a


def _handle_xlsx_headers_footers(ws, masker: Masker, action: str, res: FileResult) -> None:
    for attr in ("oddHeader", "oddFooter", "evenHeader", "evenFooter", "firstHeader", "firstFooter"):
        hf = getattr(ws, attr, None)
        if hf is None:
            continue
        for side in ("left", "center", "right"):
            part = getattr(hf, side, None)
            text = getattr(part, "text", None) if part is not None else None
            if not text:
                continue
            if action == "scan":
                _scan_text(text, masker, res)
            elif action == "mask":
                masked = masker.mask_text(text, res.stats).text
                if masked != text:
                    part.text = masked
                    _audit(masked, masker, res)
            elif masker.needs_restore(text):
                restored = masker.restore_text(text)
                if restored != text:
                    part.text = restored


def _audit_formula_literals(formula_cells: Sequence[str], masker: Masker) -> int:
    hits = 0
    for formula in formula_cells:
        for lit in _FORMULA_STR_RE.findall(formula):
            if masker.detect(lit):
                hits += 1
    return hits


def process_xlsx(src: str, dst: str, masker: Masker, action: str, res: FileResult) -> None:
    from openpyxl import load_workbook

    wb = load_workbook(src)
    if src.lower().endswith(".xlsm"):
        res.notes.append("xlsm 回写后 VBA 宏可能丢失，请保留原件")

    if action == "restore":
        existing_titles = {ws.title for ws in wb.worksheets}
        for ws in wb.worksheets:
            if masker.needs_restore(ws.title):
                restored_title = masker.restore_text(ws.title)
                if restored_title != ws.title:
                    new_title = _safe_xlsx_sheet_title(restored_title, existing_titles, ws.title)
                    existing_titles.discard(ws.title)
                    ws.title = new_title
                    existing_titles.add(new_title)
            for row in ws.iter_rows():
                for cell in row:
                    _handle_xlsx_comment(cell, masker, action, res)
                    as_text = _cell_text(cell)
                    if as_text and masker.needs_restore(as_text):
                        cell.value = masker.restore_text(as_text)
            _handle_xlsx_headers_footers(ws, masker, action, res)
    else:
        img_count = _count_zip_media_images(src, "xl/media/")
        if img_count > 0:
            res.notes.append(_embedded_image_note(img_count))
        sheet_plans = []
        free_cells = []
        formula_values: List[str] = []
        unique_free_texts: List[str] = []
        seen_free_texts: set[str] = set()

        try:
            if action == "mask":
                masker.clear_document_terms()
                masker._in_document_scope = True
            existing_titles = {ws.title for ws in wb.worksheets}
            for ws in wb.worksheets:
                if action == "scan":
                    _scan_text(ws.title, masker, res)
                else:
                    masked_title = masker.mask_text(ws.title, res.stats).text
                    if masked_title != ws.title:
                        new_title = _safe_xlsx_sheet_title(masked_title, existing_titles, ws.title)
                        existing_titles.discard(ws.title)
                        ws.title = new_title
                        existing_titles.add(new_title)
                _handle_xlsx_headers_footers(ws, masker, action, res)

                header_row, col_types = _xlsx_header(ws)
                data_start = _data_start_row(ws, header_row) if header_row else 0
                plan = _xlsx_label_plan(ws, header_row=header_row)
                sheet_plans.append((ws, header_row, col_types, data_start, plan))

                for (rr, cc), pt in plan.items():
                    if pt in ("PROJECT", "ORG", "TAXORG"):
                        val = _cell_text(ws.cell(rr, cc))
                        if val:
                            masker.register_document_term(val, pt)

            # 第一遍先处理确定类型的单元格（plan / col_types），使 Vault 词表在进入自由文本前基本定型
            for ws, header_row, col_types, data_start, plan in sheet_plans:
                for row in ws.iter_rows():
                    for cell in row:
                        _handle_xlsx_comment(cell, masker, action, res)
                        if isinstance(cell.value, str) and cell.value.startswith("="):
                            formula_values.append(cell.value)
                            continue
                        if _is_safe_numeric_cell(cell, plan.get((cell.row, cell.column))):
                            continue
                        as_text = _cell_text(cell)
                        if as_text is None:
                            continue
                        stripped = as_text.strip()
                        if is_token(stripped) or masker.has_tokens(stripped):
                            continue

                        planned = plan.get((cell.row, cell.column))
                        t = planned
                        if t is None and data_start and cell.row >= data_start and not _label_type(stripped):
                            col_type = col_types.get(cell.column)
                            if col_type and _cell_fits(stripped, col_type):
                                t = col_type

                        if t:
                            if action == "scan":
                                res.stats[t] = res.stats.get(t, 0) + 1
                            else:
                                cell.value = masker.mask_cell(as_text, t, res.stats).text
                        else:
                            if isinstance(cell.value, (int, float)) and not isinstance(cell.value, bool):
                                fval = float(cell.value)
                                if not fval.is_integer() or abs(fval) < 1_000_000:
                                    continue
                            free_cells.append((cell, as_text))
                            if as_text not in seen_free_texts:
                                seen_free_texts.add(as_text)
                                unique_free_texts.append(as_text)

            # 对自由文本执行批量打包 NER 推理并注入缓存，避免数万次单格 ONNX 启动
            if masker.use_ner and unique_free_texts:
                try:
                    from .ner import NERDetector

                    det = NERDetector.get_instance()
                    if det is not None:
                        batch_cache = det.find_scored_spans_batch(
                            unique_free_texts, min_conf=masker.ner_review_threshold
                        )
                        masker.set_ner_batch_cache(batch_cache)
                except Exception:
                    pass

            clean_short_cache: set[str] = set()
            last_vault_len = len(getattr(masker.vault, "entries", ()))

            for cell, as_text in free_cells:
                cur_vault_len = len(getattr(masker.vault, "entries", ()))
                if cur_vault_len != last_vault_len:
                    clean_short_cache.clear()
                    last_vault_len = cur_vault_len

                if action == "scan":
                    _scan_text(as_text, masker, res)
                    continue

                if len(as_text) <= 40 and as_text in clean_short_cache:
                    continue

                res_before = (len(res.residual), res.suspect, len(res.ner_alerts), len(masker.whitelisted_hits))
                new = masker.mask_text(as_text, res.stats).text
                if new != as_text:
                    cell.value = new
                _audit(new, masker, res)
                res_after = (len(res.residual), res.suspect, len(res.ner_alerts), len(masker.whitelisted_hits))
                if new == as_text and res_after == res_before and len(as_text) <= 40:
                    clean_short_cache.add(as_text)
            if formula_values:
                f_hits = _audit_formula_literals(formula_values, masker)
                if f_hits > 0:
                    res.notes.append(f"公式内含 {f_hits} 处疑似敏感字符串字面量（未自动改写公式，请人工核查）")
            if action == "mask":
                _finalize_ner_alerts(res, masker)
        finally:
            masker.clear_ner_batch_cache()
            masker.clear_document_terms()

    props = wb.properties
    for attr in ("creator", "lastModifiedBy", "title", "subject", "description", "keywords"):
        value = getattr(props, attr, None)
        if not value:
            continue
        if action == "scan":
            _scan_text(str(value), masker, res)
        elif action == "mask":
            if attr in _PERSON_ATTRS and str(value).strip().lower() not in _GENERIC_AUTHORS and not is_token(str(value).strip()):
                masked = masker.mask_cell(str(value), "NAME", res.stats).text
            else:
                masked = masker.mask_text(str(value), res.stats).text
            if masked != value:
                setattr(props, attr, masked)
        else:
            restored = masker.restore_text(str(value))
            if restored != value:
                setattr(props, attr, restored)

    if action == "scan":
        wb.close()
        return
    try:
        wb.calculation.fullCalcOnLoad = True  # 让 Excel 打开时重算，避免缓存值丢失
    except Exception:
        pass
    os.makedirs(os.path.dirname(os.path.abspath(dst)), exist_ok=True)
    wb.save(dst)


# ---------------------------------------------------------------------------
# PowerPoint (.pptx)
# ---------------------------------------------------------------------------


def _iter_pptx_shapes(shapes):
    for shape in shapes:
        yield shape
        if getattr(shape, "shape_type", None) == 6 or hasattr(shape, "shapes"):
            try:
                for sub in _iter_pptx_shapes(shape.shapes):
                    yield sub
            except Exception:
                pass


def _handle_pptx_paragraph(p, masker: Masker, action: str, res: FileResult, col_type: Optional[str] = None) -> None:
    runs = list(p.runs)
    for r in runs:
        if r.text is None:
            r.text = ""
    full = "".join(r.text for r in runs) if runs else (p.text or "")
    if not full or not full.strip():
        return
    if action == "scan":
        _scan_text(full, masker, res)
        return
    if action == "mask":
        if col_type and full.strip().lower() not in _EMPTY_MARKERS and not is_token(full.strip()):
            new_text = masker.mask_cell(full, col_type, res.stats).text
            if new_text == full:
                if masker.whitelisted_hits:
                    res.whitelisted.extend(masker.whitelisted_hits)
                    masker.whitelisted_hits = []
                return
            if runs:
                runs[0].text = new_text
                for r in runs[1:]:
                    r.text = ""
            else:
                p.text = new_text
            _audit(new_text, masker, res)
            return
        if runs:
            spans = masker.detect(full)
            if not spans:
                _audit(full, masker, res)
                return
            edits = [(s, e, masker.token_for(full[s:e], t, res.stats)) for s, e, t in spans]
            _run_spans(runs, edits)
            _audit("".join(r.text for r in runs), masker, res)
            return
        new_text = masker.mask_text(full, res.stats).text
        _audit(new_text, masker, res)
        if new_text != full:
            p.text = new_text
        return

    if not masker.needs_restore(full):
        return
    has_fname = (
        hasattr(masker.vault, "contains_masked_filename")
        and masker.vault.contains_masked_filename(full)
    )
    if runs and not has_fname:
        edits = [(m.start(), m.end(), masker.restore_text(m.group(0))) for m in masker.iter_tokens(full)]
        if edits:
            _run_spans(runs, edits)
        return
    new_text = masker.restore_text(full)
    if new_text == full:
        return
    if runs:
        runs[0].text = new_text
        for r in runs[1:]:
            r.text = ""
    else:
        p.text = new_text


def _handle_pptx_text_frame(tf, masker: Masker, action: str, res: FileResult, col_type: Optional[str] = None) -> None:
    if tf is None:
        return
    for p in tf.paragraphs:
        _handle_pptx_paragraph(p, masker, action, res, col_type=col_type)


def _handle_pptx_table(table, masker: Masker, action: str, res: FileResult) -> None:
    rows = list(table.rows)
    if not rows:
        return

    header_row = 0
    header_types: List[Optional[str]] = [None] * len(rows[0].cells)
    for idx, row in enumerate(rows[:3]):
        if idx + 1 >= len(rows):
            continue
        row_texts = [c.text for c in row.cells]
        if not _looks_like_header(row_texts):
            continue
        types = [classify_header(txt) for txt in row_texts]
        typed_cols = [c for c, t in enumerate(types) if t]
        if len(typed_cols) < 2:
            continue
        if idx + 1 < len(rows):
            next_cells = rows[idx + 1].cells
            next_labelish = sum(
                1 for c in typed_cols
                if c < len(next_cells) and _is_labelish(next_cells[c].text)
            )
            if next_labelish >= 1 and next_labelish * 2 >= len(typed_cols):
                continue
        header_row, header_types = idx, types
        break

    is_kv_form = not any(header_types)
    kv_handled_cells: set[Tuple[int, int]] = set()
    for r_idx, row in enumerate(rows):
        if is_kv_form and action in ("mask", "scan"):
            cells = list(row.cells)
            for c_idx in range(len(cells) - 1):
                lbl_t = _label_type(cells[c_idx].text)
                if not lbl_t:
                    continue
                val_text = cells[c_idx + 1].text.strip()
                if (
                    not val_text
                    or val_text.lower() in _EMPTY_MARKERS
                    or is_token(val_text)
                    or masker.has_tokens(val_text)
                    or _is_labelish(val_text)
                    or not _cell_fits(val_text, lbl_t)
                ):
                    continue
                kv_handled_cells.add((r_idx, c_idx + 1))
                _handle_pptx_text_frame(cells[c_idx + 1].text_frame, masker, action, res, col_type=lbl_t)

        for c_idx, cell in enumerate(row.cells):
            if (r_idx, c_idx) in kv_handled_cells:
                continue
            raw_t = header_types[c_idx] if (r_idx > header_row and c_idx < len(header_types)) else None
            c_txt = cell.text.strip()
            ct = raw_t if (raw_t and c_txt and not _label_type(c_txt) and _cell_fits(c_txt, raw_t)) else None
            _handle_pptx_text_frame(cell.text_frame, masker, action, res, col_type=ct)


def process_pptx(src: str, dst: str, masker: Masker, action: str, res: FileResult) -> None:
    try:
        from pptx import Presentation
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError(
            "缺少 python-pptx：请先安装依赖（pip install -r requirements.txt）"
        ) from exc

    prs = Presentation(src)
    if action in ("mask", "scan"):
        img_count = _count_zip_media_images(src, "ppt/media/")
        if img_count > 0:
            res.notes.append(_embedded_image_note(img_count))
    if action == "mask":
        chunks: List[str] = []
        for slide in prs.slides:
            for shape in _iter_pptx_shapes(slide.shapes):
                if getattr(shape, "has_text_frame", False) and shape.text_frame:
                    for p in shape.text_frame.paragraphs:
                        t = "".join(r.text or "" for r in p.runs) or (p.text or "")
                        if t:
                            chunks.append(t)
                if getattr(shape, "has_table", False):
                    for row in shape.table.rows:
                        for cell in row.cells:
                            if cell.text:
                                chunks.append(cell.text)
        masker.preseed_document_terms("\n".join(chunks))

    try:
        for slide in prs.slides:
            for shape in _iter_pptx_shapes(slide.shapes):
                if getattr(shape, "has_text_frame", False):
                    _handle_pptx_text_frame(shape.text_frame, masker, action, res)
                if getattr(shape, "has_table", False):
                    _handle_pptx_table(shape.table, masker, action, res)
            try:
                if slide.has_notes_slide and slide.notes_slide.notes_text_frame:
                    _handle_pptx_text_frame(slide.notes_slide.notes_text_frame, masker, action, res)
            except Exception:
                pass

        cp = prs.core_properties
        for attr in ("author", "last_modified_by", "title", "subject", "comments", "keywords", "category"):
            value = getattr(cp, attr, None)
            if not value:
                continue
            sval = str(value)
            if action == "scan":
                _scan_text(sval, masker, res)
            elif action == "mask":
                if attr in _PERSON_ATTRS and sval.strip().lower() not in _GENERIC_AUTHORS and not is_token(sval.strip()):
                    masked = masker.mask_cell(sval, "NAME", res.stats).text
                else:
                    masked = masker.mask_text(sval, res.stats).text
                if masked != sval:
                    setattr(cp, attr, masked)
            else:
                restored = masker.restore_text(sval)
                if restored != sval:
                    setattr(cp, attr, restored)
        if action == "mask":
            _finalize_ner_alerts(res, masker)
    finally:
        if action == "mask":
            masker.clear_document_terms()

    if action == "scan":
        return
    os.makedirs(os.path.dirname(os.path.abspath(dst)), exist_ok=True)
    prs.save(dst)


# ---------------------------------------------------------------------------
# PDF
# ---------------------------------------------------------------------------


def extract_pdf_text(src: str) -> Tuple[str, List[str]]:
    try:
        from pypdf import PdfReader
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError(
            "缺少 pypdf：请先安装依赖（pip install -r requirements.txt）"
        ) from exc

    notes: List[str] = []
    reader = PdfReader(src)
    if reader.is_encrypted:
        try:
            reader.decrypt("")
        except Exception:
            notes.append("PDF 已加密，无法读取文字层")
            return "", notes
    chunks: List[str] = []
    has_real_text = False
    for i, page in enumerate(reader.pages, 1):
        try:
            page_text = page.extract_text() or ""
        except Exception:
            page_text = ""
        if page_text.strip():
            has_real_text = True
        chunks.append(f"===== 第 {i} 页 =====\n{page_text.strip()}\n")
    if not has_real_text:
        notes.append("PDF 无文字层（可能是扫描件），需先 OCR 才能脱敏")
        return "", notes
    img_count = _count_pdf_images(reader)
    if img_count > 0:
        notes.append(_embedded_image_note(img_count))
    text = "\n".join(chunks)
    return text, notes


def process_pdf(src: str, dst: str, masker: Masker, action: str, res: FileResult) -> None:
    text, notes = extract_pdf_text(src)
    res.notes.extend(notes)
    if not text.strip():
        return
    if action == "scan":
        _scan_text(text, masker, res)
        return
    if action == "mask":
        masker.preseed_document_terms(text)
        try:
            out = masker.mask_text(text, res.stats).text
            _audit(out, masker, res)
        finally:
            masker.clear_document_terms()
    else:
        out = masker.restore_text(text)
    write_text(dst, out, "utf-8")


# ---------------------------------------------------------------------------
# 调度
# ---------------------------------------------------------------------------


def output_name(src: str, action: str) -> str:
    directory, base = os.path.split(src)
    low = src.lower()
    if action == "mask":
        if low.endswith(".pdf"):
            base = base + ".txt"
        else:
            stem, ext = os.path.splitext(base)
            modern = target_modern_ext(ext)
            if modern:
                base = stem + modern
    return os.path.join(directory, base) if directory else base


def extract_all_text(path: str) -> str:
    """抽取文件的可读文本，用于残留审计、还原校验与测试。"""
    ext = os.path.splitext(path)[1].lower()
    if ext in DOCX_EXTS:
        from docx import Document

        doc = Document(path)
        chunks = ["".join(r.text for r in p.runs) for p in _all_paragraphs(doc)]
        try:
            from docx.oxml.ns import qn

            for part in doc.part.package.iter_parts():
                element = getattr(part, "element", None)
                if element is None:
                    continue
                for node in element.iter(qn("w:delText")):
                    if node.text:
                        chunks.append(node.text)
        except Exception:
            pass
        return "\n".join(chunks)
    if ext in XLSX_EXTS:
        from openpyxl import load_workbook

        wb = load_workbook(path, read_only=True, data_only=False)
        chunks: List[str] = []
        for ws in wb.worksheets:
            for row in ws.iter_rows(values_only=True):
                for v in row:
                    if v is not None:
                        chunks.append(str(v))
        wb.close()
        return "\n".join(chunks)
    if ext in PPTX_EXTS:
        from pptx import Presentation

        prs = Presentation(path)
        chunks: List[str] = []
        for slide in prs.slides:
            for shape in _iter_pptx_shapes(slide.shapes):
                if getattr(shape, "has_text_frame", False):
                    for p in shape.text_frame.paragraphs:
                        t = "".join(r.text or "" for r in p.runs) or (p.text or "")
                        if t:
                            chunks.append(t)
                if getattr(shape, "has_table", False):
                    for row in shape.table.rows:
                        for cell in row.cells:
                            if cell.text:
                                chunks.append(cell.text)
            try:
                if slide.has_notes_slide and slide.notes_slide.notes_text_frame:
                    nt = slide.notes_slide.notes_text_frame.text
                    if nt:
                        chunks.append(nt)
            except Exception:
                pass
        return "\n".join(chunks)
    if ext in LEGACY_OFFICE_EXTS:
        with tempfile.TemporaryDirectory(prefix="piimask_ext_") as td:
            modern_path = convert_legacy_office(path, td)
            return extract_all_text(str(modern_path))
    if ext in PDF_EXTS:
        return extract_pdf_text(path)[0]
    text, _ = read_text(path)
    return text


def process(src: str, dst: str, masker: Masker, action: str, res: FileResult) -> None:
    ext = os.path.splitext(src)[1].lower()
    res.fmt = ext.lstrip(".") or "text"
    if action == "restore":
        masker.reset_restore_stats()
    if ext in DOCX_EXTS:
        process_docx(src, dst, masker, action, res)
    elif ext in XLSX_EXTS:
        process_xlsx(src, dst, masker, action, res)
    elif ext in PPTX_EXTS:
        process_pptx(src, dst, masker, action, res)
    elif ext in LEGACY_OFFICE_EXTS:
        modern_ext = target_modern_ext(ext)
        with tempfile.TemporaryDirectory(prefix="piimask_conv_") as td:
            converted = convert_legacy_office(src, td)
            res.notes.append(f"已自动将 {ext} 转换为 {modern_ext} 处理")
            if modern_ext == ".docx":
                process_docx(str(converted), dst, masker, action, res)
            elif modern_ext == ".xlsx":
                process_xlsx(str(converted), dst, masker, action, res)
            elif modern_ext == ".pptx":
                process_pptx(str(converted), dst, masker, action, res)
    elif ext in PDF_EXTS:
        process_pdf(src, dst, masker, action, res)
    elif ext in CSV_EXTS:
        process_csv(src, dst, masker, action, res)
    elif ext in TEXT_EXTS:
        process_text(src, dst, masker, action, res)
    else:
        with open(src, "rb") as fh:
            head = fh.read(8192)
        if looks_binary(head):
            raise RuntimeError(f"不支持的二进制格式：{ext or '(无扩展名)'}")
        process_text(src, dst, masker, action, res)
        res.notes.append("未知扩展名，按纯文本处理")
    if action == "restore":
        res.restored = int(masker.restore_stats.get("restored", 0))
        res.missing = int(masker.restore_stats.get("missing", 0))
        res.missing_tokens = list(masker.restore_stats.get("missing_tokens", []))