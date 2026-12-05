"""Excel (.xlsx / .xlsm) 文件处理器。"""

from __future__ import annotations

import os
import re
import tempfile
import zipfile
from typing import Dict, List, Optional, Sequence, Tuple
from xml.etree import ElementTree as ET
from xml.sax.saxutils import escape as _xml_escape, unescape as _xml_unescape

from ..engine import Masker
from ..rules import COMPOUND_SURNAMES, SURNAMES, is_token
from ..segmenter import _AMBIGUOUS_COMMON_WORDS, DEFAULT_LEADING_STOP_WORDS
from ..vault import atomic_replace
from .common import (
    _GENERIC_AUTHORS,
    _PERSON_ATTRS,
    FileResult,
    _audit,
    _cell_fits,
    _count_zip_media_images,
    _embedded_image_note,
    _finalize_ner_alerts,
    _is_labelish,
    _label_type,
    _looks_like_header,
    _scan_text,
    classify_header,
)

_XLSX_INVALID_SHEET_RE = re.compile(r"[:\\/?*\[\]]")
_FORMULA_STR_RE = re.compile(r'"([^"\r\n]{2,})"')
_FULLWIDTH_TOKEN_RE = re.compile(r"【[A-Za-z][A-Za-z0-9]{0,15}[_\-]\d{1,6}】")
_SAFE_UNQUOTED_SHEET_RE = re.compile(r"^[A-Za-z_\u4e00-\u9fff][A-Za-z0-9_\u4e00-\u9fff]*$")
_CELL_REF_LIKE_RE = re.compile(r"^(?:[A-Za-z]{1,3}\d+|[Rr]\d*[Cc]\d*)$")
_FORMULA_STR_LITERAL_PAT = r'"(?:""|[^"])*"'
_FORMULA_QUOTED_SHEET_PAT = r"'(?P<q>(?:''|[^'])+)'!"
_EXTERNAL_LINK_XML_RE = re.compile(r"xl/externalLinks/externalLink\d+\.xml", re.I)
_EXT_LINK_V_RE = re.compile(r"(<v(?:\s[^>]*)?>)([^<]+)(</v>)")


def _flush_whitelisted(masker: Masker, res: FileResult) -> None:
    if masker.whitelisted_hits:
        res.whitelisted.extend(masker.whitelisted_hits)
        masker.whitelisted_hits = []


def _truncate_preserving_tokens(text: str, max_len: int) -> str:
    """按上限长度截断文本，同时避免把全角占位符 【TYPE_N】 拦腰截断。"""
    if max_len <= 0:
        return ""
    if len(text) <= max_len:
        return text
    segments: List[Tuple[bool, str]] = []
    pos = 0
    for m in _FULLWIDTH_TOKEN_RE.finditer(text):
        if m.start() > pos:
            segments.append((False, text[pos : m.start()]))
        segments.append((True, m.group(0)))
        pos = m.end()
    if pos < len(text):
        segments.append((False, text[pos:]))

    tok_len = sum(len(seg) for is_tok, seg in segments if is_tok)
    if tok_len <= max_len:
        budget = max_len - tok_len
        out: List[str] = []
        for is_tok, seg in segments:
            if is_tok:
                out.append(seg)
            elif budget > 0:
                take = seg[:budget]
                out.append(take)
                budget -= len(take)
        return "".join(out)

    out_tok: List[str] = []
    used = 0
    for is_tok, seg in segments:
        if is_tok and used + len(seg) <= max_len:
            out_tok.append(seg)
            used += len(seg)
    if out_tok:
        return "".join(out_tok)
    return text[:max_len]


def _format_sheet_ref(title: str) -> str:
    if _SAFE_UNQUOTED_SHEET_RE.fullmatch(title) and not _CELL_REF_LIKE_RE.fullmatch(title):
        return title
    return "'" + title.replace("'", "''") + "'"


def _rewrite_formula_sheet_refs(formula: str, rename_map: Dict[str, str]) -> str:
    """将公式/命名区域中指向已改名工作表的跨表引用同步改写，避开字符串字面量。"""
    if not formula or not rename_map:
        return formula
    alts = "|".join(re.escape(k) for k in sorted(rename_map, key=len, reverse=True))
    unquoted_pat = rf"(?<![A-Za-z0-9_\u4e00-\u9fff'\]])(?P<u>{alts})!"
    rx = re.compile(f"{_FORMULA_STR_LITERAL_PAT}|{_FORMULA_QUOTED_SHEET_PAT}|{unquoted_pat}")

    def _repl(m: re.Match[str]) -> str:
        q = m.group("q")
        if q is not None:
            old = q.replace("''", "'")
            if old in rename_map:
                return f"{_format_sheet_ref(rename_map[old])}!"
            return m.group(0)
        u = m.group("u")
        if u is not None and u in rename_map:
            return f"{_format_sheet_ref(rename_map[u])}!"
        return m.group(0)

    return rx.sub(_repl, formula)


def _apply_sheet_renames_to_workbook(wb, rename_map: Dict[str, str]) -> None:
    if not rename_map:
        return
    for ws in wb.worksheets:
        for row in ws.iter_rows():
            for cell in row:
                val = cell.value
                if isinstance(val, str) and val.startswith("="):
                    new_val = _rewrite_formula_sheet_refs(val, rename_map)
                    if new_val != val:
                        cell.value = new_val
    try:
        dnames = getattr(wb, "defined_names", None)
        items = list(dnames.values()) if hasattr(dnames, "values") else list(dnames or ())
        for dn in items:
            attr = getattr(dn, "attr_text", None)
            if isinstance(attr, str) and attr:
                new_attr = _rewrite_formula_sheet_refs(attr, rename_map)
                if new_attr != attr:
                    dn.attr_text = new_attr
    except Exception:
        pass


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
                    break
                if pos not in texts:
                    continue
                if pos in labels or _is_labelish(texts[pos]):
                    break
                target = pos
                break
        if target is not None:
            if target not in plan and _cell_fits(texts[target], t):
                plan[target] = t
            continue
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


def _safe_xlsx_sheet_title(candidate: str, existing_titles: set[str], current_title: str) -> str:
    """将工作表名转换为 Excel 合法名称（[[X]] -> 【X】、去非法字符、限 31 字符且不截断占位符、防重名）。"""
    safe = str(candidate or "").replace("[[", "【").replace("]]", "】")
    safe = _XLSX_INVALID_SHEET_RE.sub("_", safe).strip("'")
    if not safe:
        safe = "Sheet"
    safe = _truncate_preserving_tokens(safe, 31).strip("'") or "Sheet"
    others = {t for t in existing_titles if t != current_title}
    if safe not in others:
        return safe
    idx = 2
    while True:
        suffix = f"_{idx}"
        cand = (_truncate_preserving_tokens(safe, max(1, 31 - len(suffix))) + suffix).strip("'")
        if cand and cand not in others:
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
            _flush_whitelisted(masker, res)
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
                _flush_whitelisted(masker, res)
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
                _flush_whitelisted(masker, res)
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


def _process_xlsx_external_links(xlsx_path: str, masker: Masker, action: str, res: FileResult) -> None:
    """扫描、脱敏或还原 xl/externalLinks/externalLink*.xml 中的跨工作簿缓存值。"""
    try:
        with zipfile.ZipFile(xlsx_path, "r") as zf:
            link_names = [n for n in zf.namelist() if _EXTERNAL_LINK_XML_RE.fullmatch(n)]
            if not link_names:
                return
            updates: Dict[str, bytes] = {}
            for name in link_names:
                raw_bytes = zf.read(name)
                try:
                    xml_text = raw_bytes.decode("utf-8")
                except UnicodeDecodeError:
                    continue

                def _sub_v(m: re.Match[str]) -> str:
                    raw = _xml_unescape(m.group(2))
                    stripped = raw.strip()
                    if not stripped or re.fullmatch(r"[\d.,\-+\s]{1,6}", stripped):
                        return m.group(0)
                    if action == "scan":
                        if not is_token(stripped):
                            _scan_text(raw, masker, res)
                        return m.group(0)
                    if action == "mask":
                        if is_token(stripped):
                            return m.group(0)
                        masked = masker.mask_text(raw, res.stats).text
                        _flush_whitelisted(masker, res)
                        if masked != raw:
                            _audit(masked, masker, res)
                            return m.group(1) + _xml_escape(masked) + m.group(3)
                        return m.group(0)
                    if masker.needs_restore(raw):
                        restored = masker.restore_text(raw)
                        if restored != raw:
                            return m.group(1) + _xml_escape(restored) + m.group(3)
                    return m.group(0)

                new_text = _EXT_LINK_V_RE.sub(_sub_v, xml_text)
                if action in ("mask", "restore") and new_text != xml_text:
                    updates[name] = new_text.encode("utf-8")
    except Exception:
        return

    if action not in ("mask", "restore") or not updates:
        return

    parent_dir = os.path.dirname(os.path.abspath(xlsx_path))
    fd, tmp_path = tempfile.mkstemp(dir=parent_dir, suffix=".xlsx.tmp")
    os.close(fd)
    try:
        with zipfile.ZipFile(xlsx_path, "r") as zin, zipfile.ZipFile(
            tmp_path, "w", compression=zipfile.ZIP_DEFLATED
        ) as zout:
            for item in zin.infolist():
                data = updates[item.filename] if item.filename in updates else zin.read(item.filename)
                zout.writestr(item, data)
        atomic_replace(tmp_path, xlsx_path, retries=20, delay=0.05)
    except Exception:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
        raise


def process_xlsx(src: str, dst: str, masker: Masker, action: str, res: FileResult) -> None:
    from contextlib import nullcontext
    from openpyxl import load_workbook

    wb = load_workbook(src)
    if src.lower().endswith(".xlsm"):
        res.notes.append("xlsm 回写后 VBA 宏可能丢失，请保留原件")

    if action == "restore":
        existing_titles = {ws.title for ws in wb.worksheets}
        rename_map: Dict[str, str] = {}
        for ws in wb.worksheets:
            if masker.needs_restore(ws.title):
                old_title = ws.title
                restored_title = masker.restore_text(old_title)
                if restored_title != old_title:
                    new_title = _safe_xlsx_sheet_title(restored_title, existing_titles, old_title)
                    existing_titles.discard(old_title)
                    ws.title = new_title
                    existing_titles.add(new_title)
                    if new_title != old_title:
                        rename_map[old_title] = new_title
        _apply_sheet_renames_to_workbook(wb, rename_map)
        for ws in wb.worksheets:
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

        scope_cm = masker.document_scope() if action == "mask" else nullcontext()
        try:
            with scope_cm:
                existing_titles = {ws.title for ws in wb.worksheets}
                rename_map = {}
                for ws in wb.worksheets:
                    if action == "scan":
                        _scan_text(ws.title, masker, res)
                    else:
                        old_title = ws.title
                        masked_title = masker.mask_text(old_title, res.stats).text
                        _flush_whitelisted(masker, res)
                        if masked_title != old_title:
                            new_title = _safe_xlsx_sheet_title(masked_title, existing_titles, old_title)
                            existing_titles.discard(old_title)
                            ws.title = new_title
                            existing_titles.add(new_title)
                            if new_title != old_title:
                                rename_map[old_title] = new_title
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

                if action == "mask" and rename_map:
                    _apply_sheet_renames_to_workbook(wb, rename_map)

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
                            if is_token(stripped):
                                continue

                            has_tok = masker.has_tokens(stripped)
                            planned = None if has_tok else plan.get((cell.row, cell.column))
                            t = planned
                            if t is None and not has_tok and data_start and cell.row >= data_start and not _label_type(stripped):
                                col_type = col_types.get(cell.column)
                                if col_type and _cell_fits(stripped, col_type):
                                    t = col_type
                                elif (
                                    col_type == "ORG"
                                    and 2 <= len(stripped) <= 3
                                    and _cell_fits(stripped, "NAME")
                                    and all("\u4e00" <= ch <= "\u9fff" for ch in stripped)
                                    and (
                                        stripped[0] in SURNAMES
                                        or (len(stripped) == 3 and stripped[:2] in COMPOUND_SURNAMES)
                                    )
                                    and not _is_labelish(stripped)
                                    and stripped not in DEFAULT_LEADING_STOP_WORDS
                                    and stripped not in _AMBIGUOUS_COMMON_WORDS
                                ):
                                    t = "NAME"

                            if t:
                                if action == "scan":
                                    res.stats[t] = res.stats.get(t, 0) + 1
                                else:
                                    cell.value = masker.mask_cell(as_text, t, res.stats).text
                                    _flush_whitelisted(masker, res)
                            else:
                                if isinstance(cell.value, (int, float)) and not isinstance(cell.value, bool):
                                    fval = float(cell.value)
                                    if not fval.is_integer() or abs(fval) < 1_000_000:
                                        continue
                                free_cells.append((cell, as_text))
                                if as_text not in seen_free_texts:
                                    seen_free_texts.add(as_text)
                                    unique_free_texts.append(as_text)

                if masker.use_ner and unique_free_texts:
                    try:
                        from ..ner import NERDetector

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
        _process_xlsx_external_links(src, masker, "scan", res)
        return
    try:
        wb.calculation.fullCalcOnLoad = True
    except Exception:
        pass
    os.makedirs(os.path.dirname(os.path.abspath(dst)), exist_ok=True)
    wb.save(dst)
    wb.close()
    _process_xlsx_external_links(dst, masker, action, res)


def extract_xlsx_text(path: str) -> str:
    from openpyxl import load_workbook

    wb = load_workbook(path, read_only=True, data_only=False)
    chunks: List[str] = []
    for ws in wb.worksheets:
        if ws.title:
            chunks.append(str(ws.title))
        for row in ws.iter_rows(values_only=True):
            for v in row:
                if v is not None:
                    chunks.append(str(v))
    wb.close()

    try:
        with zipfile.ZipFile(path, "r") as zf:
            for name in sorted(zf.namelist()):
                low = name.lower()
                if re.fullmatch(r"xl/(?:comments/comment|comments)\d*\.xml", low):
                    try:
                        root = ET.fromstring(zf.read(name))
                        for el in root.iter():
                            tag = el.tag.rsplit("}", 1)[-1]
                            if tag == "author" and el.text and el.text.strip():
                                chunks.append(el.text.strip())
                            elif tag == "comment":
                                c_parts = [
                                    t_el.text
                                    for t_el in el.iter()
                                    if t_el.tag.rsplit("}", 1)[-1] == "t" and t_el.text
                                ]
                                joined = "".join(c_parts)
                                if joined:
                                    chunks.append(joined)
                    except Exception:
                        pass
                elif _EXTERNAL_LINK_XML_RE.fullmatch(name):
                    try:
                        xml_text = zf.read(name).decode("utf-8")
                        for m in _EXT_LINK_V_RE.finditer(xml_text):
                            val = _xml_unescape(m.group(2))
                            if val.strip():
                                chunks.append(val)
                    except Exception:
                        pass
                elif re.fullmatch(r"xl/worksheets/sheet\d+\.xml", low):
                    raw = zf.read(name)
                    if b"headerFooter" not in raw:
                        continue
                    try:
                        root = ET.fromstring(raw)
                        for el in root.iter():
                            if el.tag.rsplit("}", 1)[-1] in (
                                "oddHeader",
                                "oddFooter",
                                "evenHeader",
                                "evenFooter",
                                "firstHeader",
                                "firstFooter",
                            ) and el.text:
                                chunks.append(el.text)
                    except Exception:
                        pass
    except Exception:
        pass
    return "\n".join(chunks)
