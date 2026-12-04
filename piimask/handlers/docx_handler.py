"""Word (.docx) 文件处理器。"""

from __future__ import annotations

import os
from typing import Any, Iterable, List, Optional, Sequence, Tuple

from ..engine import Masker
from ..rules import is_token
from .common import (
    _EMPTY_MARKERS,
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
    _run_spans,
    _scan_text,
    classify_header,
)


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
            section.header,
            section.footer,
            section.first_page_header,
            section.first_page_footer,
            section.even_page_header,
            section.even_page_footer,
        ):
            yield from gen(part)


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
        if idx + 1 < len(rows):
            next_cells = rows[idx + 1].cells
            next_labelish = sum(
                1
                for c in typed_cols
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
            use_cell_rule = (
                r > header_row
                and bool(t)
                and text.lower() not in _EMPTY_MARKERS
                and len(text) >= 2
                and not is_token(text)
                and not masker.has_tokens(text)
            )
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


_XML_SPACE = "{http://www.w3.org/XML/1998/namespace}space"


def _preserve_xml_space(node: Any) -> None:
    txt = getattr(node, "text", None)
    if isinstance(txt, str) and txt and (txt[0].isspace() or txt[-1].isspace()):
        try:
            node.set(_XML_SPACE, "preserve")
        except Exception:
            pass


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
            _preserve_xml_space(node)
            _audit(new, masker, res)
    elif masker.needs_restore(text):
        new_text = masker.restore_text(text)
        if new_text != text:
            node.text = new_text
            _preserve_xml_space(node)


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
        for nd in text_nodes:
            _preserve_xml_space(nd)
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
        for nd in text_nodes:
            _preserve_xml_space(nd)
        return True
    restored = masker.restore_text(full)
    if restored == full:
        return False
    text_nodes[0].text = restored
    _preserve_xml_space(text_nodes[0])
    for nd in text_nodes[1:]:
        nd.text = ""
    return True


def _handle_docx_extra(doc, masker: Masker, action: str, res: FileResult) -> None:
    """处理 python-docx 默认读不到的文本：修订痕迹、文本框、批注、脚注/尾注。"""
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

    def _run_doc() -> None:
        for p in doc.paragraphs:
            _handle_paragraph(p, masker, action, res)
        for table in doc.tables:
            _handle_table(table, masker, action, res)
        for section in doc.sections:
            for part in (
                section.header,
                section.footer,
                section.first_page_header,
                section.first_page_footer,
                section.even_page_header,
                section.even_page_footer,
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

    if action == "mask":
        all_doc_text = "\n".join("".join(r.text for r in p.runs) for p in _all_paragraphs(doc))
        with masker.document_scope(all_doc_text):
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
            _run_doc()
    else:
        _run_doc()

    if action == "scan":
        return
    os.makedirs(os.path.dirname(os.path.abspath(dst)), exist_ok=True)
    doc.save(dst)


def extract_docx_text(path: str) -> str:
    from docx import Document

    doc = Document(path)
    chunks = ["".join(r.text for r in p.runs) for p in _all_paragraphs(doc)]
    try:
        from docx.oxml.ns import qn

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
            seen_ids: set[int] = set()

            for del_el in element.iter(w_del):
                nodes = [nd for nd in del_el.iter(w_del_text) if nd.text and id(nd) not in seen_ids]
                for nd in nodes:
                    seen_ids.add(id(nd))
                joined = "".join(nd.text or "" for nd in nodes)
                if joined:
                    chunks.append(joined)
            for node in element.iter(w_del_text):
                if node.text and id(node) not in seen_ids:
                    seen_ids.add(id(node))
                    chunks.append(node.text)

            for box in element.iter(w_txbx):
                for p_el in box.iter(w_p):
                    nodes = [nd for nd in p_el.iter(w_t) if nd.text and id(nd) not in seen_ids]
                    for nd in nodes:
                        seen_ids.add(id(nd))
                    joined = "".join(nd.text or "" for nd in nodes)
                    if joined:
                        chunks.append(joined)
                for node in box.iter(w_t):
                    if node.text and id(node) not in seen_ids:
                        seen_ids.add(id(node))
                        chunks.append(node.text)

            for ins in element.iter(w_ins):
                nodes = [nd for nd in ins.iter(w_t) if nd.text and id(nd) not in seen_ids]
                for nd in nodes:
                    seen_ids.add(id(nd))
                joined = "".join(nd.text or "" for nd in nodes)
                if joined:
                    chunks.append(joined)

        try:
            for comment in doc.comments:
                for p in getattr(comment, "paragraphs", []):
                    txt = "".join(r.text for r in p.runs)
                    if txt:
                        chunks.append(txt)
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
                seen_fn_ids: set[int] = set()
                for p_el in root.iter(w_p):
                    nodes = [nd for nd in p_el.iter(w_t) if nd.text and id(nd) not in seen_fn_ids]
                    for nd in nodes:
                        seen_fn_ids.add(id(nd))
                    joined = "".join(nd.text or "" for nd in nodes)
                    if joined:
                        chunks.append(joined)
                for node in root.iter(w_t):
                    if node.text and id(node) not in seen_fn_ids:
                        seen_fn_ids.add(id(node))
                        chunks.append(node.text)
                for node in root.iter(w_del_text):
                    if node.text and id(node) not in seen_fn_ids:
                        seen_fn_ids.add(id(node))
                        chunks.append(node.text)
    except Exception:
        pass
    return "\n".join(chunks)
