"""PowerPoint (.pptx) 文件处理器。"""

from __future__ import annotations

import os
from contextlib import nullcontext
from typing import List, Optional, Tuple

from ..engine import Masker
from ..rules import is_token
from .common import (
    _EMPTY_MARKERS,
    _PERSON_ATTRS,
    _GENERIC_AUTHORS,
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
                1
                for c in typed_cols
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

    preseed_text: Optional[str] = None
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
        preseed_text = "\n".join(chunks)

    scope_cm = masker.document_scope(preseed_text) if action == "mask" else nullcontext()
    with scope_cm:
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

    if action == "scan":
        return
    os.makedirs(os.path.dirname(os.path.abspath(dst)), exist_ok=True)
    prs.save(dst)


def extract_pptx_text(path: str) -> str:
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
