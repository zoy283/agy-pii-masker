"""PDF 文本层抽取与转录脱敏处理器。"""

from __future__ import annotations

from typing import List, Tuple

from ..engine import Masker
from .common import FileResult, _audit, _embedded_image_note, _scan_text, write_text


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
        with masker.document_scope(text):
            out = masker.mask_text(text, res.stats).text
            _audit(out, masker, res)
    else:
        out = masker.restore_text(text)
    write_text(dst, out, "utf-8")
