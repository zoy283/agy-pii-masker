"""文件处理器调度入口：按格式路由读取 -> 扫描/脱敏/还原 -> 写回，并保持顶层导出兼容。"""

from __future__ import annotations

import os
import tempfile

from ..engine import Masker
from ..office_bridge import convert_legacy_office, target_modern_ext
from .common import (
    ALL_EXTS,
    CSV_EXTS,
    DOCX_EXTS,
    HEADER_RULES,
    LEGACY_OFFICE_EXTS,
    PDF_EXTS,
    PPTX_EXTS,
    TEXT_EXTS,
    XLSX_EXTS,
    FileResult,
    _audit,
    _cell_fits,
    _embedded_image_note,
    _finalize_ner_alerts,
    _is_labelish,
    _label_type,
    _looks_like_header,
    _norm_label,
    _run_spans,
    _scan_text,
    classify_header,
    decode_bytes,
    looks_binary,
    read_text,
    write_text,
)
from .csv_handler import process_csv
from .docx_handler import (
    _all_paragraphs,
    _handle_docx_extra,
    _handle_paragraph,
    _handle_table,
    _mask_cell_text,
    extract_docx_text,
    process_docx,
)
from .pdf_handler import extract_pdf_text, process_pdf
from .pptx_handler import extract_pptx_text, process_pptx
from .text import process_text
from .xlsx_handler import (
    _cell_text,
    _data_start_row,
    _is_safe_numeric_cell,
    _xlsx_header,
    _xlsx_label_plan,
    extract_xlsx_text,
    process_xlsx,
)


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
        return extract_docx_text(path)
    if ext in XLSX_EXTS:
        return extract_xlsx_text(path)
    if ext in PPTX_EXTS:
        return extract_pptx_text(path)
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


__all__ = [
    "ALL_EXTS",
    "CSV_EXTS",
    "DOCX_EXTS",
    "HEADER_RULES",
    "LEGACY_OFFICE_EXTS",
    "PDF_EXTS",
    "PPTX_EXTS",
    "TEXT_EXTS",
    "XLSX_EXTS",
    "FileResult",
    "classify_header",
    "decode_bytes",
    "extract_all_text",
    "extract_docx_text",
    "extract_pdf_text",
    "extract_pptx_text",
    "extract_xlsx_text",
    "looks_binary",
    "output_name",
    "process",
    "process_csv",
    "process_docx",
    "process_pdf",
    "process_pptx",
    "process_text",
    "process_xlsx",
    "read_text",
    "write_text",
]
