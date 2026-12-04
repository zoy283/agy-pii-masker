"""CSV / TSV 文件处理器。"""

from __future__ import annotations

import csv
import io
from typing import List, Tuple

from ..engine import Masker
from ..rules import is_token
from .common import (
    _EMPTY_MARKERS,
    FileResult,
    _audit,
    _finalize_ner_alerts,
    _scan_text,
    classify_header,
    read_text,
    write_text,
)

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
            with masker.document_scope(text):
                out = masker.mask_text(text, res.stats).text
                _audit(out, masker, res)
                _finalize_ner_alerts(res, masker)
        else:
            out = masker.restore_text(text)
        write_text(dst, out, enc)
        res.notes.append("未识别到表头，按纯文本处理")
        return

    lineterm = "\r\n" if "\r\n" in text else "\n"
    if action == "mask":
        with masker.document_scope(text):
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
            _finalize_ner_alerts(res, masker)
    else:
        for row in rows:
            for c, cell in enumerate(row):
                if cell and masker.needs_restore(cell):
                    row[c] = masker.restore_text(cell)
        buf = io.StringIO(newline="")
        csv.writer(buf, dialect=dialect, lineterminator=lineterm).writerows(rows)
        out = buf.getvalue()
    write_text(dst, out, enc)
