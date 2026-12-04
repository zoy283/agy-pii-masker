"""纯文本族文件处理器。"""

from __future__ import annotations

from ..engine import Masker
from .common import FileResult, _audit, _scan_text, read_text, write_text


def process_text(src: str, dst: str, masker: Masker, action: str, res: FileResult) -> None:
    text, enc = read_text(src)
    if action == "scan":
        _scan_text(text, masker, res)
        return
    if action == "mask":
        with masker.document_scope(text):
            out = masker.mask_text(text, res.stats).text
            _audit(out, masker, res)
    else:
        out = masker.restore_text(text)
    write_text(dst, out, enc)
