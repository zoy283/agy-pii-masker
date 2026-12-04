"""调试：打印一段文本/文件被识别出的所有区间。"""

from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

from piimask import Masker, Vault
from piimask.handlers import extract_all_text
from piimask.rules import TYPES


def main() -> int:
    if len(sys.argv) < 2:
        print("用法: python scripts/dev/debug_spans.py <文件或文本>")
        return 1
    target = sys.argv[1]
    text = extract_all_text(target) if os.path.exists(target) else target
    masker = Masker(Vault())
    spans = masker.detect(text)
    print(f"共 {len(spans)} 个区间\n")
    for s, e, t in spans:
        ctx_l = text[max(0, s - 12):s].replace("\n", "\\n")
        ctx_r = text[e:e + 12].replace("\n", "\\n")
        print(f"[{TYPES.get(t, t):<8}] {text[s:e]!r:<40} <= {ctx_l!r} … {ctx_r!r}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
