"""复核 xlsx 脱敏结果：抽 12 个改动样本 + 检查是否误伤字段名。"""

from __future__ import annotations

import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

from openpyxl import load_workbook  # noqa: E402

from piimask.handlers import _is_labelish  # noqa: E402


def main() -> int:
    src, masked = sys.argv[1], sys.argv[2]
    a = load_workbook(src, data_only=False)
    b = load_workbook(masked, data_only=False)
    changed = []
    label_hits = []
    for sh in a.sheetnames:
        wa, wb_ = a[sh], b[sh]
        for row in wa.iter_rows():
            for c in row:
                if not isinstance(c.value, str) or not c.value.strip():
                    continue
                nv = wb_[c.coordinate].value
                if nv == c.value:
                    continue
                changed.append((sh, c.coordinate, c.value, nv))
                if _is_labelish(c.value):
                    label_hits.append((sh, c.coordinate, c.value, nv))
    print(f"改动单元格：{len(changed)}    疑似误伤字段名：{len(label_hits)}")
    print("\n-- 随机样本 --")
    random.seed(7)
    for sh, coord, v, nv in random.sample(changed, min(12, len(changed))):
        print(f"  {sh[:10]}!{coord}: {v[:30]!r} -> {str(nv)[:36]!r}")
    if label_hits:
        print("\n-- 疑似误伤字段名 --")
        for sh, coord, v, nv in label_hits[:10]:
            print(f"  {sh[:10]}!{coord}: {v[:30]!r} -> {str(nv)[:36]!r}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
