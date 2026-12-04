"""定位问题单元格：打印命中关键词的单元格坐标与内容（截断），用于修规则。"""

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

from openpyxl import load_workbook  # noqa: E402

KEYWORDS = ["金额", "面积", "单位", "投资项目代码", "不动产权", "许可证", "发票代码", "发票号码"]


def main() -> int:
    path = sys.argv[1]
    keys = sys.argv[2].split(",") if len(sys.argv) > 2 else KEYWORDS
    wb = load_workbook(path, data_only=True)
    for ws in wb.worksheets:
        hits = 0
        for row in ws.iter_rows():
            for cell in row:
                if cell.value is None:
                    continue
                text = str(cell.value)
                if any(k in text for k in keys):
                    hits += 1
                    if hits <= 12:
                        print(f"{ws.title}!{cell.coordinate}: {text[:90]!r}")
        if hits:
            print(f"  -> {ws.title} 命中 {hits} 个单元格\n")

    # T23210 的表头区域：打印第 1-8 行的 K..N 列
    for ws in wb.worksheets:
        if not ws.title.startswith("T23210"):
            continue
        print(f"== {ws.title} 表头区域（K..N, 1..8 行）")
        for r in range(1, 9):
            vals = []
            for col in ("K", "L", "M", "N"):
                v = ws[f"{col}{r}"].value
                if v is not None:
                    vals.append(f"{col}{r}={str(v)[:20]!r}")
            if vals:
                print("   " + "  ".join(vals))
    wb.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
