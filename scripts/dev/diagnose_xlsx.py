"""诊断 xlsx：按列统计“像什么”，只输出比例，不输出单元格内容。"""

from __future__ import annotations

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

from piimask import rules  # noqa: E402


def main() -> int:
    path = sys.argv[1]
    from openpyxl import load_workbook

    wb = load_workbook(path, read_only=True, data_only=True)
    for ws in wb.worksheets:
        rows = list(ws.iter_rows(values_only=True))
        if not rows:
            continue
        width = max(len(r) for r in rows)
        print(f"\n== {ws.title}  行数={len(rows)} 列数={width}")
        for c in range(width):
            vals = [str(r[c]).strip() for r in rows if c < len(r) and r[c] is not None]
            vals = [v for v in vals if v]
            if not vals:
                continue
            n = len(vals)
            stat = {
                "name": sum(1 for v in vals if rules.looks_like_name(v)) / n,
                "id": sum(1 for v in vals if rules.id_card_valid(v)) / n,
                "uscc": sum(1 for v in vals if rules.uscc_valid(v)) / n,
                "phone": sum(1 for v in vals if re.fullmatch(r"1[3-9]\d{9}", v)) / n,
                "email": sum(1 for v in vals if "@" in v and "." in v) / n,
                "addr": sum(1 for v in vals if re.search(r"[省市区县].*[路街号]", v)) / n,
                "org": sum(1 for v in vals if re.search(r"(公司|集团|厂|中心|事务所|医院|学校|银行)$", v)) / n,
            }
            top = sorted(stat.items(), key=lambda kv: -kv[1])[:2]
            if top[0][1] < 0.3:
                continue
            label = ",".join(f"{k}={v:.0%}" for k, v in top if v >= 0.3)
            head = vals[0][:0]  # 不打印内容
            print(f"   col{c+1:>3}  n={n:<5} {label}")
    wb.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
