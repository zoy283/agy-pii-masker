"""微基准：分开扫描 vs 合并成一条 alternation。"""

from __future__ import annotations

import os
import re
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
from piimask.handlers import read_text  # noqa: E402

EMAIL = re.compile(r"(?<![\w.%+\-])[\w.%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}(?![\w\-])")
PHONE = re.compile(r"(?<![\dA-Za-z])(?:\+?86[ \-]?)?1[3-9]\d[ \-]?\d{4}[ \-]?\d{4}(?!\d)")
TEL = re.compile(r"(?<![\dA-Za-z])(0\d{2,3})[ \-－]?(\d{7,8})(?:[ \-转]\d{1,5})?(?!\d)")
IP = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
PLATE = re.compile(r"(?<![A-Za-z0-9\u4e00-\u9fff])([京津冀晋蒙辽吉黑沪苏浙皖闽赣鲁豫鄂湘粤桂琼渝川贵云藏陕甘青宁新][A-HJ-NP-Z][A-HJ-NP-Z0-9]{4,5}[A-HJ-NP-Z0-9挂学警港澳])(?![A-Za-z0-9])")

COMBINED = re.compile(
    r"(?<![\w.%+\-])(?P<email>[\w.%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,})(?![\w\-])"
    r"|(?<![\dA-Za-z])(?P<phone>(?:\+?86[ \-]?)?1[3-9]\d[ \-]?\d{4}[ \-]?\d{4})(?!\d)"
    r"|(?<![\dA-Za-z])(?P<tel>0\d{2,3}[ \-－]?\d{7,8}(?:[ \-转]\d{1,5})?)(?!\d)"
    r"|(?<![\d.])(?P<ip>(?:\d{1,3}\.){3}\d{1,3})(?![\d.])"
    r"|(?<![A-Za-z0-9\u4e00-\u9fff])(?P<plate>[京津冀晋蒙辽吉黑沪苏浙皖闽赣鲁豫鄂湘粤桂琼渝川贵云藏陕甘青宁新][A-HJ-NP-Z][A-HJ-NP-Z0-9]{4,5}[A-HJ-NP-Z0-9挂学警港澳])(?![A-Za-z0-9])"
)

IDENT = re.compile(r"(?<![0-9A-Za-z])([0-9A-Za-z]{15,20})(?![0-9A-Za-z])")


def bench(label, fn):
    t0 = time.perf_counter()
    n = fn()
    print(f"  {label:<24} {n:>7} 次  {(time.perf_counter()-t0)*1000:8.1f} ms")


def main() -> int:
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "out", "perf", "big.txt")
    text, _ = read_text(path)
    print(f"{len(text)} 字符")

    def sep():
        n = 0
        for rx in (EMAIL, PHONE, TEL, IP, PLATE):
            n += sum(1 for _ in rx.finditer(text))
        return n

    def comb():
        return sum(1 for _ in COMBINED.finditer(text))

    bench("分开 5 条", sep)
    bench("合并 5 条", comb)
    bench("标识串单条", lambda: sum(1 for _ in IDENT.finditer(text)))
    bench("email 单条", lambda: sum(1 for _ in EMAIL.finditer(text)))
    bench("phone 单条", lambda: sum(1 for _ in PHONE.finditer(text)))
    bench("子串预筛", lambda: sum(text.count(k) for k in ("@", "1", "0", ".")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
