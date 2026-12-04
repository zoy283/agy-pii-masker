"""性能剖析：分别计时各条规则与合并阶段。"""

from __future__ import annotations

import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

from piimask import rules
from piimask.engine import Masker, resolve_spans
from piimask.handlers import read_text
from piimask.vault import Vault


def main() -> int:
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "out", "perf", "big.txt")
    text, _ = read_text(path)
    size_mb = len(text.encode("utf-8")) / 1024 / 1024
    print(f"文件 {path}  {size_mb:.1f} MB  {len(text)} 字符\n")

    total_spans = 0
    for f in rules.BUILTIN_FINDERS:
        t0 = time.perf_counter()
        spans = f(text)
        dt = time.perf_counter() - t0
        total_spans += len(spans)
        print(f"  {f.__name__:<20} {len(spans):>8} 个  {dt*1000:8.1f} ms")

    t0 = time.perf_counter()
    spans = rules.find_all(text)
    print(f"\n  find_all            {len(spans):>8} 个  {(time.perf_counter()-t0)*1000:8.1f} ms")

    t0 = time.perf_counter()
    chosen = resolve_spans(spans, len(text))
    print(f"  resolve_spans       {len(chosen):>8} 个  {(time.perf_counter()-t0)*1000:8.1f} ms")

    masker = Masker(Vault())
    t0 = time.perf_counter()
    result = masker.mask_text(text)
    print(f"  mask_text           {len(result.items):>8} 个  {(time.perf_counter()-t0)*1000:8.1f} ms")
    print(f"  输出长度 {len(result.text)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
