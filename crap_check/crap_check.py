import json
import sys
from pathlib import Path
from radon.complexity import cc_visit

THRESHOLD = 30.0
SCRIPT_DIR = Path(__file__).resolve().parent
ROOT_DIR = SCRIPT_DIR.parent


def calc_crap(cc: int, cov: float) -> float:
    """CRAP(m) = CC^2 * (1 - cov)^3 + CC"""
    return (cc ** 2) * ((1.0 - cov) ** 3) + cc


def analyze_project(cov_file: str | Path = SCRIPT_DIR / "coverage.json"):
    cov_path = Path(cov_file)
    if not cov_path.is_absolute():
        cov_path = Path.cwd() / cov_path

    data = json.loads(cov_path.read_text(encoding="utf-8"))
    results = []

    for filepath, file_info in data.get("files", {}).items():
        path = Path(filepath)
        if not path.is_absolute():
            path = ROOT_DIR / path
        if not path.exists() or path.suffix != ".py":
            continue

        executed = set(file_info.get("executed_lines", []))
        missing = set(file_info.get("missing_lines", []))
        code = path.read_text(encoding="utf-8-sig")

        for block in cc_visit(code):
            lines = set(range(block.lineno, block.endline + 1))
            exec_in_block = len(lines & executed)
            miss_in_block = len(lines & missing)
            total = exec_in_block + miss_in_block

            cov = (exec_in_block / total) if total > 0 else 0.0
            score = calc_crap(block.complexity, cov)
            results.append((score, block.complexity, cov, f"{filepath}:{block.name}"))

    # 按 CRAP 分数从高到低排序
    results.sort(reverse=True)

    output_lines = [
        f"{'CRAP':>8} | {'CC':>4} | {'Cov':>6} | Function",
        "-" * 60,
    ]
    failed = False
    for score, cc, cov, name in results:
        flag = "  <-- OVER LIMIT" if score > THRESHOLD else ""
        if score > THRESHOLD:
            failed = True
        output_lines.append(f"{score:8.1f} | {cc:4d} | {cov:5.0%} | {name}{flag}")

    report_text = "\n".join(output_lines) + "\n"
    (SCRIPT_DIR / "report.txt").write_text(report_text, encoding="utf-8")
    print(report_text, end="")

    if failed:
        raise SystemExit(1)


if __name__ == "__main__":
    arg = sys.argv[1] if len(sys.argv) > 1 else SCRIPT_DIR / "coverage.json"
    analyze_project(arg)
