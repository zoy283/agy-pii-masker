"""命令行入口：scan / mask / restore / types。"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
import time
from typing import Dict, List, Optional, Sequence, Tuple

from . import __version__
from .blacklist import load_blacklist
from .engine import Masker, count_tokens
from .handlers import ALL_EXTS, FileResult, extract_all_text, output_name, process
from .ner import is_ner_available
from .rules import PRIORITY, TYPES, load_extra_rules
from .vault import Vault, atomic_replace

DEFAULT_MASK_OUT = os.path.join("out", "masked")
DEFAULT_RESTORE_OUT = os.path.join("out", "restored")
DEFAULT_VAULT = os.path.join("out", "vault.json")

def _setup_stdout() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def _collect(paths: Sequence[str], out_dir: Optional[str], include_unknown: bool = False) -> List[str]:
    files: List[str] = []
    out_abs = os.path.abspath(out_dir) if out_dir else None
    for p in paths:
        p = os.path.abspath(p)
        if os.path.isfile(p):
            files.append(p)
        elif os.path.isdir(p):
            for root, dirs, names in os.walk(p):
                if out_abs:
                    try:
                        if os.path.commonpath([root, out_abs]) == out_abs:
                            continue
                    except ValueError:
                        pass
                dirs[:] = [d for d in dirs if not d.startswith(".")]
                for name in sorted(names):
                    if name.startswith("_pii-mask-"):
                        continue
                    fp = os.path.join(root, name)
                    ext = os.path.splitext(name)[1].lower()
                    if ext in ALL_EXTS or include_unknown:
                        files.append(fp)
        else:
            print(f"跳过（不存在）：{p}", file=sys.stderr)
    return files


def _human_size(n: int) -> str:
    if n < 1024:
        return f"{n} B"
    if n < 1024 * 1024:
        return f"{n/1024:.1f} KB"
    return f"{n/1024/1024:.1f} MB"


def _fmt_stats(stats: Dict[str, int]) -> str:
    if not stats:
        return "-"
    parts = sorted(stats.items(), key=lambda kv: (-PRIORITY.get(kv[0], 0), kv[0]))
    return " ".join(f"{TYPES.get(k, k)}×{v}" for k, v in parts)


def _make_masker(args, vault: Vault) -> Masker:
    extra = load_extra_rules(args.rules) if getattr(args, "rules", None) else []
    if getattr(args, "_extra_finders", None):
        extra.extend(args._extra_finders)
    enabled = None
    if getattr(args, "types", None):
        enabled = {t.strip().upper() for t in args.types.split(",") if t.strip()}
        unknown = enabled - set(TYPES)
        if unknown:
            raise SystemExit(f"未知类型：{', '.join(sorted(unknown))}")
    use_ner = (not bool(getattr(args, "no_ner", False))) and is_ner_available()
    audit_ner = not bool(getattr(args, "no_audit_ner", False))
    try:
        bl = load_blacklist()
    except Exception:
        bl = set()
    return Masker(
        vault,
        extra_rules=extra,
        enabled_types=enabled,
        use_ner=use_ner,
        audit_ner=audit_ner,
        blacklist=bl,
    )


def parse_selection(raw: str, max_count: int) -> Optional[List[int]]:
    """解析用户的交互输入选择。

    支持：
    - 单选：'1'
    - 多选：'1, 3, 5' 或 '1 3 5' 或 '1，3，5'
    - 连续区间：'1-3' 或 '2~5'
    - 混合组合：'1, 3-5, 8'
    - 全选：'a' / 'all' / '*' / '全'
    - 跳过/不选：'n' / 'no' / 'q' / '' (直接回车)
    - 返回 None 表示格式非法，提示用户重输
    """
    s = raw.strip()
    if not s or s.lower() in ("n", "no", "none", "q", "quit", "exit"):
        return []
    if s.lower() in ("a", "all", "*", "全", "全选"):
        return list(range(1, max_count + 1))

    s = s.replace("，", ",").replace("、", ",").replace("~", "-")
    tokens = [p.strip() for p in re.split(r"[, ]+", s) if p.strip()]
    if not tokens:
        return []

    selected = set()
    for token in tokens:
        if "-" in token:
            parts = token.split("-")
            if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
                low, high = int(parts[0]), int(parts[1])
                if low > high:
                    low, high = high, low
                if low < 1 or high > max_count:
                    return None
                for i in range(low, high + 1):
                    selected.add(i)
                continue
            else:
                return None
        elif token.isdigit():
            idx = int(token)
            if 1 <= idx <= max_count:
                selected.add(idx)
            else:
                return None
        else:
            return None

    return sorted(selected)


def _print_header(title: str) -> None:
    print(title)
    print("-" * max(len(title) + 2, 60))


def _report_path(out_dir: str, action: str) -> str:
    return os.path.join(out_dir, f"_pii-mask-{action}-report.json")


def _write_report(out_dir: str, action: str, results: Sequence[FileResult], elapsed: float) -> str:
    os.makedirs(out_dir, exist_ok=True)
    path = _report_path(out_dir, action)
    payload = {
        "action": action,
        "version": __version__,
        "elapsed_ms": round(elapsed * 1000, 1),
        "files": [
            {
                "src": r.src,
                "dst": r.dst,
                "format": r.fmt,
                "bytes": r.size,
                "ms": round(r.ms, 1),
                "masked": r.stats,
                "total": r.total,
                "residual": [
                    {"type": t, "sample": v[:4] + "***" if len(v) > 4 else "***"}
                    for t, v in r.residual
                ],
                "ner_alerts": [
                    {"type": t, "sample": v[:2] + "***" if len(v) > 2 else "***"}
                    for t, v in getattr(r, "ner_alerts", [])
                ],
                "restored": r.restored,
                "missing": r.missing,
                "missing_tokens": r.missing_tokens,
                "suspects": r.suspect,
                "notes": r.notes,
            }
            for r in results
        ],
        "totals": _totals(results),
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=2)
    return path


def _totals(results: Sequence[FileResult]) -> Dict[str, int]:
    total: Dict[str, int] = {}
    for r in results:
        for k, v in r.stats.items():
            total[k] = total.get(k, 0) + v
    return total


# ---------------------------------------------------------------------------
# 子命令
# ---------------------------------------------------------------------------


def cmd_scan(args) -> int:
    files = _collect(args.paths, None, include_unknown=args.all)
    if not files:
        print("没有找到可扫描的文件")
        return 0
    vault = Vault.load(args.vault) if args.vault and os.path.exists(args.vault) else Vault()
    masker = _make_masker(args, vault)

    _print_header(f"扫描 {len(files)} 个文件（只检测，不落盘）")
    grand: Dict[str, int] = {}
    total_ms = 0.0
    total_bytes = 0
    hit_files = 0
    for path in files:
        t0 = time.perf_counter()
        res = FileResult(src=path, dst="", fmt=os.path.splitext(path)[1].lstrip("."), action="scan")
        res.size = os.path.getsize(path)
        try:
            process(path, "", masker, "scan", res)
        except Exception as exc:
            print(f"  {os.path.basename(path):<40} 失败：{exc}")
            continue
        res.ms = (time.perf_counter() - t0) * 1000
        total_ms += res.ms
        total_bytes += res.size
        if res.total:
            hit_files += 1
        for k, v in res.stats.items():
            grand[k] = grand.get(k, 0) + v
        if res.total or res.notes:
            note = f"  # {'; '.join(res.notes)}" if res.notes else ""
            print(f"  {os.path.basename(path):<40} {res.total:>5} 处  {_fmt_stats(res.stats)}{note}")
    print()
    print(f"命中文件：{hit_files}/{len(files)}    总命中：{sum(grand.values())} 处")
    print(f"分布：{_fmt_stats(grand)}")
    if total_bytes:
        print(f"耗时：{total_ms/1000:.2f}s（{_human_size(total_bytes)}，"
              f"{total_bytes/1024/1024/(total_ms/1000 or 1e-9):.2f} MB/s）")
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump({"files": [{"path": p} for p in files], "totals": grand}, fh, ensure_ascii=False, indent=2)
        print(f"报告：{args.json}")
    return 0


def cmd_mask(args) -> int:
    files = _collect(args.paths, args.output, include_unknown=args.all)
    if not files:
        print("没有找到可脱敏的文件")
        return 0
    out_dir = os.path.abspath(args.output)
    vault = Vault.load(args.vault) if os.path.exists(args.vault) else Vault()
    masker = _make_masker(args, vault)

    vault_abs = os.path.abspath(args.vault)
    try:
        inside = os.path.commonpath([vault_abs, out_dir]) == out_dir
    except ValueError:
        inside = False
    if inside:
        print(f"!! 提醒：映射库位于输出目录内（{args.vault}），上传整个目录会把原文一起带走。")
        print("   建议把 --vault 指到输出目录之外。")
        print()

    _print_header(f"脱敏 {len(files)} 个文件 -> {out_dir}")
    results: List[FileResult] = []
    t0 = time.perf_counter()
    failed = 0
    for path in files:
        rel = _relative(path, files)
        dst = os.path.join(out_dir, output_name(rel, "mask"))
        res = FileResult(src=path, dst=dst, fmt="", action="mask", size=os.path.getsize(path))
        ft = time.perf_counter()
        dst_parent = os.path.dirname(os.path.abspath(dst))
        os.makedirs(dst_parent, exist_ok=True)
        dst_ext = os.path.splitext(dst)[1] or ".tmp"
        fd, tmp_dst = tempfile.mkstemp(dir=dst_parent, suffix=dst_ext)
        os.close(fd)
        try:
            process(path, tmp_dst, masker, "mask", res)
            if os.path.exists(tmp_dst):
                atomic_replace(tmp_dst, dst)
            else:
                with open(dst, "w", encoding="utf-8"):
                    pass
        except Exception as exc:
            if os.path.exists(tmp_dst):
                try:
                    os.unlink(tmp_dst)
                except OSError:
                    pass
            failed += 1
            print(f"  [失败] {rel}: {exc}")
            continue
        res.ms = (time.perf_counter() - ft) * 1000
        results.append(res)
        flag = "  " if not res.residual else f"  残留{len(res.residual)}"
        print(f"  {rel:<44} {res.total:>5} 处  {_fmt_stats(res.stats)}{flag}")
        for note in res.notes:
            print(f"        · {note}")

    elapsed = time.perf_counter() - t0
    vault.save(args.vault)
    report = _write_report(out_dir, "mask", results, elapsed)

    total = sum(r.total for r in results)
    size = sum(r.size for r in results)
    residual = [(r.src, item) for r in results for item in r.residual]
    ner_alerts = [(r.src, item) for r in results for item in getattr(r, "ner_alerts", [])]
    suspects = sum(r.suspect for r in results)
    print()
    print(f"已脱敏 {total} 处，涉及 {len(results)} 个文件，耗时 {elapsed:.2f}s"
          f"（{_human_size(size)}，{size/1024/1024/(elapsed or 1e-9):.2f} MB/s）")
    print(f"分布：{_fmt_stats(_totals(results))}")
    print(f"映射库：{args.vault}  （含原文，务必留在本地，不要上传）")
    print(f"报告：{report}")
    whitelisted = set((t, val) for r in results for t, val in getattr(r, "whitelisted", []))
    if whitelisted:
        print()
        print(f"【白名单放行】检测到 {len(whitelisted)} 个实体因位于全局白名单未予脱敏：")
        for t, val in sorted(whitelisted):
            print(f"   · {val} ({TYPES.get(t, t)})")
    if residual:
        print()
        print(f"!! 残留审计发现 {len(residual)} 处疑似未脱敏片段，请检查：")
        for src, (t, val) in residual[:20]:
            shown = val if args.show_residual else val[:4] + "***"
            print(f"   {os.path.basename(src)}  {TYPES.get(t, t)}  {shown}")
        print("   如属误报（普通编号），可用 --types 收窄规则或调整表头。")
        return 2
    if ner_alerts and not getattr(args, "_reprocessed", False):
        entity_sources: Dict[Tuple[str, str], List[str]] = {}
        for r in results:
            for t, val in getattr(r, "ner_alerts", []):
                val_clean = val.strip()
                if not val_clean:
                    continue
                key = (t, val_clean)
                src_name = os.path.basename(r.src)
                entity_sources.setdefault(key, [])
                if src_name not in entity_sources[key]:
                    entity_sources[key].append(src_name)

        entity_items = list(entity_sources.keys())
        if entity_items:
            print()
            print(f"【二次审查提示】本地 NER 小模型在脱敏后文本中发现 {len(entity_items)} 个疑似未脱敏实体：")
            for idx, (t, val) in enumerate(entity_items, 1):
                srcs = ", ".join(entity_sources[(t, val)][:3])
                if len(entity_sources[(t, val)]) > 3:
                    srcs += " 等"
                print(f"   [{idx}] {TYPES.get(t, t):<10} {val:<16} (来源: {srcs})")
            print()

            can_prompt = sys.stdin.isatty() and not getattr(args, "non_interactive", False)
            if can_prompt:
                while True:
                    try:
                        raw = input("请选择需要脱敏的序号 [单选 1 / 多选 1,3 / 连续 1-3 / 全选 a / 跳过 回车]: ")
                    except (EOFError, KeyboardInterrupt):
                        print("\n已跳过处理。")
                        break

                    chosen_indices = parse_selection(raw, len(entity_items))
                    if chosen_indices is None:
                        print(f"   提示：无效输入，请输入 1~{len(entity_items)} 之间的序号、a(全选) 或 直接回车跳过。")
                        continue

                    if not chosen_indices:
                        print("已跳过，保持当前脱敏结果。")
                        break

                    chosen_entities = [entity_items[i - 1] for i in chosen_indices]
                    names_str = "、".join(f"{val}({TYPES.get(t, t)})" for t, val in chosen_entities[:5])
                    if len(chosen_entities) > 5:
                        names_str += f" 等共 {len(chosen_entities)} 个实体"
                    print()
                    print(f"已选定：{names_str}")
                    print("正在针对所选实体重新执行脱敏并写入映射库...")

                    from .rules import make_literal_finders
                    if not hasattr(args, "_extra_finders") or args._extra_finders is None:
                        args._extra_finders = []
                    args._extra_finders.extend(make_literal_finders(chosen_entities))
                    args._reprocessed = True
                    return cmd_mask(args)
            else:
                if not masker.use_ner:
                    print("   提示：若确认属于敏感隐私，可在脱敏命令中加上 `--ner` 参数（或去掉 `--no-ner`）自动将其脱敏并入库。")
                else:
                    print("   提示：以上为中置信度疑似实体，可在交互模式下按序号勾选脱敏，或通过自定义规则/黑名单处理。")
    if suspects:
        print()
        print(f"提示：另有 {suspects} 处“形似编号但未通过校验”的内容按普通数据保留"
              f"（多为内部编码/编号）。若确认是隐私，可加 --rules 自定义规则。")
    if failed:
        return 1
    return 0


def cmd_restore(args) -> int:
    files = _collect(args.paths, args.output, include_unknown=args.all)
    if not files:
        print("没有找到可还原的文件")
        return 0
    if not os.path.exists(args.vault):
        raise SystemExit(f"找不到映射库：{args.vault}（还原必须使用脱敏时生成的同一份 vault）")
    vault = Vault.load(args.vault)
    masker = Masker(vault)
    out_dir = os.path.abspath(args.output)

    _print_header(f"还原 {len(files)} 个文件 -> {out_dir}")
    results: List[FileResult] = []
    t0 = time.perf_counter()
    left_total = 0
    missing_total = 0
    for path in files:
        rel = _relative(path, files)
        dst = os.path.join(out_dir, output_name(rel, "restore"))
        res = FileResult(src=path, dst=dst, fmt="", action="restore", size=os.path.getsize(path))
        masker.reset_restore_stats()
        ft = time.perf_counter()
        try:
            process(path, dst, masker, "restore", res)
        except Exception as exc:
            print(f"  [失败] {rel}: {exc}")
            continue
        res.ms = (time.perf_counter() - ft) * 1000
        res.restored = masker.restore_stats["restored"]
        res.missing = masker.restore_stats["missing"]
        res.missing_tokens = list(masker.restore_stats["missing_tokens"])
        results.append(res)
        left = count_tokens(extract_all_text(dst)) if os.path.exists(dst) else -1
        left_total += max(left, 0)
        missing_total += res.missing
        tail = f"已还原 {res.restored} 处"
        if res.missing:
            tail += f"  未匹配 {res.missing} 处"
        print(f"  {rel:<44} {tail}")
    if getattr(vault, "_touched", False) and hasattr(vault, "flush_last_used"):
        try:
            vault.flush_last_used(args.vault)
        except Exception:
            pass
    elapsed = time.perf_counter() - t0
    report = _write_report(out_dir, "restore", results, elapsed)
    print()
    print(f"还原完成，{len(results)} 个文件，耗时 {elapsed:.2f}s")
    print(f"报告：{report}")
    if missing_total:
        samples = [t for r in results for t in r.missing_tokens][:5]
        print()
        print(f"!! 有 {missing_total} 个占位符在映射库里找不到对应原文，已原样保留：")
        for s in samples:
            print(f"   {s}")
        print("   常见原因：模型改写了占位符（如 [[NAME_1]] 被写成 NAME1），或用了别的 vault。")
        return 2
    if left_total:
        print()
        print(f"!! 还有 {left_total} 个占位符没能还原：请确认使用的是脱敏时生成的同一份 vault")
        return 2
    return 0


def _relative(path: str, files: Sequence[str]) -> str:
    """多文件时保留相对结构：以共同父目录为基准。"""
    try:
        common = os.path.commonpath([os.path.dirname(os.path.abspath(f)) for f in files])
    except ValueError:
        common = os.path.dirname(os.path.abspath(path))
    if os.path.abspath(os.path.dirname(path)) == common:
        return os.path.basename(path)
    return os.path.relpath(path, common)


# ---------------------------------------------------------------------------
# 批量（供 out 目录里的双击 .cmd 调用）
# ---------------------------------------------------------------------------

BATCH_SKIP_SUFFIX = {".cmd", ".bat", ".ps1", ".pyc", ".tmp"}


def _collect_batch(base: str) -> List[str]:
    """收集 base 下**直接放置**的待处理文件，排除输出目录、映射库和脚本本身。"""
    files: List[str] = []
    try:
        names = sorted(os.listdir(base))
    except OSError:
        return files
    for name in names:
        path = os.path.join(base, name)
        if not os.path.isfile(path):
            continue  # 跳过 masked / restored 等子目录
        low = name.lower()
        if low.startswith(".") or low.startswith("~$"):
            continue
        if low.startswith("vault") and low.endswith(".json"):
            continue
        if low.startswith("_pii-mask-"):
            continue
        ext = os.path.splitext(low)[1]
        if ext in BATCH_SKIP_SUFFIX:
            continue
        if ext not in ALL_EXTS:
            continue
        files.append(path)
    return files


def cmd_batch(args) -> int:
    base = os.path.abspath(args.directory or ".")
    if not os.path.isdir(base):
        print(f"目录不存在：{base}")
        return 1

    if args.action == "restore":
        src = os.path.join(base, "masked")
        if not os.path.isdir(src):
            print(f"没有找到 {src}")
            print("请先运行“批量脱敏.cmd”。")
            return 1
        files = _collect_batch(src)
        if not files:
            print(f"{src} 里没有可还原的文件。")
            return 0
        print(f"发现 {len(files)} 个待还原文件（来自 {src}）")
        ns = argparse.Namespace(
            paths=files,
            output=os.path.join(base, "restored"),
            vault=os.path.join(base, "vault.json"),
            types=None, rules=None, all=False, show_residual=False,
        )
        return cmd_restore(ns)

    files = _collect_batch(base)
    if not files:
        print(f"{base} 下没有找到待脱敏的文件。")
        print("请把要处理的文件直接放进这个文件夹（已排除 masked / restored / vault.json / *.cmd）。")
        return 0
    print(f"发现 {len(files)} 个待脱敏文件")
    ns = argparse.Namespace(
        paths=files,
        output=os.path.join(base, "masked"),
        vault=os.path.join(base, "vault.json"),
        types=None, rules=None, all=False, show_residual=False,
        ner=getattr(args, "ner", False),
        no_ner=getattr(args, "no_ner", False),
        no_audit_ner=getattr(args, "no_audit_ner", False),
        non_interactive=getattr(args, "non_interactive", False),
    )
    return cmd_mask(ns)


def cmd_types(args) -> int:
    _print_header("支持的隐私类型")
    width = max(len(k) for k in TYPES)
    for t in sorted(TYPES, key=lambda k: (-PRIORITY.get(k, 0), k)):
        print(f"  {t:<{width}}  {TYPES[t]}")
    print()
    print("可用 --types NAME,PHONE 只启用部分类型。")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="pii-mask",
        description="本地隐私脱敏：把文件里的个人/企业敏感信息替换为可还原的占位符。",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "示例：\n"
            "  pii-mask scan     samples\n"
            "  pii-mask mask     samples          # 默认输出 out\\masked，映射库 out\\vault.json\n"
            "  pii-mask restore  out\\masked       # 默认输出 out\\restored\n"
            "  pii-mask mask     samples -o D:\\云盘\\待上传 --vault D:\\私密\\vault.json\n"
        ),
    )
    p.add_argument("--version", action="version", version=f"pii-mask {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    def add_common(sp):
        sp.add_argument("paths", nargs="+", help="文件或目录")
        sp.add_argument("--types", help="只启用这些类型，逗号分隔，如 NAME,PHONE")
        sp.add_argument("--rules", help="外部 JSON 规则文件")
        sp.add_argument("--all", action="store_true", help="包含未知扩展名的文件（按文本尝试）")
        sp.add_argument("--ner", action="store_true", help="启用本地 NER 小模型增强识别（默认已启用，保留此参数以兼容旧脚本）")
        sp.add_argument("--no-ner", action="store_true", help="关闭本地 NER 模型增强，仅使用规则引擎")
        sp.add_argument("--no-audit-ner", action="store_true", help="关闭脱敏后 NER 二次审查")
        sp.add_argument("--non-interactive", action="store_true", help="非交互模式（不提示用户输入）")

    sp = sub.add_parser("scan", help="只检测并统计，不写任何文件")
    add_common(sp)
    sp.add_argument("--vault", help="可选的已有映射库（用于复现同一批占位符）")
    sp.add_argument("--json", help="把统计结果写到 JSON")
    sp.set_defaults(func=cmd_scan)

    sp = sub.add_parser("mask", help="脱敏并输出到目录（默认 out\\masked + out\\vault.json）")
    add_common(sp)
    sp.add_argument("-o", "--output", default=DEFAULT_MASK_OUT, help=f"输出目录（默认 {DEFAULT_MASK_OUT}）")
    sp.add_argument("--vault", default=DEFAULT_VAULT, help=f"映射库路径（默认 {DEFAULT_VAULT}，含原文，必须留在本地）")
    sp.add_argument("--show-residual", action="store_true", help="在控制台显示残留片段原文")
    sp.set_defaults(func=cmd_mask)

    sp = sub.add_parser("restore", help="用映射库把占位符还原成原文（默认 out\\restored + out\\vault.json）")
    add_common(sp)
    sp.add_argument("-o", "--output", default=DEFAULT_RESTORE_OUT, help=f"输出目录（默认 {DEFAULT_RESTORE_OUT}）")
    sp.add_argument("--vault", default=DEFAULT_VAULT, help=f"脱敏时生成的映射库（默认 {DEFAULT_VAULT}）")
    sp.set_defaults(func=cmd_restore)

    sp = sub.add_parser("types", help="列出支持的隐私类型")
    sp.set_defaults(func=cmd_types)

    sp = sub.add_parser("batch", help="批量处理某个目录下直接放置的文件（out 里的快捷方式用）")
    sp.add_argument("action", choices=["mask", "restore"])
    sp.add_argument("directory", nargs="?", help="目录（默认当前目录）")
    sp.add_argument("--ner", action="store_true", help="启用本地 NER 小模型增强脱敏（默认已启用，保留以兼容旧脚本）")
    sp.add_argument("--no-ner", action="store_true", help="关闭本地 NER 模型增强，仅使用规则引擎")
    sp.add_argument("--no-audit-ner", action="store_true", help="关闭脱敏后 NER 二次审查")
    sp.add_argument("--non-interactive", action="store_true", help="非交互模式（不提示用户输入）")
    sp.set_defaults(func=cmd_batch)
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    _setup_stdout()
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args) or 0)
    except SystemExit:
        raise
    except KeyboardInterrupt:
        print("\n已中断", file=sys.stderr)
        return 130
