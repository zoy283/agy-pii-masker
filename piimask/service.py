"""统一隐私保护无状态业务用例层：供 MCP Server 与 Desktop 共同复用。"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from . import segmenter
from .engine import Masker
from .handlers import ALL_EXTS, FileResult, looks_binary, process
from .ner import NERDetector
from .rules import TYPES, is_token, make_literal_finders
from .vault import Vault, atomic_replace
from .wordlist import add_whitelist_word, load_blacklist, load_whitelist


def mask_file_atomic(
    src_path: str | Path,
    dst_path: str | Path,
    vault: Vault,
    *,
    whitelist: Optional[Iterable[str]] = None,
    blacklist: Optional[Iterable[str]] = None,
    use_ner: bool = True,
    audit_ner: bool = True,
    use_vault_terms: bool = True,
    enabled_types: Optional[Iterable[str]] = None,
    extra_rules: Sequence[Any] = (),
) -> FileResult:
    """将 src_path 脱敏并原子落盘到 dst_path（先写临时文件，成功后 atomic_replace）。"""
    src = Path(src_path)
    dst = Path(dst_path)
    dst.parent.mkdir(parents=True, exist_ok=True)
    size = src.stat().st_size if src.is_file() else 0

    masker = Masker(
        vault,
        extra_rules=extra_rules,
        enabled_types=enabled_types,
        use_ner=use_ner,
        audit_ner=audit_ner,
        whitelist=whitelist,
        blacklist=blacklist,
        use_vault_terms=use_vault_terms,
    )
    fd, tmp_name = tempfile.mkstemp(
        dir=str(dst.parent), suffix=dst.suffix or ".tmp"
    )
    os.close(fd)
    tmp_dst = Path(tmp_name)
    try:
        res = FileResult(
            src=str(src),
            dst=str(tmp_dst),
            fmt="",
            action="mask",
            size=size,
        )
        process(str(src), str(tmp_dst), masker, "mask", res)
        if tmp_dst.exists():
            atomic_replace(tmp_dst, dst)
        else:
            dst.write_text("", encoding="utf-8")
        res.dst = str(dst)
        return res
    except BaseException:
        if tmp_dst.exists():
            try:
                tmp_dst.unlink()
            except OSError:
                pass
        raise


def _to_posix(path: str | Path) -> str:
    return str(path).replace("\\", "/")


def clear_memory_caches() -> None:
    """清空进程内 NER 与分词明文缓存，降低常驻内存敏感文本滞留风险。"""
    try:
        NERDetector.clear_cache()
    except Exception:
        pass
    try:
        segmenter.clear_caches()
    except Exception:
        pass


def mask_managed_file(
    src_path: str | Path,
    *,
    vault_path: str | Path,
    masked_dir: str | Path,
    whitelist_path: Optional[str | Path] = None,
    blacklist_path: Optional[str | Path] = None,
    display_name: Optional[str] = None,
    max_bytes: Optional[int] = None,
    check_binary: bool = True,
) -> Dict[str, Any]:
    """统一单文件脱敏 + NER 二次审查用例（供 Desktop 与 MCP 共用，无 UI 耦合）。"""
    src = Path(src_path)
    if not src.is_file():
        raise FileNotFoundError(f"文件不存在: {src.name}")

    size = src.stat().st_size
    if max_bytes is not None and size > max_bytes:
        raise ValueError(f"文件超过 {max_bytes // (1024 * 1024)}MB 限制: {src.name}")

    ext = src.suffix.lower()
    if check_binary and ext not in ALL_EXTS:
        with open(src, "rb") as fh:
            head = fh.read(8192)
        if looks_binary(head):
            raise ValueError(f"不支持的二进制格式: {ext or '(无扩展名)'}")

    try:
        with Vault.locked(vault_path) as vault:
            wl = load_whitelist(whitelist_path)
            bl = load_blacklist(blacklist_path)
            masked_name = vault.register_file(str(src))
            dst_path = Path(masked_dir) / masked_name
            res = mask_file_atomic(
                src,
                dst_path,
                vault,
                whitelist=wl,
                blacklist=bl,
                use_ner=True,
                audit_ner=True,
                use_vault_terms=True,
            )
    finally:
        clear_memory_caches()

    wl_vals = sorted({val for _, val in (res.whitelisted or [])})
    seen_pairs: set[Tuple[str, str]] = set()
    ner_alerts: List[Dict[str, str]] = []
    for t, v in res.ner_alerts or []:
        val = str(v).strip()
        ent_type = str(t).strip().upper() or "ORG"
        if not val or is_token(val):
            continue
        if val in bl or (val in wl and val not in bl):
            continue
        pair = (ent_type, val)
        if pair in seen_pairs:
            continue
        seen_pairs.add(pair)
        ner_alerts.append(
            {
                "type": ent_type,
                "label": TYPES.get(ent_type, ent_type),
                "value": val,
            }
        )

    return {
        "origName": display_name or src.name,
        "maskedName": masked_name,
        "maskedPath": _to_posix(dst_path),
        "size": size,
        "maskedCount": int(res.total),
        "stats": dict(res.stats),
        "whitelisted": wl_vals,
        "notes": list(res.notes),
        "residualCount": len(res.residual),
        "nerAlerts": ner_alerts,
        "pendingReview": len(ner_alerts) > 0,
    }


def _parse_mask_entry(entry: Any) -> Optional[Tuple[str, str]]:
    """解析单条补脱敏配置（dict 或 str），返回 (TYPE, value)。"""
    if isinstance(entry, dict):
        val = str(entry.get("value", "")).strip()
        t = str(entry.get("type", "ORG")).strip().upper() or "ORG"
    elif isinstance(entry, str):
        val = entry.strip()
        t = "ORG"
    else:
        return None
    return (t, val) if val else None


def _parse_actions_dict(
    actions: Dict[str, Any],
    ignore_pairs: set[Tuple[Optional[str], str]],
    whitelist_vals: List[str],
    mask_entities: List[Tuple[str, str]],
) -> bool:
    """解析字典形态的 NER 复核指令，返回是否 confirm_all。"""
    for entry in actions.get("ignore") or []:
        if isinstance(entry, dict):
            val = str(entry.get("value", "")).strip()
            t = str(entry.get("type", "")).strip().upper() or None
            if val:
                ignore_pairs.add((t, val))
        elif isinstance(entry, str) and entry.strip():
            ignore_pairs.add((None, entry.strip()))

    for entry in actions.get("whitelist") or []:
        val = str(entry.get("value", "") if isinstance(entry, dict) else entry).strip()
        if val:
            whitelist_vals.append(val)

    for entry in actions.get("mask") or []:
        parsed = _parse_mask_entry(entry)
        if parsed is not None:
            mask_entities.append(parsed)

    return bool(actions.get("confirm_all"))


def _parse_actions_list(
    actions: Sequence[Any],
    ignore_pairs: set[Tuple[Optional[str], str]],
    whitelist_vals: List[str],
    mask_entities: List[Tuple[str, str]],
) -> None:
    """解析列表形态的 NER 复核指令。"""
    for entry in actions:
        if not isinstance(entry, dict):
            continue
        act = str(entry.get("action", "")).strip().lower()
        val = str(entry.get("value", "")).strip()
        t = str(entry.get("type", "")).strip().upper()
        if not val:
            continue
        if act == "ignore":
            ignore_pairs.add((t or None, val))
        elif act == "whitelist":
            whitelist_vals.append(val)
        elif act == "mask":
            mask_entities.append((t or "ORG", val))


def _parse_ner_review_inputs(
    actions: Any,
    mask_values: Any,
    whitelist_values: Any,
    ignore_values: Any,
    confirm_all: bool,
) -> Tuple[set[Tuple[Optional[str], str]], List[str], List[Tuple[str, str]], bool]:
    """归一各类兼容参数，返回 (ignore_pairs, whitelist_vals, mask_entities, confirm_all)。"""
    ignore_pairs: set[Tuple[Optional[str], str]] = set()
    whitelist_vals: List[str] = []
    mask_entities: List[Tuple[str, str]] = []
    effective_confirm_all = bool(confirm_all)

    if isinstance(actions, dict):
        if _parse_actions_dict(actions, ignore_pairs, whitelist_vals, mask_entities):
            effective_confirm_all = True
    elif isinstance(actions, list):
        _parse_actions_list(actions, ignore_pairs, whitelist_vals, mask_entities)

    for entry in ignore_values if isinstance(ignore_values, list) else ():
        val = str(entry).strip()
        if val:
            ignore_pairs.add((None, val))

    for entry in whitelist_values if isinstance(whitelist_values, list) else ():
        val = str(entry).strip()
        if val:
            whitelist_vals.append(val)

    for entry in mask_values if isinstance(mask_values, list) else ():
        parsed = _parse_mask_entry(entry)
        if parsed is not None:
            mask_entities.append(parsed)

    return ignore_pairs, whitelist_vals, mask_entities, effective_confirm_all


def _filter_remaining_ner_alerts(
    alerts: Any,
    handled_vals: set[str],
    handled_pairs: set[Tuple[str, str]],
    confirm_all: bool,
) -> List[Dict[str, str]]:
    """过滤掉本轮已处理或全量确认的 NER 告警项。"""
    if confirm_all:
        return []
    remaining: List[Dict[str, str]] = []
    for alert in alerts or []:
        if not isinstance(alert, dict):
            continue
        a_val = str(alert.get("value", "")).strip()
        a_type = str(alert.get("type", "")).strip().upper()
        if a_val in handled_vals or (a_type, a_val) in handled_pairs:
            continue
        remaining.append(alert)
    return remaining


def apply_ner_review(
    item: Dict[str, Any],
    *,
    masked_dir: str | Path,
    vault_path: str | Path,
    whitelist_path: Optional[str | Path] = None,
    actions: Any = None,
    mask_values: Any = None,
    whitelist_values: Any = None,
    ignore_values: Any = None,
    confirm_all: bool = False,
) -> Dict[str, Any]:
    """统一 NER 二次复核用例：ignore / whitelist / 二次补脱敏（供 Desktop 与 MCP 共用）。"""
    masked_dir_resolved = Path(masked_dir).resolve()
    masked_path = Path(str(item.get("maskedPath", ""))).resolve()
    try:
        masked_path.relative_to(masked_dir_resolved)
    except ValueError as exc:
        raise ValueError("非法的脱敏文件路径。") from exc
    if not masked_path.is_file():
        raise FileNotFoundError(f"脱敏副本不存在: {item.get('maskedName', '')}")

    ignore_pairs, whitelist_vals, mask_entities, effective_confirm_all = _parse_ner_review_inputs(
        actions, mask_values, whitelist_values, ignore_values, confirm_all
    )

    updated = dict(item)
    handled_pairs: set[Tuple[str, str]] = set()
    handled_vals: set[str] = set()
    for t, val in ignore_pairs:
        if t:
            handled_pairs.add((t, val))
        else:
            handled_vals.add(val)

    wl_existing = set(updated.get("whitelisted") or [])
    for val in whitelist_vals:
        add_whitelist_word(val, whitelist_path)
        wl_existing.add(val)
        handled_vals.add(val)
    updated["whitelisted"] = sorted(wl_existing)

    if mask_entities:
        mask_vals_set = {v for _, v in mask_entities}
        wl = load_whitelist(whitelist_path) - mask_vals_set
        extra_finders = make_literal_finders(mask_entities)
        try:
            with Vault.locked(vault_path) as vault:
                res = mask_file_atomic(
                    masked_path,
                    masked_path,
                    vault,
                    whitelist=wl,
                    blacklist=None,
                    use_ner=False,
                    audit_ner=False,
                    use_vault_terms=False,
                    extra_rules=extra_finders,
                )
        finally:
            clear_memory_caches()

        updated["maskedCount"] = int(updated.get("maskedCount", 0)) + int(res.total)
        stats = dict(updated.get("stats") or {})
        for k, v in (res.stats or {}).items():
            stats[k] = int(stats.get(k, 0)) + int(v)
        updated["stats"] = stats
        for t, val in mask_entities:
            handled_pairs.add((t, val))
            handled_vals.add(val)

    remaining = _filter_remaining_ner_alerts(
        updated.get("nerAlerts"), handled_vals, handled_pairs, effective_confirm_all
    )
    updated["nerAlerts"] = remaining
    updated["pendingReview"] = len(remaining) > 0
    return updated
