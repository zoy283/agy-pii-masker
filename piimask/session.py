"""插件持久化数据与会话状态管理。

统一 MCP App 侧边面板与 PostInvocation 还原钩子的本地数据目录：
- 优先使用环境变量 PII_MASKER_DATA_DIR / PLUGIN_DATA
- 默认落盘于 ~/.gemini/antigravity/plugin_data/pii-masker/
  ├── vault.json      # 全局/当前工作映射库（模型不可访问）
  ├── state.json      # 侧边面板挂载文件清单与已还原步骤记录
  ├── masked/         # 脱敏且混淆文件名的安全副本 (doc_1.txt, doc_2.docx ...)
  └── restored/       # 自动旁路还原 & 手动拖入还原的明文输出目录
"""

from __future__ import annotations

import json
import os
import tempfile
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

DEFAULT_PLUGIN_DATA = Path.home() / ".gemini" / "antigravity" / "plugin_data" / "pii-masker"
DEFAULT_MASKED_TTL_DAYS = 7
DEFAULT_VAULT_TTL_DAYS = 30


def get_data_dir(override: Optional[str | Path] = None) -> Path:
    """获取插件持久化根目录（供 MCP Server 与 PostInvocation Hook 共享）。"""
    if override:
        d = Path(override)
    else:
        candidates = (
            os.environ.get("PII_MASKER_DATA_DIR", "").strip(),
            os.environ.get("PLUGIN_DATA", "").strip(),
        )
        env_dir = next((c for c in candidates if c and "${" not in c), "")
        d = Path(env_dir) if env_dir else DEFAULT_PLUGIN_DATA
    d.mkdir(parents=True, exist_ok=True)
    return d


def get_masked_dir(data_dir: Optional[str | Path] = None) -> Path:
    d = get_data_dir(data_dir) / "masked"
    d.mkdir(parents=True, exist_ok=True)
    return d


def get_restored_dir(data_dir: Optional[str | Path] = None) -> Path:
    d = get_data_dir(data_dir) / "restored"
    d.mkdir(parents=True, exist_ok=True)
    return d


def get_shared_vault_path(data_dir: Optional[str | Path] = None) -> Path:
    return get_data_dir(data_dir) / "vault.json"


def get_shared_state_path(data_dir: Optional[str | Path] = None) -> Path:
    return get_data_dir(data_dir) / "state.json"


def load_shared_state(data_dir: Optional[str | Path] = None) -> Dict[str, Any]:
    p = get_shared_state_path(data_dir)
    if not p.exists():
        return {"attached_files": [], "restored_steps": {}, "recent_restored": []}
    try:
        with open(p, "r", encoding="utf-8") as fh:
            data = json.load(fh)
            if isinstance(data, dict):
                data.setdefault("attached_files", [])
                data.setdefault("restored_steps", {})
                data.setdefault("recent_restored", [])
                return data
    except Exception:
        pass
    return {"attached_files": [], "restored_steps": {}, "recent_restored": []}


def save_shared_state(state: Dict[str, Any], data_dir: Optional[str | Path] = None) -> None:
    p = get_shared_state_path(data_dir)
    p.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(p.parent), suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(state, fh, ensure_ascii=False, indent=2)
        os.replace(tmp, p)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def record_recent_restored(
    item: Dict[str, Any],
    *,
    source: str,
    max_items: int = 15,
    data_dir: Optional[str | Path] = None,
) -> List[Dict[str, Any]]:
    """向 state.json["recent_restored"] 置顶写入一条还原记录，按 restoredPath 去重并截断。"""
    restored_path = str(item.get("restoredPath", "")).replace("\\", "/").strip()
    entry: Dict[str, Any] = {
        "inputName": str(item.get("inputName", "")),
        "restoredName": str(item.get("restoredName", "")),
        "restoredPath": restored_path,
        "restoredCount": int(item.get("restoredCount", 0)),
        "missingCount": int(item.get("missingCount", 0)),
        "missingTokens": list(item.get("missingTokens") or [])[:10],
        "source": str(source).strip() or "manual",
        "timestamp": datetime.now().isoformat(timespec="seconds"),
    }

    state = load_shared_state(data_dir)
    existing = state.get("recent_restored")
    if not isinstance(existing, list):
        existing = []

    new_key = restored_path.lower()
    deduped: List[Dict[str, Any]] = [entry]
    for rec in existing:
        if not isinstance(rec, dict):
            continue
        rec_path = str(rec.get("restoredPath", "")).replace("\\", "/").strip().lower()
        if new_key and rec_path == new_key:
            continue
        deduped.append(rec)

    limit = max(1, int(max_items))
    recent = deduped[:limit]
    state["recent_restored"] = recent
    save_shared_state(state, data_dir=data_dir)
    return recent


def clear_recent_restored(data_dir: Optional[str | Path] = None) -> List[Dict[str, Any]]:
    """仅清空 state.json["recent_restored"] 展示列表（不删除磁盘文件，不动 vault.json）。"""
    state = load_shared_state(data_dir)
    state["recent_restored"] = []
    save_shared_state(state, data_dir=data_dir)
    return []


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return max(0, int(raw))
    except ValueError:
        return default


def cleanup_stale_data(
    data_dir: Optional[str | Path] = None,
    *,
    masked_ttl_days: Optional[int] = None,
    vault_ttl_days: Optional[int] = None,
) -> Dict[str, int]:
    """静默自动清理过期的脱敏中间副本与陈旧映射条目（永不删除 restored/ 明文目录）。

    - masked/ 目录下超过 masked_ttl_days（默认 7 天）未修改的文件自动删除；
    - vault.json 中超过 vault_ttl_days（默认 30 天）未使用的映射/文件条目自动淘汰，
      计数器保持单调递增不回绕，避免撞号；
    - 环境变量 PII_MASKER_MASKED_TTL_DAYS / PII_MASKER_VAULT_TTL_DAYS 设为 0 可关闭对应清理。
    """
    m_days = (
        _env_int("PII_MASKER_MASKED_TTL_DAYS", DEFAULT_MASKED_TTL_DAYS)
        if masked_ttl_days is None
        else max(0, int(masked_ttl_days))
    )
    v_days = (
        _env_int("PII_MASKER_VAULT_TTL_DAYS", DEFAULT_VAULT_TTL_DAYS)
        if vault_ttl_days is None
        else max(0, int(vault_ttl_days))
    )

    stats = {"masked_removed": 0, "vault_entries_removed": 0, "vault_files_removed": 0}

    # 1. 清理过期的 masked/ 脱敏副本
    if m_days > 0:
        try:
            masked_dir = get_masked_dir(data_dir)
            cutoff_ts = time.time() - m_days * 86400
            for child in masked_dir.iterdir():
                if not child.is_file():
                    continue
                try:
                    if child.stat().st_mtime < cutoff_ts:
                        child.unlink()
                        stats["masked_removed"] += 1
                except OSError:
                    pass
        except Exception:
            pass

    # 2. 同步剔除 state.json["attached_files"] 中已失效的条目
    if stats["masked_removed"] > 0:
        try:
            state = load_shared_state(data_dir)
            attached = state.get("attached_files")
            if isinstance(attached, list) and attached:
                kept = [
                    it for it in attached
                    if not isinstance(it, dict)
                    or not it.get("maskedPath")
                    or os.path.isfile(str(it["maskedPath"]))
                ]
                if len(kept) != len(attached):
                    state["attached_files"] = kept
                    save_shared_state(state, data_dir=data_dir)
        except Exception:
            pass

    # 3. 淘汰 vault.json 中长期未使用的陈旧条目
    if v_days > 0:
        try:
            vault_path = get_shared_vault_path(data_dir)
            if vault_path.is_file():
                from .vault import Vault

                vault = Vault.load(str(vault_path))
                rm_entries, rm_files = vault.prune_stale(max_age_days=v_days)
                if rm_entries or rm_files:
                    vault.save(str(vault_path))
                    stats["vault_entries_removed"] = rm_entries
                    stats["vault_files_removed"] = rm_files
        except Exception:
            pass

    return stats


# ---------------------------------------------------------------------------
# 兼容旧 API（供历史测试/调用平滑过渡）
# ---------------------------------------------------------------------------

def get_session_dir(conversation_id: str = "default", artifact_dir: Optional[str] = None) -> Path:
    return get_data_dir()


def get_vault_path(conversation_id: str = "default", artifact_dir: Optional[str] = None) -> Path:
    return get_shared_vault_path()


def load_state(conversation_id: str = "default", artifact_dir: Optional[str] = None) -> Dict[str, Any]:
    return load_shared_state()


def save_state(conversation_id: str, state: Dict[str, Any], artifact_dir: Optional[str] = None) -> None:
    save_shared_state(state)
