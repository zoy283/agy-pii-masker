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

import hashlib
import json
import os
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple, TypeVar

from .vault import atomic_replace, file_lock

DEFAULT_PLUGIN_DATA = Path.home() / ".gemini" / "antigravity" / "plugin_data" / "pii-masker"
AGY_PLUGIN_INSTALL_DIR = Path.home() / ".gemini" / "config" / "plugins" / "pii-masker"
DEFAULT_MASKED_TTL_DAYS = 7
DEFAULT_VAULT_TTL_DAYS = 30

_T = TypeVar("_T")


def _default_desktop_data_dir() -> Path:
    if sys.platform == "win32":
        local_app = os.environ.get("LOCALAPPDATA", "").strip()
        if local_app:
            return Path(local_app) / "agy-pii-masker"
        return Path.home() / ".agy-pii-masker"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "agy-pii-masker"
    xdg_data = os.environ.get("XDG_DATA_HOME", "").strip()
    if xdg_data:
        return Path(xdg_data) / "agy-pii-masker"
    return Path.home() / ".local" / "share" / "agy-pii-masker"


def is_agy_plugin_installed() -> bool:
    """检测本机是否已安装 Antigravity pii-masker 插件。"""
    return (AGY_PLUGIN_INSTALL_DIR / "plugin.json").is_file() or DEFAULT_PLUGIN_DATA.exists()


def resolve_scoped_dir(base_dir: Path, scope: str) -> Path:
    """将基础数据目录隔离到按 scope（工作区路径或项目标识）哈希的子目录下。"""
    cleaned = str(scope or "").strip()
    if not cleaned:
        return base_dir
    try:
        norm = os.path.normcase(os.path.abspath(cleaned)) if (os.path.sep in cleaned or "/" in cleaned or ":" in cleaned) else cleaned.lower()
    except Exception:
        norm = cleaned.lower()
    digest = hashlib.sha1(norm.encode("utf-8")).hexdigest()[:12]
    return base_dir / "scopes" / digest


def _apply_workspace_scope(d: Path) -> Path:
    scope = os.environ.get("PII_MASKER_WORKSPACE_SCOPE", "").strip()
    if scope:
        return resolve_scoped_dir(d, scope)
    return d


def resolve_desktop_data_dir(override: Optional[str | Path] = None) -> Path:
    """Desktop 数据目录解析顺序：
    1. 显式 override 参数；
    2. 显式环境变量 PII_MASKER_DATA_DIR；
    3. 检测到已安装 AGY 插件时复用插件用户数据目录；
    4. 使用 Desktop 独立数据目录（不可写时回退到项目本地 .desktop_data）。
    """
    if override:
        d = Path(override)
        d.mkdir(parents=True, exist_ok=True)
        return d

    env_dir = os.environ.get("PII_MASKER_DATA_DIR", "").strip()
    if env_dir and "${" not in env_dir:
        d = Path(env_dir)
    elif is_agy_plugin_installed():
        d = DEFAULT_PLUGIN_DATA
    else:
        d = _default_desktop_data_dir()

    d = _apply_workspace_scope(d)
    try:
        d.mkdir(parents=True, exist_ok=True)
        return d
    except OSError:
        fallback = _apply_workspace_scope(Path(__file__).resolve().parent.parent / ".desktop_data")
        fallback.mkdir(parents=True, exist_ok=True)
        return fallback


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
        d = _apply_workspace_scope(d)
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
    with file_lock(p):
        fd, tmp = tempfile.mkstemp(dir=str(p.parent), suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(state, fh, ensure_ascii=False, indent=2)
            atomic_replace(tmp, p)
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise


def update_shared_state(
    mutator: Callable[[Dict[str, Any]], _T],
    data_dir: Optional[str | Path] = None,
) -> Tuple[Dict[str, Any], _T]:
    """跨进程事务锁保护的 state.json 读写事务：获取锁 -> 读最新文件 -> 修改 -> 原子替换 -> 释放锁。"""
    p = get_shared_state_path(data_dir)
    p.parent.mkdir(parents=True, exist_ok=True)
    with file_lock(p):
        state = load_shared_state(data_dir)
        result = mutator(state)
        save_shared_state(state, data_dir=data_dir)
        return state, result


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

    def _mutate(state: Dict[str, Any]) -> List[Dict[str, Any]]:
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
        return recent

    _, recent = update_shared_state(_mutate, data_dir=data_dir)
    return recent


def clear_recent_restored(data_dir: Optional[str | Path] = None) -> List[Dict[str, Any]]:
    """仅清空 state.json["recent_restored"] 展示列表（不删除磁盘文件，不动 vault.json）。"""

    def _mutate(state: Dict[str, Any]) -> List[Dict[str, Any]]:
        state["recent_restored"] = []
        return []

    _, recent = update_shared_state(_mutate, data_dir=data_dir)
    return recent


def get_desktop_state_path(data_dir: Optional[str | Path] = None) -> Path:
    return resolve_desktop_data_dir(data_dir) / "desktop_state.json"


def _default_desktop_state() -> Dict[str, Any]:
    return {
        "on_top": True,
        "auto_overwrite": False,
        "masked_files": [],
        "restored_files": [],
    }


def load_desktop_state(data_dir: Optional[str | Path] = None) -> Dict[str, Any]:
    p = get_desktop_state_path(data_dir)
    if not p.exists():
        return _default_desktop_state()
    try:
        with open(p, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict):
            return {
                "on_top": bool(data.get("on_top", True)),
                "auto_overwrite": bool(data.get("auto_overwrite", False)),
                "masked_files": list(data.get("masked_files"))
                if isinstance(data.get("masked_files"), list)
                else [],
                "restored_files": list(data.get("restored_files"))
                if isinstance(data.get("restored_files"), list)
                else [],
            }
    except Exception:
        pass
    return _default_desktop_state()


def save_desktop_state(state: Dict[str, Any], data_dir: Optional[str | Path] = None) -> None:
    p = get_desktop_state_path(data_dir)
    p.parent.mkdir(parents=True, exist_ok=True)
    with file_lock(p):
        fd, tmp = tempfile.mkstemp(dir=str(p.parent), suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(state, fh, ensure_ascii=False, indent=2)
            atomic_replace(tmp, p)
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise


def update_desktop_state(
    mutator: Callable[[Dict[str, Any]], _T],
    data_dir: Optional[str | Path] = None,
) -> Tuple[Dict[str, Any], _T]:
    """跨进程锁保护的 desktop_state.json 读写事务。"""
    p = get_desktop_state_path(data_dir)
    p.parent.mkdir(parents=True, exist_ok=True)
    with file_lock(p):
        state = load_desktop_state(data_dir)
        result = mutator(state)
        save_desktop_state(state, data_dir=data_dir)
        return state, result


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

    # 2. 同步清理 state.json 中已失效的 attached_files / file_meta，并截断过长的 restored_steps
    try:
        state_path = get_shared_state_path(data_dir)
        if state_path.is_file():
            with file_lock(state_path):
                cur_state = load_shared_state(data_dir)
                changed = False

                attached = cur_state.get("attached_files")
                if isinstance(attached, list) and attached:
                    kept = [
                        it for it in attached
                        if not isinstance(it, dict)
                        or not it.get("maskedPath")
                        or os.path.isfile(str(it["maskedPath"]))
                    ]
                    if len(kept) != len(attached):
                        cur_state["attached_files"] = kept
                        changed = True

                file_meta = cur_state.get("file_meta")
                if isinstance(file_meta, dict) and file_meta:
                    kept_meta = {
                        k: v for k, v in file_meta.items()
                        if isinstance(v, dict)
                        and (not v.get("maskedPath") or os.path.isfile(str(v["maskedPath"])))
                    }
                    if len(kept_meta) != len(file_meta):
                        cur_state["file_meta"] = kept_meta
                        changed = True

                restored_steps = cur_state.get("restored_steps")
                if isinstance(restored_steps, dict) and len(restored_steps) > 200:
                    cur_state["restored_steps"] = dict(list(restored_steps.items())[-200:])
                    changed = True

                if changed:
                    save_shared_state(cur_state, data_dir=data_dir)
    except Exception:
        pass

    # 3. 淘汰 vault.json 中长期未使用的陈旧条目
    if v_days > 0:
        try:
            vault_path = get_shared_vault_path(data_dir)
            if vault_path.is_file():
                from .vault import Vault

                with Vault.locked(vault_path, save=False) as vault:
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
