"""Desktop 桌面端有状态服务与本地持久化管理。

承接桌面工作台专属的数据目录解析、desktop_state.json 读写事务与 PrivacyService；
无状态核心脱敏/还原/NER 复核用例统一委托 piimask.service 与 piimask.restore_service。
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, TypeVar

from piimask import restore_service, session as _session
from piimask.engine import Masker, iter_tokens
from piimask.ner import is_ner_available
from piimask.restore_service import restore_file_guarded
from piimask.service import apply_ner_review, clear_memory_caches, mask_managed_file
from piimask.session import (
    AGY_PLUGIN_INSTALL_DIR,
    apply_workspace_scope,
    cleanup_stale_data,
    get_masked_dir,
    get_restored_dir,
    get_shared_state_path,
    get_shared_vault_path,
    record_recent_restored,
)
from piimask.vault import Vault, atomic_replace, file_lock
from piimask.wordlist import load_blacklist, load_whitelist, save_blacklist, save_whitelist

MAX_FILE_BYTES = 50 * 1024 * 1024  # 50 MiB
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
    elif _session.is_agy_plugin_installed():
        d = _session.DEFAULT_PLUGIN_DATA
    else:
        d = _default_desktop_data_dir()

    d = apply_workspace_scope(d)
    try:
        d.mkdir(parents=True, exist_ok=True)
        return d
    except OSError:
        fallback = apply_workspace_scope(Path(__file__).resolve().parent.parent / ".desktop_data")
        fallback.mkdir(parents=True, exist_ok=True)
        return fallback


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
) -> tuple[Dict[str, Any], _T]:
    """跨进程锁保护的 desktop_state.json 读写事务。"""
    p = get_desktop_state_path(data_dir)
    p.parent.mkdir(parents=True, exist_ok=True)
    with file_lock(p):
        state = load_desktop_state(data_dir)
        result = mutator(state)
        save_desktop_state(state, data_dir=data_dir)
        return state, result


def _to_posix(path: str | Path) -> str:
    return str(path).replace("\\", "/")


def _norm_path_key(path: str | Path) -> str:
    try:
        return os.path.normcase(os.path.abspath(str(path)))
    except Exception:
        return str(path).replace("\\", "/").lower()


def _upsert_state_list(
    items: List[Dict[str, Any]],
    new_item: Dict[str, Any],
    *,
    key_field: str,
    max_items: int = 30,
) -> List[Dict[str, Any]]:
    new_key = _norm_path_key(new_item.get(key_field, ""))
    out: List[Dict[str, Any]] = [new_item]
    for rec in items:
        if not isinstance(rec, dict):
            continue
        if new_key and _norm_path_key(rec.get(key_field, "")) == new_key:
            continue
        out.append(rec)
    return out[:max_items]


class PrivacyService:
    """线程安全 + 跨进程事务锁保护的 Desktop 隐私脱敏/还原有状态服务。"""

    def __init__(
        self,
        data_dir: Optional[str | Path] = None,
        *,
        whitelist_path: Optional[str | Path] = None,
        blacklist_path: Optional[str | Path] = None,
    ) -> None:
        self.data_dir = resolve_desktop_data_dir(data_dir)
        self.masked_dir = get_masked_dir(self.data_dir)
        self.restored_dir = get_restored_dir(self.data_dir)
        self.vault_path = get_shared_vault_path(self.data_dir)
        self.whitelist_path = self._resolve_list_path(
            whitelist_path, "PII_MASKER_WHITELIST_PATH", "whitelist.json", explicit_data_dir=data_dir is not None
        )
        self.blacklist_path = self._resolve_list_path(
            blacklist_path, "PII_MASKER_BLACKLIST_PATH", "blacklist.json", explicit_data_dir=data_dir is not None
        )
        self._lock = threading.RLock()
        self._jobs: Dict[str, Dict[str, Any]] = {}

    def _resolve_list_path(
        self,
        override: Optional[str | Path],
        env_name: str,
        filename: str,
        *,
        explicit_data_dir: bool,
    ) -> Path:
        if override:
            return Path(override)
        env_val = os.environ.get(env_name, "").strip()
        if env_val:
            return Path(env_val)
        if not explicit_data_dir and _session.is_agy_plugin_installed():
            return AGY_PLUGIN_INSTALL_DIR / filename
        return self.data_dir / filename

    def _safe_load_vault(self) -> Vault:
        try:
            return Vault.load_locked(self.vault_path)
        except Exception:
            return Vault()

    def _prune_missing_files(self) -> Dict[str, Any]:
        def _mutate(state: Dict[str, Any]) -> None:
            masked = state.get("masked_files") or []
            restored = state.get("restored_files") or []
            state["masked_files"] = [
                it for it in masked
                if isinstance(it, dict) and os.path.isfile(str(it.get("maskedPath", "")))
            ]
            state["restored_files"] = [
                it for it in restored
                if isinstance(it, dict) and os.path.isfile(str(it.get("restoredPath", "")))
            ]

        state, _ = update_desktop_state(_mutate, data_dir=self.data_dir)
        return state

    def clear_memory_caches(self) -> None:
        """清空进程内 NER 与分词明文缓存，降低常驻内存敏感文本滞留风险。"""
        clear_memory_caches()

    def startup_cleanup(self) -> Dict[str, int]:
        """执行启动清理（7天脱敏副本、30天陈旧映射，永不删 restored/）。"""
        with self._lock:
            stats = cleanup_stale_data(self.data_dir)
            self._prune_missing_files()
            return stats

    def get_state(self) -> Dict[str, Any]:
        with self._lock:
            state = self._prune_missing_files()
            vault = self._safe_load_vault()
            wl = sorted(load_whitelist(self.whitelist_path))
            bl = sorted(load_blacklist(self.blacklist_path))
            return {
                "maskedFiles": list(state.get("masked_files", [])),
                "restoredFiles": list(state.get("restored_files", [])),
                "whitelist": wl,
                "blacklist": bl,
                "vaultStats": {
                    "entries": len(vault.entries),
                    "files": len(vault.files),
                },
                "nerAvailable": is_ner_available(),
                "onTop": bool(state.get("on_top", True)),
                "autoOverwrite": bool(state.get("auto_overwrite", False)),
                "dataDir": _to_posix(self.data_dir),
                "maskedDir": _to_posix(self.masked_dir),
                "restoredDir": _to_posix(self.restored_dir),
            }

    def mask_files(self, file_paths: Sequence[str | Path]) -> Dict[str, Any]:
        """对本地文件执行脱敏 + NER 二次审查，并更新 desktop_state.json。"""
        with self._lock:
            results: List[Dict[str, Any]] = []
            errors: List[Dict[str, str]] = []
            try:
                return self._mask_files_impl(file_paths, results, errors)
            finally:
                self.clear_memory_caches()

    def _mask_files_impl(
        self,
        file_paths: Sequence[str | Path],
        results: List[Dict[str, Any]],
        errors: List[Dict[str, str]],
    ) -> Dict[str, Any]:
        for raw_path in file_paths or ():
            src = Path(raw_path)
            try:
                item = mask_managed_file(
                    src,
                    vault_path=self.vault_path,
                    masked_dir=self.masked_dir,
                    whitelist_path=self.whitelist_path,
                    blacklist_path=self.blacklist_path,
                    max_bytes=MAX_FILE_BYTES,
                )
            except Exception as exc:
                errors.append({"path": str(raw_path), "error": str(exc)})
                continue

            job_id = uuid.uuid4().hex[:12]
            item["jobId"] = job_id
            item["origPath"] = _to_posix(src.resolve())
            item["timestamp"] = datetime.now().isoformat(timespec="seconds")
            self._jobs[job_id] = item
            results.append(item)

            def _save_masked(state: Dict[str, Any], entry=item) -> None:
                cur = state.get("masked_files") or []
                state["masked_files"] = _upsert_state_list(
                    cur, entry, key_field="maskedPath", max_items=30
                )

            update_desktop_state(_save_masked, data_dir=self.data_dir)

        state = self._prune_missing_files()
        vault = self._safe_load_vault()
        return {
            "files": results,
            "errors": errors,
            "maskedFiles": list(state.get("masked_files", [])),
            "vaultStats": {
                "entries": len(vault.entries),
                "files": len(vault.files),
            },
        }

    def _find_job_item(self, job_id: str) -> Optional[Dict[str, Any]]:
        if job_id in self._jobs:
            return dict(self._jobs[job_id])
        state = load_desktop_state(self.data_dir)
        for item in state.get("masked_files", []):
            if isinstance(item, dict) and (
                item.get("jobId") == job_id or item.get("maskedName") == job_id
            ):
                return dict(item)
        return None

    def resolve_ner_alerts(self, job_id: str, actions: Any) -> Dict[str, Any]:
        """执行 NER 二次审查操作：ignore（本次忽略）/ whitelist（全局白名单）/ mask（二次脱敏）。"""
        with self._lock:
            item = self._find_job_item(str(job_id or "").strip())
            if not item:
                raise ValueError(f"未找到待复核任务: {job_id}")

            item = apply_ner_review(
                item,
                masked_dir=self.masked_dir,
                vault_path=self.vault_path,
                whitelist_path=self.whitelist_path,
                actions=actions,
            )
            self._jobs[item["jobId"]] = item

            def _update_item(state: Dict[str, Any]) -> None:
                cur = state.get("masked_files") or []
                updated_list = []
                replaced = False
                target_key = _norm_path_key(item.get("maskedPath", ""))
                for rec in cur:
                    if isinstance(rec, dict) and (
                        rec.get("jobId") == item["jobId"]
                        or (target_key and _norm_path_key(rec.get("maskedPath", "")) == target_key)
                    ):
                        updated_list.append(item)
                        replaced = True
                    else:
                        updated_list.append(rec)
                if not replaced:
                    updated_list.insert(0, item)
                state["masked_files"] = updated_list[:30]

            state, _ = update_desktop_state(_update_item, data_dir=self.data_dir)
            vault = self._safe_load_vault()
            return {
                "jobId": item["jobId"],
                "file": item,
                "whitelist": sorted(load_whitelist(self.whitelist_path)),
                "blacklist": sorted(load_blacklist(self.blacklist_path)),
                "vaultStats": {
                    "entries": len(vault.entries),
                    "files": len(vault.files),
                },
                "maskedFiles": list(state.get("masked_files", [])),
            }

    def mask_text(self, text: str) -> Dict[str, Any]:
        """对纯文本执行脱敏并更新映射库（绝不落盘或打印明文）。"""
        with self._lock:
            raw = str(text or "")
            if not raw.strip():
                return {
                    "maskedText": raw,
                    "maskedCount": 0,
                    "stats": {},
                    "changed": False,
                }
            wl = load_whitelist(self.whitelist_path)
            bl = load_blacklist(self.blacklist_path)
            stats: Dict[str, int] = {}
            try:
                with Vault.locked(self.vault_path, save=False) as vault:
                    masker = Masker(
                        vault,
                        use_ner=True,
                        audit_ner=False,
                        whitelist=wl,
                        blacklist=bl,
                        use_vault_terms=True,
                    )
                    res = masker.mask_text(raw, stats)
                    if res.total > 0:
                        vault.save(str(self.vault_path))
                return {
                    "maskedText": res.text,
                    "maskedCount": int(res.total),
                    "stats": stats,
                    "changed": res.text != raw,
                }
            finally:
                self.clear_memory_caches()

    def has_known_placeholders(self, text: str) -> bool:
        """检查文本中是否包含当前 Vault 中已知的占位符或混淆文件名。"""
        with self._lock:
            if not text:
                return False
            vault = self._safe_load_vault()
            if not vault.entries and not vault.files:
                return False
            for m in iter_tokens(text):
                type_ = m.group(1).upper()
                n = int(m.group(2))
                if vault.value_of_parts(type_, n) is not None:
                    return True
            if vault.files and vault.contains_masked_filename(text):
                return True
            return False

    def restore_text(self, text: str) -> Dict[str, Any]:
        """还原包含已知占位符/混淆文件名的文本，绝不落盘明文。"""
        with self._lock:
            raw = str(text or "")
            if not raw:
                return {
                    "restoredText": "",
                    "restoredCount": 0,
                    "missingCount": 0,
                    "missingTokens": [],
                    "changed": False,
                    "hasKnownHit": False,
                }
            vault = self._safe_load_vault()
            masker = Masker(vault, use_ner=False, audit_ner=False)
            out = masker.restore_text(raw, annotate=False)
            restored_cnt = int(masker.restore_stats.get("restored", 0))
            missing_cnt = int(masker.restore_stats.get("missing", 0))
            missing_tokens = list(masker.restore_stats.get("missing_tokens") or [])
            changed = out != raw
            has_known_hit = restored_cnt > 0 or changed
            if has_known_hit and getattr(vault, "_touched", False) and hasattr(vault, "flush_last_used"):
                try:
                    vault.flush_last_used(self.vault_path)
                except Exception:
                    pass
            return {
                "restoredText": out,
                "restoredCount": restored_cnt,
                "missingCount": missing_cnt,
                "missingTokens": missing_tokens,
                "changed": changed,
                "hasKnownHit": has_known_hit,
            }

    def file_needs_restore(self, path: str | Path) -> bool:
        """判断本地文件是否包含当前 Vault 已知占位符或混淆文件名。"""
        with self._lock:
            vault = self._safe_load_vault()
            return restore_service.file_needs_restore(
                path, vault, require_masked_filename=False
            )

    def restore_files(
        self,
        file_paths: Sequence[str | Path],
        *,
        source: str = "manual",
    ) -> Dict[str, Any]:
        """将指定文件只读还原为纯明文至 restored/ 目录，不修改原文件。"""
        with self._lock:
            vault = self._safe_load_vault()
            restored_items: List[Dict[str, Any]] = []
            skipped_items: List[Dict[str, str]] = []
            errors: List[Dict[str, str]] = []
            has_shared_state = get_shared_state_path(self.data_dir).is_file()

            for raw_path in file_paths or ():
                src = Path(raw_path)
                if not src.is_file():
                    errors.append({"path": str(raw_path), "error": f"文件不存在: {src.name}"})
                    continue

                if not vault.entries and not vault.files:
                    skipped_items.append({"path": str(src), "name": src.name, "reason": "映射库为空"})
                    continue

                try:
                    info = restore_file_guarded(
                        src,
                        vault,
                        self.restored_dir,
                        overwrite=True,
                        vault_path=self.vault_path,
                        require_masked_filename=False,
                        include_body_filenames=(str(source).strip().lower() == "manual"),
                    )
                except Exception as exc:
                    errors.append({"path": str(src), "error": str(exc)})
                    continue

                if info.get("skipped"):
                    skipped_items.append(
                        {
                            "path": str(src),
                            "name": src.name,
                            "reason": str(info.get("skipReason") or "未命中已知占位符"),
                        }
                    )
                    continue

                info.pop("skipped", None)
                info.pop("skipReason", None)
                info["source"] = str(source).strip() or "manual"
                info["timestamp"] = datetime.now().isoformat(timespec="seconds")
                restored_items.append(info)

                def _save_restored(state: Dict[str, Any], entry=info) -> None:
                    cur = state.get("restored_files") or []
                    state["restored_files"] = _upsert_state_list(
                        cur, entry, key_field="restoredPath", max_items=30
                    )

                update_desktop_state(_save_restored, data_dir=self.data_dir)
                if has_shared_state:
                    try:
                        record_recent_restored(info, source=info["source"], data_dir=self.data_dir)
                    except Exception:
                        pass

            state = self._prune_missing_files()
            return {
                "files": restored_items,
                "skipped": skipped_items,
                "errors": errors,
                "restoredFiles": list(state.get("restored_files", [])),
            }

    def get_lists(self) -> Dict[str, List[str]]:
        with self._lock:
            return {
                "whitelist": sorted(load_whitelist(self.whitelist_path)),
                "blacklist": sorted(load_blacklist(self.blacklist_path)),
            }

    def update_lists(
        self,
        whitelist: Optional[Iterable[str]] = None,
        blacklist: Optional[Iterable[str]] = None,
    ) -> Dict[str, List[str]]:
        with self._lock:
            if whitelist is not None:
                save_whitelist(whitelist, self.whitelist_path)
            if blacklist is not None:
                save_blacklist(blacklist, self.blacklist_path)
            return {
                "whitelist": sorted(load_whitelist(self.whitelist_path)),
                "blacklist": sorted(load_blacklist(self.blacklist_path)),
            }

    def set_window_options(
        self,
        *,
        on_top: Optional[bool] = None,
        auto_overwrite: Optional[bool] = None,
    ) -> Dict[str, bool]:
        with self._lock:
            def _mutate(state: Dict[str, Any]) -> Dict[str, bool]:
                if on_top is not None:
                    state["on_top"] = bool(on_top)
                if auto_overwrite is not None:
                    state["auto_overwrite"] = bool(auto_overwrite)
                return {
                    "onTop": bool(state.get("on_top", True)),
                    "autoOverwrite": bool(state.get("auto_overwrite", False)),
                }

            _, opts = update_desktop_state(_mutate, data_dir=self.data_dir)
            return opts

    def clear_masked_files(self) -> List[Dict[str, Any]]:
        with self._lock:
            self._jobs.clear()
            update_desktop_state(
                lambda s: s.__setitem__("masked_files", []), data_dir=self.data_dir
            )
            return []

    def clear_restored_files(self) -> List[Dict[str, Any]]:
        with self._lock:
            update_desktop_state(
                lambda s: s.__setitem__("restored_files", []), data_dir=self.data_dir
            )
            return []

    def remove_list_item(self, kind: str, path: str) -> List[Dict[str, Any]]:
        """仅从前端展示列表中移除单条记录，绝不删除磁盘文件。"""
        norm_kind = str(kind or "").strip().lower()
        if norm_kind not in ("masked", "restored"):
            raise ValueError("无效的列表类型")
        target = str(path or "").strip()
        target_key = _norm_path_key(target) if target else ""
        list_key = "masked_files" if norm_kind == "masked" else "restored_files"
        path_key = "maskedPath" if norm_kind == "masked" else "restoredPath"

        with self._lock:
            def _mutate(state: Dict[str, Any]) -> None:
                cur = list(state.get(list_key) or [])
                kept: List[Dict[str, Any]] = []
                for it in cur:
                    if not isinstance(it, dict):
                        continue
                    item_path = str(it.get(path_key, "")).strip()
                    if target and (
                        item_path == target
                        or _to_posix(item_path) == _to_posix(target)
                        or (target_key and _norm_path_key(item_path) == target_key)
                    ):
                        if norm_kind == "masked":
                            job_id = str(it.get("jobId") or "")
                            if job_id:
                                self._jobs.pop(job_id, None)
                        continue
                    kept.append(it)
                state[list_key] = kept

            update_desktop_state(_mutate, data_dir=self.data_dir)
            state = self._prune_missing_files()
            return list(state.get(list_key, []))
