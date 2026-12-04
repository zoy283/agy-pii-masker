"""统一隐私保护业务服务层：为桌面端（及后续其他端）提供线程/跨进程安全的业务操作。"""

from __future__ import annotations

import os
import tempfile
import threading
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from . import restore_service, segmenter
from .blacklist import (
    load_blacklist,
    save_blacklist,
)
from .engine import Masker, iter_tokens
from .handlers import ALL_EXTS, FileResult, looks_binary, process
from .ner import NERDetector, is_ner_available
from .restore_service import restore_file_to_dir
from .rules import TYPES, is_token, make_literal_finders
from .session import (
    AGY_PLUGIN_INSTALL_DIR,
    cleanup_stale_data,
    get_masked_dir,
    get_restored_dir,
    get_shared_state_path,
    get_shared_vault_path,
    is_agy_plugin_installed,
    load_desktop_state,
    record_recent_restored,
    resolve_desktop_data_dir,
    update_desktop_state,
)
from .vault import Vault, atomic_replace
from .whitelist import (
    add_word as add_whitelist_word,
    load_whitelist,
    save_whitelist,
)

MAX_FILE_BYTES = 50 * 1024 * 1024  # 50 MiB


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
    """线程安全 + 跨进程事务锁保护的统一隐私脱敏/还原服务。"""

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
        if not explicit_data_dir and is_agy_plugin_installed():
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
        NERDetector.clear_cache()
        segmenter.clear_caches()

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
                if not src.is_file():
                    errors.append({"path": str(raw_path), "error": f"文件不存在: {src.name}"})
                    continue

                try:
                    size = src.stat().st_size
                except OSError as exc:
                    errors.append({"path": str(src), "error": f"读取文件大小失败: {exc}"})
                    continue

                if size > MAX_FILE_BYTES:
                    errors.append({"path": str(src), "error": f"文件超过 50MB 限制: {src.name}"})
                    continue

                ext = src.suffix.lower()
                if ext not in ALL_EXTS:
                    try:
                        with open(src, "rb") as fh:
                            head = fh.read(8192)
                        if looks_binary(head):
                            errors.append({"path": str(src), "error": f"不支持的二进制格式: {ext or '(无扩展名)'}"})
                            continue
                    except OSError as exc:
                        errors.append({"path": str(src), "error": f"读取文件失败: {exc}"})
                        continue

                try:
                    with Vault.locked(self.vault_path) as vault:
                        wl = load_whitelist(self.whitelist_path)
                        bl = load_blacklist(self.blacklist_path)
                        masked_name = vault.register_file(str(src))
                        dst_path = self.masked_dir / masked_name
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
                except Exception as exc:
                    errors.append({"path": str(src), "error": str(exc)})
                    continue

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

                job_id = uuid.uuid4().hex[:12]
                item: Dict[str, Any] = {
                    "jobId": job_id,
                    "origName": src.name,
                    "origPath": _to_posix(src.resolve()),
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
                    "timestamp": datetime.now().isoformat(timespec="seconds"),
                }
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

            masked_dir_resolved = self.masked_dir.resolve()
            masked_path = Path(str(item.get("maskedPath", ""))).resolve()
            try:
                masked_path.relative_to(masked_dir_resolved)
            except ValueError as exc:
                raise ValueError("非法的脱敏文件路径。") from exc
            if not masked_path.is_file():
                raise FileNotFoundError(f"脱敏副本不存在: {item.get('maskedName', job_id)}")

            ignore_pairs: set[Tuple[Optional[str], str]] = set()
            whitelist_vals: List[str] = []
            mask_entities: List[Tuple[str, str]] = []
            confirm_all = False

            if isinstance(actions, dict):
                confirm_all = bool(actions.get("confirm_all", False))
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
                    if isinstance(entry, dict):
                        val = str(entry.get("value", "")).strip()
                        t = str(entry.get("type", "ORG")).strip().upper() or "ORG"
                    elif isinstance(entry, str):
                        val = entry.strip()
                        t = "ORG"
                    else:
                        continue
                    if val:
                        mask_entities.append((t, val))
            elif isinstance(actions, list):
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

            # 1) 本次忽略：不写入白名单、黑名单或 Vault
            handled_pairs: set[Tuple[str, str]] = set()
            handled_vals: set[str] = set()
            for t, val in ignore_pairs:
                if t:
                    handled_pairs.add((t, val))
                else:
                    handled_vals.add(val)

            # 2) 加入全局白名单：写入 whitelist.json（不影响黑名单和 Vault）
            wl_existing = set(item.get("whitelisted") or [])
            for val in whitelist_vals:
                add_whitelist_word(val, self.whitelist_path)
                wl_existing.add(val)
                handled_vals.add(val)
            item["whitelisted"] = sorted(wl_existing)

            # 3) 二次脱敏：仅补脱敏所选词条，更新脱敏文件与 vault.json（不写白名单/黑名单）
            if mask_entities:
                mask_vals_set = {v for _, v in mask_entities}
                wl = load_whitelist(self.whitelist_path) - mask_vals_set
                extra_finders = make_literal_finders(mask_entities)
                try:
                    with Vault.locked(self.vault_path) as vault:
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
                    self.clear_memory_caches()

                item["maskedCount"] = int(item.get("maskedCount", 0)) + int(res.total)
                stats = dict(item.get("stats") or {})
                for k, v in (res.stats or {}).items():
                    stats[k] = int(stats.get(k, 0)) + int(v)
                item["stats"] = stats
                for t, val in mask_entities:
                    handled_pairs.add((t, val))
                    handled_vals.add(val)

            if confirm_all:
                remaining: List[Dict[str, str]] = []
            else:
                remaining = []
                for alert in item.get("nerAlerts") or []:
                    if not isinstance(alert, dict):
                        continue
                    a_val = str(alert.get("value", "")).strip()
                    a_type = str(alert.get("type", "")).strip().upper()
                    if a_val in handled_vals or (a_type, a_val) in handled_pairs:
                        continue
                    remaining.append(alert)

            item["nerAlerts"] = remaining
            item["pendingReview"] = len(remaining) > 0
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

                if not restore_service.file_needs_restore(
                    src,
                    vault,
                    require_masked_filename=False,
                    include_body_filenames=(str(source).strip().lower() == "manual"),
                ):
                    skipped_items.append({"path": str(src), "name": src.name, "reason": "未命中已知占位符"})
                    continue

                pre_existing = (
                    {p.name.lower() for p in self.restored_dir.iterdir() if p.is_file()}
                    if self.restored_dir.is_dir()
                    else set()
                )
                try:
                    info = restore_file_to_dir(
                        src, vault, self.restored_dir, overwrite=True, vault_path=self.vault_path
                    )
                except Exception as exc:
                    errors.append({"path": str(src), "error": str(exc)})
                    continue

                if int(info.get("restoredCount", 0)) == 0 and not bool(
                    info.get("filenameRestored", False)
                ):
                    out_p = Path(str(info.get("restoredPath") or ""))
                    if out_p.name and out_p.name.lower() not in pre_existing and out_p.is_file():
                        try:
                            out_p.unlink()
                        except OSError:
                            pass
                    skipped_items.append({"path": str(src), "name": src.name, "reason": "无有效还原内容"})
                    continue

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
