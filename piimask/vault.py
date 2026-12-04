"""可逆映射库：占位符 <-> 原文。

映射文件（vault）是**明文**的，它是唯一能把云端模型返回的占位符还原成原文的钥匙：
它必须留在本地，绝不能随数据一起上传。命令行在生成时会明确提示这一点。
"""

from __future__ import annotations

import base64
import json
import os
import re
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, Iterator, Optional

from .office_bridge import target_modern_ext
from .rules import TYPES, priority_of

TOKEN_TMPL = "[[{type}_{n}]]"

_THREAD_LOCKS_GUARD = threading.Lock()
_THREAD_LOCKS: Dict[str, threading.RLock] = {}
_LOCK_DEPTH: Dict[tuple[int, str], int] = {}

if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    class _DPAPI_BLOB(ctypes.Structure):
        _fields_ = [
            ("cbData", wintypes.DWORD),
            ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
        ]

    _crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    _kernel32_dpapi = ctypes.WinDLL("kernel32", use_last_error=True)
    _crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DPAPI_BLOB),
        wintypes.LPCWSTR,
        ctypes.POINTER(_DPAPI_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(_DPAPI_BLOB),
    ]
    _crypt32.CryptProtectData.restype = wintypes.BOOL
    _crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DPAPI_BLOB),
        ctypes.POINTER(wintypes.LPWSTR),
        ctypes.POINTER(_DPAPI_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(_DPAPI_BLOB),
    ]
    _crypt32.CryptUnprotectData.restype = wintypes.BOOL
    _kernel32_dpapi.LocalFree.argtypes = [ctypes.c_void_p]
    _kernel32_dpapi.LocalFree.restype = ctypes.c_void_p


def _dpapi_protect(plain: bytes) -> bytes:
    if sys.platform != "win32":
        raise RuntimeError("Windows DPAPI 仅支持 win32 平台")
    buf = ctypes.create_string_buffer(plain, len(plain))
    in_blob = _DPAPI_BLOB(len(plain), ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte)))
    out_blob = _DPAPI_BLOB()
    if not _crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        "pii-masker-vault",
        None,
        None,
        None,
        0x1,  # CRYPTPROTECT_UI_FORBIDDEN
        ctypes.byref(out_blob),
    ):
        err = ctypes.get_last_error()
        raise OSError(f"CryptProtectData 失败 (winerror={err})")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            _kernel32_dpapi.LocalFree(out_blob.pbData)


def _dpapi_unprotect(cipher: bytes) -> bytes:
    if sys.platform != "win32":
        raise RuntimeError("Windows DPAPI 仅支持 win32 平台")
    buf = ctypes.create_string_buffer(cipher, len(cipher))
    in_blob = _DPAPI_BLOB(len(cipher), ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte)))
    out_blob = _DPAPI_BLOB()
    if not _crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        None,
        None,
        None,
        0x1,  # CRYPTPROTECT_UI_FORBIDDEN
        ctypes.byref(out_blob),
    ):
        err = ctypes.get_last_error()
        raise OSError(f"CryptUnprotectData 失败 (winerror={err})")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            _kernel32_dpapi.LocalFree(out_blob.pbData)


def _should_encrypt_vault() -> bool:
    return sys.platform == "win32" and os.environ.get("PII_MASKER_ENCRYPT_VAULT", "").strip().lower() in (
        "1",
        "true",
        "yes",
        "on",
    )


def _get_thread_lock(norm_lock_path: str) -> threading.RLock:
    with _THREAD_LOCKS_GUARD:
        lock = _THREAD_LOCKS.get(norm_lock_path)
        if lock is None:
            lock = threading.RLock()
            _THREAD_LOCKS[norm_lock_path] = lock
        return lock


def atomic_replace(
    src_tmp: str | Path,
    dst: str | Path,
    *,
    retries: int = 10,
    delay: float = 0.02,
) -> None:
    """原子替换目标文件，并在 Windows 遇到短暂读取占用时做短暂重试。"""
    src_s = str(src_tmp)
    dst_s = str(dst)
    attempts = max(1, int(retries))
    for i in range(attempts):
        try:
            os.replace(src_s, dst_s)
            return
        except PermissionError:
            if i == attempts - 1:
                raise
            time.sleep(delay)


def _acquire_os_lock(fd: int) -> None:
    if sys.platform == "win32":
        import msvcrt

        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
    else:
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)


def _release_os_lock(fd: int) -> None:
    if sys.platform == "win32":
        import msvcrt

        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    else:
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_UN)


@contextmanager
def file_lock(target_path: str | Path, timeout: float = 15.0) -> Iterator[None]:
    """跨进程 + 同进程线程安全的可重入文件锁（锁独立 .lock 旁路文件，不占用目标文件句柄）。"""
    abs_target = os.path.abspath(str(target_path))
    lock_path = f"{abs_target}.lock"
    norm_key = os.path.normcase(lock_path)
    parent = os.path.dirname(lock_path) or "."
    os.makedirs(parent, exist_ok=True)

    rlock = _get_thread_lock(norm_key)
    tid = threading.get_ident()
    depth_key = (tid, norm_key)

    rlock.acquire()
    fd: Optional[int] = None
    acquired_outer = False
    try:
        cur_depth = _LOCK_DEPTH.get(depth_key, 0)
        if cur_depth > 0:
            _LOCK_DEPTH[depth_key] = cur_depth + 1
        else:
            flags = os.O_CREAT | os.O_RDWR
            if hasattr(os, "O_BINARY"):
                flags |= os.O_BINARY
            fd = os.open(lock_path, flags, 0o666)
            deadline = time.monotonic() + max(0.0, float(timeout))
            while True:
                try:
                    _acquire_os_lock(fd)
                    break
                except OSError as exc:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f"获取跨进程文件锁超时: {lock_path}") from exc
                    time.sleep(0.015)
            if os.fstat(fd).st_size == 0:
                try:
                    os.lseek(fd, 0, os.SEEK_SET)
                    os.write(fd, b"0")
                except OSError:
                    pass
            _LOCK_DEPTH[depth_key] = 1
            acquired_outer = True

        yield
    finally:
        if acquired_outer:
            _LOCK_DEPTH.pop(depth_key, None)
            if fd is not None:
                try:
                    _release_os_lock(fd)
                except OSError:
                    pass
                try:
                    os.close(fd)
                except OSError:
                    pass
        else:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            cur_depth = _LOCK_DEPTH.get(depth_key, 0)
            if cur_depth > 1:
                _LOCK_DEPTH[depth_key] = cur_depth - 1
            elif cur_depth == 1:
                _LOCK_DEPTH.pop(depth_key, None)
        rlock.release()


class Vault:
    """一张 (类型, 原文) -> 占位符 的双向表。"""

    def __init__(self, data: Optional[dict] = None) -> None:
        data = data or {}
        self.version = int(data.get("version", 1))
        self.created = data.get("created") or datetime.now().isoformat(timespec="seconds")
        self.entries: list[dict] = list(data.get("entries", []))
        self.files: dict[str, dict] = dict(data.get("files", {}))
        self._by_value: Dict[str, str] = {}
        self._by_token: Dict[str, str] = {}
        self._entry_by_token: Dict[str, dict] = {}
        self._counters: Dict[str, int] = {
            str(k): int(val) for k, val in dict(data.get("counters", {})).items()
        }
        self._file_counter: int = int(data.get("file_counter", 0))
        self._touched: bool = False
        self._touched_tokens: set[str] = set()
        self._touched_files: set[str] = set()
        self._loaded_encrypted: bool = False
        for k in self.files:
            m_fn = re.search(r"(\d+)$", os.path.splitext(k)[0])
            if m_fn:
                self._file_counter = max(self._file_counter, int(m_fn.group(1)))
        for e in self.entries:
            self._index(e["type"], e["value"], e["token"], e)

    # -- 内部索引 ---------------------------------------------------------
    def _index(self, type_: str, value: str, token: str, entry: Optional[dict] = None) -> None:
        self._by_value[f"{type_}\x00{value}"] = token
        self._by_token[token] = value
        if entry is not None:
            self._entry_by_token[token] = entry
        m = re.search(r"_(\d+)\]\]$", token)
        if m:
            n = int(m.group(1))
            self._counters[type_] = max(self._counters.get(type_, 0), n)

    # -- 查询 -------------------------------------------------------------
    def token_of(self, type_: str, value: str) -> Optional[str]:
        return self._by_value.get(f"{type_}\x00{value}")

    @staticmethod
    def _now_iso() -> str:
        return datetime.now().isoformat(timespec="seconds")

    @staticmethod
    def _parse_iso(ts: Optional[str]) -> Optional[datetime]:
        if not ts:
            return None
        try:
            return datetime.fromisoformat(str(ts).strip())
        except ValueError:
            return None

    def value_of(self, token: str) -> Optional[str]:
        key = token.strip()
        val = self._by_token.get(key)
        if val is not None:
            entry = self._entry_by_token.get(key)
            if entry is not None:
                entry["last_used"] = self._now_iso()
                self._touched = True
                self._touched_tokens.add(key)
        return val

    def value_of_parts(self, type_: str, n: int) -> Optional[str]:
        return self.value_of(TOKEN_TMPL.format(type=type_, n=n))

    # -- 分配 -------------------------------------------------------------
    def get_or_create(self, type_: str, value: str, haystack: str = "") -> str:
        existing = self.token_of(type_, value)
        if existing:
            entry = self._entry_by_token.get(existing)
            if entry is not None:
                entry["last_used"] = self._now_iso()
            return existing
        n = self._counters.get(type_, 0) + 1
        while True:
            token = TOKEN_TMPL.format(type=type_, n=n)
            if token not in haystack and token not in self._by_token:
                break
            n += 1
        self._counters[type_] = n
        entry = {
            "type": type_,
            "value": value,
            "token": token,
            "count": 0,
            "last_used": self._now_iso(),
        }
        self.entries.append(entry)
        self._index(type_, value, token, entry)
        return token

    def bump(self, token: str) -> None:
        entry = self._entry_by_token.get(token)
        if entry is not None:
            entry["count"] = int(entry.get("count", 0)) + 1
            entry["last_used"] = self._now_iso()

    # -- 文件名映射 -------------------------------------------------------
    # 命名词干（默认 file_1，兼容历史 doc_1）允许带可选后缀与扩展名
    _NAMED_DERIVED_TAIL = (
        r"(?:[_\-][^\s/\\()（）\[\]【】<>'\"`,，、。；;：:!?！？《》「」『』“”‘’*|]+)?"
        r"\.[A-Za-z][A-Za-z0-9]{0,9}(?![A-Za-z0-9_])"
    )
    # 兼容历史纯数字词干（如 1）：必须紧跟 _ 或 - 以及非空后缀和字母开头的扩展名（如 1_修订版.docx、1-v2.md）
    _NUMERIC_DERIVED_TAIL = (
        r"[_\-][^\s/\\()（）\[\]【】<>'\"`,，、。；;：:!?！？《》「」『』“”‘’*|]+"
        r"\.[A-Za-z][A-Za-z0-9]{0,9}(?![A-Za-z0-9_])"
    )

    def register_file(
        self, original_path: str, masked_name: Optional[str] = None
    ) -> str:
        """注册一个原文件，返回混淆后的安全文件名（如 masked_file_1.docx；PDF 转为 masked_file_1.txt）。"""
        orig_base = original_path.replace("\\", "/").rsplit("/", 1)[-1]
        abs_orig = os.path.abspath(original_path)
        orig_ext = os.path.splitext(orig_base)[1]
        out_ext = ".txt" if orig_ext.lower() == ".pdf" else (target_modern_ext(orig_ext) or orig_ext or ".txt")

        # 若相同原名且未显式指定 masked_name，复用已分配的混淆名避免无限递增（兼容历史 file_N / doc_N / 纯数字 N）
        if not masked_name:
            for existing_masked, meta in self.files.items():
                if meta.get("original_name") == orig_base and os.path.splitext(existing_masked)[1].lower() == out_ext.lower():
                    meta["original_path"] = abs_orig
                    meta["last_used"] = self._now_iso()
                    return existing_masked
            existing_stems = {os.path.splitext(k)[0] for k in self.files}
            n = max(1, self._file_counter + 1)
            while (
                f"masked_file_{n}" in existing_stems
                or f"masked_file_{n}{out_ext}" in self.files
                or f"file_{n}" in existing_stems
                or f"file_{n}{out_ext}" in self.files
                or f"doc_{n}" in existing_stems
                or f"doc_{n}{out_ext}" in self.files
                or str(n) in existing_stems
                or f"{n}{out_ext}" in self.files
            ):
                n += 1
            masked_name = f"masked_file_{n}{out_ext}"

        m_fn = re.search(r"(\d+)$", os.path.splitext(masked_name)[0])
        if m_fn:
            self._file_counter = max(self._file_counter, int(m_fn.group(1)))
        self.files[masked_name] = {
            "original_name": orig_base,
            "original_path": abs_orig,
            "masked_name": masked_name,
            "original_ext": orig_ext,
            "last_used": self._now_iso(),
        }
        return masked_name

    def touch_file(self, masked_name: str) -> None:
        """标记文件映射已命中并刷新内存中的 last_used。"""
        if not masked_name:
            return
        meta = self.files.get(masked_name)
        if meta is not None:
            meta["last_used"] = self._now_iso()
            self._touched = True
            self._touched_files.add(masked_name)

    def original_name_of(self, masked_name: str) -> Optional[str]:
        meta = self.files.get(masked_name)
        if meta is not None:
            self.touch_file(masked_name)
            return meta.get("original_name")
        return None

    def _build_filename_maps(
        self,
    ) -> tuple[
        dict[str, str],
        dict[str, str],
        dict[str, list[tuple[str, str, str, str]]],
        dict[str, list[tuple[str, str, str, str]]],
    ]:
        """构建完整混淆名映射与词干映射（区分纯数字词干与传统 doc_N 词干）。"""
        exact_num: dict[str, str] = {}
        exact_named: dict[str, str] = {}
        num_stems: dict[str, list[tuple[str, str, str, str]]] = {}
        named_stems: dict[str, list[tuple[str, str, str, str]]] = {}
        for masked_name, meta in self.files.items():
            orig_name = str(meta.get("original_name") or "").strip()
            if not orig_name or orig_name == masked_name:
                continue
            m_stem, m_ext = os.path.splitext(masked_name)
            o_stem, o_ext = os.path.splitext(orig_name)
            if m_stem.isdigit():
                exact_num[masked_name] = orig_name
                if o_stem and m_stem != o_stem:
                    num_stems.setdefault(m_stem, []).append((m_ext.lower(), o_ext.lower(), o_stem, masked_name))
            else:
                exact_named[masked_name] = orig_name
                if m_stem and o_stem and m_stem != o_stem:
                    named_stems.setdefault(m_stem, []).append((m_ext.lower(), o_ext.lower(), o_stem, masked_name))
        return exact_num, exact_named, num_stems, named_stems

    def _compile_filename_regex(
        self,
        exact_num: dict[str, str],
        exact_named: dict[str, str],
        num_stems: dict[str, list[tuple[str, ...]]],
        named_stems: dict[str, list[tuple[str, ...]]],
    ) -> Optional[re.Pattern[str]]:
        parts: list[str] = []
        if exact_named:
            alt = "|".join(re.escape(k) for k in sorted(exact_named.keys(), key=len, reverse=True))
            parts.append(rf"(?<![A-Za-z0-9_])(?P<exact_named>{alt})(?![A-Za-z0-9_])")
        if exact_num:
            alt = "|".join(re.escape(k) for k in sorted(exact_num.keys(), key=len, reverse=True))
            parts.append(rf"(?<![A-Za-z0-9_.\-])(?P<exact_num>{alt})(?![A-Za-z0-9_])")
        if num_stems:
            alt = "|".join(re.escape(s) for s in sorted(num_stems.keys(), key=len, reverse=True))
            parts.append(
                rf"(?<![A-Za-z0-9_.\-])(?P<n_stem>{alt})(?![A-Za-z0-9])(?P<n_tail>{self._NUMERIC_DERIVED_TAIL})"
            )
        if named_stems:
            alt = "|".join(re.escape(s) for s in sorted(named_stems.keys(), key=len, reverse=True))
            parts.append(
                rf"(?<![A-Za-z0-9_])(?P<d_stem>{alt})(?![A-Za-z0-9])(?P<d_tail>{self._NAMED_DERIVED_TAIL})"
            )
            parts.append(rf"(?<![A-Za-z0-9_])(?P<b_stem>{alt})(?![A-Za-z0-9])")
        if not parts:
            return None
        return re.compile("|".join(parts))

    def contains_masked_filename(self, text: str) -> bool:
        """检查文本或文件名是否包含已注册的混淆文件名或派生词干（纯数字不误匹配裸数字/编号列表）。"""
        if not self.files or not text:
            return False
        exact_num, exact_named, num_stems, named_stems = self._build_filename_maps()
        pattern = self._compile_filename_regex(exact_num, exact_named, num_stems, named_stems)
        if pattern is None:
            return False
        return pattern.search(text) is not None

    @staticmethod
    def _pick_orig_stem_with_key(
        candidates: list[tuple[str, ...]], tail: str = ""
    ) -> tuple[str, str]:
        if len(candidates) == 1 or not tail:
            first = candidates[0]
            return first[2], (first[3] if len(first) > 3 else "")
        tail_ext = os.path.splitext(tail)[1].lower()
        if tail_ext:
            for cand in candidates:
                m_ext, o_ext, o_stem = cand[0], cand[1], cand[2]
                if tail_ext in (m_ext, o_ext):
                    return o_stem, (cand[3] if len(cand) > 3 else "")
        first = candidates[0]
        return first[2], (first[3] if len(first) > 3 else "")

    @classmethod
    def _pick_orig_stem(
        cls, candidates: list[tuple[str, ...]], tail: str = ""
    ) -> str:
        return cls._pick_orig_stem_with_key(candidates, tail=tail)[0]

    def restore_filenames_counted(self, text: str, annotate: bool = False) -> tuple[str, int]:
        """还原混淆文件名并返回 (结果文本, 实际替换次数)，同时续期命中的文件映射。"""
        if not self.files or not text:
            return text, 0
        exact_num, exact_named, num_stems, named_stems = self._build_filename_maps()
        pattern = self._compile_filename_regex(exact_num, exact_named, num_stems, named_stems)
        if pattern is None:
            return text, 0

        count = 0

        def _replace(m: re.Match[str]) -> str:
            nonlocal count
            matched = m.group(0)
            gd = m.groupdict()
            if gd.get("exact_named") is not None:
                file_key = gd["exact_named"]
                restored = exact_named[file_key]
            elif gd.get("exact_num") is not None:
                file_key = gd["exact_num"]
                restored = exact_num[file_key]
            elif gd.get("n_stem") is not None:
                n_tail = m.group("n_tail")
                orig_stem, file_key = self._pick_orig_stem_with_key(num_stems[gd["n_stem"]], n_tail)
                restored = f"{orig_stem}{n_tail}"
            elif gd.get("d_stem") is not None:
                d_tail = m.group("d_tail")
                orig_stem, file_key = self._pick_orig_stem_with_key(named_stems[gd["d_stem"]], d_tail)
                restored = f"{orig_stem}{d_tail}"
            else:
                b_stem = m.group("b_stem")
                restored, file_key = self._pick_orig_stem_with_key(named_stems[b_stem])

            if annotate and text[: m.start()].endswith(f"{restored}(") and text[m.end() :].startswith(")"):
                return matched

            self.touch_file(file_key)
            count += 1
            if annotate:
                return f"{restored}({matched})"
            return restored

        return pattern.sub(_replace, text), count

    def restore_filenames(self, text: str, annotate: bool = False) -> str:
        """将文本中提及的混淆文件名及派生文件名词干替换回真实原文件名。

        支持：
        - 默认 `file_N` 完整名、派生名与独立词干：`file_1.docx` -> `张三_合同.docx`、`file_1_修订版.docx` -> `张三_合同_修订版.docx`
        - 历史 `doc_N` 完整名、派生名与独立词干（向后兼容）
        - 历史纯数字 `N` 完整名与派生名：`1.docx`、`1_修订版.docx`（安全防线：纯数字绝不匹配正文裸数字或 `1. 第一点` 编号列表）

        annotate=True 时保留混淆名对照：原文件名(file_1.docx)、张三_合同_修订版.docx(file_1_修订版.docx)。
        单遍替换且幂等，不会重复标注。
        """
        return self.restore_filenames_counted(text, annotate=annotate)[0]

    # -- 自动过期清理（保持序号单调递增不回绕） ---------------------------
    def prune_stale(
        self, max_age_days: int = 30, now: Optional[datetime] = None
    ) -> tuple[int, int]:
        """淘汰超过 max_age_days 天未使用的映射与文件记录，保留计数器防撞号。"""
        if max_age_days <= 0:
            return (0, 0)
        ref_now = now or datetime.now()
        cutoff = ref_now - timedelta(days=max_age_days)
        fallback_dt = self._parse_iso(self.created) or ref_now

        kept_entries: list[dict] = []
        removed_entries = 0
        for e in self.entries:
            dt = self._parse_iso(e.get("last_used")) or fallback_dt
            if dt >= cutoff:
                kept_entries.append(e)
            else:
                removed_entries += 1

        kept_files: dict[str, dict] = {}
        removed_files = 0
        for k, meta in self.files.items():
            dt = self._parse_iso(meta.get("last_used")) or fallback_dt
            if dt >= cutoff:
                kept_files[k] = meta
            else:
                removed_files += 1

        if removed_entries or removed_files:
            self.entries = kept_entries
            self.files = kept_files
            self._by_value.clear()
            self._by_token.clear()
            self._entry_by_token.clear()
            for e in self.entries:
                self._index(e["type"], e["value"], e["token"], e)
        return (removed_entries, removed_files)

    # -- 持久化 -----------------------------------------------------------
    def to_dict(self) -> dict:
        types = sorted(
            {e["type"] for e in self.entries},
            key=lambda t: (-priority_of(t), t),
        )
        out: dict = {
            "version": self.version,
            "created": self.created,
            "types": {t: TYPES.get(t, t) for t in types},
            "entries": self.entries,
            "files": self.files,
        }
        if self._counters:
            out["counters"] = dict(self._counters)
        if self._file_counter > 0:
            out["file_counter"] = self._file_counter
        return out

    def flush_last_used(self, path: str | Path) -> int:
        """将内存中命中的热映射与文件映射 last_used 时间戳持锁合并写回磁盘，防止被 TTL 误淘汰。"""
        p = str(path)
        if not self._touched or (not self._touched_tokens and not self._touched_files) or not os.path.isfile(p):
            return 0
        updated = 0
        with file_lock(p):
            disk_vault = type(self).load(p)
            for tok in list(self._touched_tokens):
                mem_entry = self._entry_by_token.get(tok)
                disk_entry = disk_vault._entry_by_token.get(tok)
                if mem_entry is None or disk_entry is None:
                    continue
                mem_ts = str(mem_entry.get("last_used") or "")
                disk_ts = str(disk_entry.get("last_used") or "")
                if mem_ts and mem_ts > disk_ts:
                    disk_entry["last_used"] = mem_ts
                    updated += 1
            for fname in list(self._touched_files):
                mem_meta = self.files.get(fname)
                disk_meta = disk_vault.files.get(fname)
                if mem_meta is None or disk_meta is None:
                    continue
                mem_ts = str(mem_meta.get("last_used") or "")
                disk_ts = str(disk_meta.get("last_used") or "")
                if mem_ts and mem_ts > disk_ts:
                    disk_meta["last_used"] = mem_ts
                    updated += 1
            if updated > 0:
                disk_vault.save(p)
        self._touched = False
        self._touched_tokens.clear()
        self._touched_files.clear()
        return updated

    def save(self, path: str, *, encrypt: Optional[bool] = None) -> None:
        directory = os.path.dirname(os.path.abspath(path)) or "."
        os.makedirs(directory, exist_ok=True)
        use_enc = (
            (_should_encrypt_vault() or self._loaded_encrypted)
            if encrypt is None
            else (bool(encrypt) and sys.platform == "win32")
        )
        payload_obj: dict = self.to_dict()
        if use_enc and sys.platform == "win32":
            plain_bytes = json.dumps(payload_obj, ensure_ascii=False).encode("utf-8")
            cipher = _dpapi_protect(plain_bytes)
            payload_obj = {
                "version": self.version,
                "encrypted": "win32-dpapi",
                "payload": base64.b64encode(cipher).decode("ascii"),
            }

        with file_lock(path):
            fd, tmp = tempfile.mkstemp(dir=directory, suffix=".tmp")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    json.dump(payload_obj, fh, ensure_ascii=False, indent=2)
                atomic_replace(tmp, path)
            except BaseException:
                if os.path.exists(tmp):
                    os.unlink(tmp)
                raise

    @classmethod
    def load(cls, path: str) -> "Vault":
        with open(path, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
        was_encrypted = False
        if isinstance(raw, dict) and raw.get("encrypted") == "win32-dpapi" and "payload" in raw:
            if sys.platform != "win32":
                raise RuntimeError("此加密映射库采用 Windows DPAPI 保护，仅可在 Windows 下读取")
            plain = _dpapi_unprotect(base64.b64decode(str(raw["payload"])))
            raw = json.loads(plain.decode("utf-8"))
            was_encrypted = True
        inst = cls(raw)
        inst._loaded_encrypted = was_encrypted
        return inst

    @classmethod
    def load_locked(cls, path: str | Path, timeout: float = 15.0) -> "Vault":
        p = str(path)
        with file_lock(p, timeout=timeout):
            if not os.path.isfile(p):
                return cls()
            return cls.load(p)

    @classmethod
    @contextmanager
    def locked(
        cls,
        path: str | Path,
        *,
        save: bool = True,
        timeout: float = 15.0,
    ) -> Iterator["Vault"]:
        """跨进程写事务上下文：获取锁 -> 读取最新磁盘文件 -> 业务修改 -> 原子替换写回 -> 释放锁。"""
        p = str(path)
        with file_lock(p, timeout=timeout):
            vault = cls.load(p) if os.path.isfile(p) else cls()
            yield vault
            if save:
                vault.save(p)