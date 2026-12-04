"""真实 Downloads 目录自动嗅探与本地静默还原（watchdog）。

设计要点：
- 通过系统 API 获取真实 Downloads 目录（Windows SHGetKnownFolderPath / Linux xdg-user-dir / macOS）；
- 过滤 .crdownload/.part/.download/.tmp 等下载临时后缀与引擎不支持的扩展名；
- 稳定性校验：连续多次检测文件大小与 mtime_ns 一致且可读后再触发还原，遇占用/解析异常延迟重试；
- 同一路径事件并发去重与签名去重，避免多次文件系统事件重复还原；
- 命中判定复用 restore_service.file_needs_restore(..., require_masked_filename=False)，不依赖文件名特征。
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Set, Tuple

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from piimask.handlers import ALL_EXTS
from desktop.service import PrivacyService

TEMP_SUFFIXES: Set[str] = {
    ".crdownload",
    ".part",
    ".download",
    ".tmp",
    ".temp",
    ".partial",
    ".opdownload",
    ".!ut",
    ".filepart",
}


def get_downloads_dir() -> Path:
    """跨平台获取系统真实 Downloads 目录，不写死默认用户名路径。"""
    override = os.environ.get("PII_MASKER_DOWNLOADS_DIR", "").strip()
    if override:
        return Path(override)

    if sys.platform == "win32":
        # 1) Windows Known Folder API: FOLDERID_Downloads
        try:
            import ctypes
            from ctypes import wintypes

            shell32 = ctypes.WinDLL("shell32", use_last_error=True)
            ole32 = ctypes.WinDLL("ole32", use_last_error=True)

            shell32.SHGetKnownFolderPath.argtypes = [
                ctypes.c_void_p,
                wintypes.DWORD,
                wintypes.HANDLE,
                ctypes.POINTER(ctypes.c_void_p),
            ]
            shell32.SHGetKnownFolderPath.restype = ctypes.c_long
            ole32.CoTaskMemFree.argtypes = [ctypes.c_void_p]
            ole32.CoTaskMemFree.restype = None

            guid_bytes = uuid.UUID("{374DE290-123F-4565-9164-39C4925E467B}").bytes_le
            guid_buf = ctypes.create_string_buffer(guid_bytes, len(guid_bytes))
            out_ptr = ctypes.c_void_p()
            hr = shell32.SHGetKnownFolderPath(ctypes.byref(guid_buf), 0, None, ctypes.byref(out_ptr))
            try:
                if hr == 0 and out_ptr.value:
                    resolved = ctypes.wstring_at(out_ptr.value)
                    if resolved:
                        return Path(resolved)
            finally:
                if out_ptr.value:
                    ole32.CoTaskMemFree(out_ptr.value)
        except Exception:
            pass

        # 2) Windows Registry 回退
        try:
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
            ) as key:
                for val_name in ("{374DE290-123F-4565-9164-39C4925E467B}", "Downloads"):
                    try:
                        val, _ = winreg.QueryValueEx(key, val_name)
                        if isinstance(val, str) and val.strip():
                            return Path(os.path.expandvars(val.strip()))
                    except OSError:
                        continue
        except Exception:
            pass

    elif sys.platform.startswith("linux"):
        if shutil.which("xdg-user-dir"):
            try:
                res = subprocess.run(
                    ["xdg-user-dir", "DOWNLOAD"],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    timeout=3,
                )
                out = (res.stdout or "").strip()
                if res.returncode == 0 and out:
                    return Path(out)
            except Exception:
                pass
        user_dirs = Path.home() / ".config" / "user-dirs.dirs"
        if user_dirs.is_file():
            try:
                content = user_dirs.read_text(encoding="utf-8", errors="replace")
                m = re.search(r'^XDG_DOWNLOAD_DIR="([^"]+)"', content, re.M)
                if m:
                    raw = m.group(1).replace("$HOME", str(Path.home()))
                    return Path(os.path.expandvars(raw))
            except Exception:
                pass

    return Path.home() / "Downloads"


def is_candidate_download(path: str | Path) -> bool:
    """过滤目录、临时下载文件、隐藏/Office 锁文件与不支持的扩展名。"""
    p = Path(path)
    name = p.name
    if not name or name.startswith(".") or name.startswith("~$"):
        return False
    low_name = name.lower()
    if any(low_name.endswith(suf) for suf in TEMP_SUFFIXES):
        return False
    ext = p.suffix.lower()
    if ext not in ALL_EXTS:
        return False
    try:
        if p.exists() and p.is_dir():
            return False
    except OSError:
        return False
    return True


def _norm_key(path: str | Path) -> str:
    try:
        return os.path.normcase(os.path.abspath(str(path)))
    except Exception:
        return str(path).replace("\\", "/").lower()


class _DownloadEventHandler(FileSystemEventHandler):
    def __init__(self, on_path: Callable[[str], None]) -> None:
        super().__init__()
        self._on_path = on_path

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._on_path(str(event.src_path))

    def on_modified(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._on_path(str(event.src_path))

    def on_moved(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            dest = getattr(event, "dest_path", "") or event.src_path
            self._on_path(str(dest))


class DownloadsWatcher:
    """Downloads 目录监听器：稳定性校验 -> 延迟重试 -> 去重还原。"""

    def __init__(
        self,
        service: PrivacyService,
        on_restored: Optional[Callable[[Dict[str, Any]], None]] = None,
        *,
        downloads_dir: Optional[str | Path] = None,
        stable_checks: int = 3,
        check_interval: float = 0.4,
        max_wait: float = 30.0,
        retry_attempts: int = 3,
        retry_delay: float = 0.6,
    ) -> None:
        self._service = service
        self._on_restored = on_restored
        self.downloads_dir = Path(downloads_dir) if downloads_dir else get_downloads_dir()
        self._stable_checks = max(1, int(stable_checks))
        self._check_interval = max(0.05, float(check_interval))
        self._max_wait = max(0.5, float(max_wait))
        self._retry_attempts = max(1, int(retry_attempts))
        self._retry_delay = max(0.05, float(retry_delay))

        self._lock = threading.RLock()
        self._in_flight: Set[str] = set()
        self._processed_sigs: Dict[str, Tuple[int, int]] = {}
        self._stop_event = threading.Event()
        self._observer: Optional[Any] = None

    def _schedule_path(self, raw_path: str) -> None:
        if self._stop_event.is_set() or not is_candidate_download(raw_path):
            return
        key = _norm_key(raw_path)
        with self._lock:
            if key in self._in_flight:
                return
            self._in_flight.add(key)
        t = threading.Thread(
            target=self._process_candidate,
            args=(Path(raw_path), key),
            name="pii-download-worker",
            daemon=True,
        )
        t.start()

    def _wait_for_stability(self, path: Path) -> Optional[Tuple[int, int]]:
        deadline = time.monotonic() + self._max_wait
        last_sig: Optional[Tuple[int, int]] = None
        stable_count = 0

        while not self._stop_event.is_set() and time.monotonic() <= deadline:
            if not is_candidate_download(path):
                return None
            try:
                if not path.is_file():
                    return None
                st = path.stat()
                sig = (int(st.st_size), int(st.st_mtime_ns))
                if sig[0] > 0:
                    with open(path, "rb") as fh:
                        fh.read(1)
                    if sig == last_sig:
                        stable_count += 1
                    else:
                        last_sig = sig
                        stable_count = 1
                    if stable_count >= self._stable_checks:
                        return sig
                else:
                    last_sig = None
                    stable_count = 0
            except OSError:
                last_sig = None
                stable_count = 0

            if self._stop_event.wait(self._check_interval):
                return None
        return None

    def _process_candidate(self, path: Path, key: str) -> None:
        try:
            sig = self._wait_for_stability(path)
            if sig is None:
                return

            with self._lock:
                if self._processed_sigs.get(key) == sig:
                    return

            for attempt in range(self._retry_attempts):
                if self._stop_event.is_set():
                    return
                try:
                    needs = self._service.file_needs_restore(path)
                    if not needs:
                        with self._lock:
                            self._processed_sigs[key] = sig
                        return
                    res = self._service.restore_files([path], source="auto")
                    if res.get("errors"):
                        raise RuntimeError(res["errors"][0].get("error", "restore error"))
                    with self._lock:
                        self._processed_sigs[key] = sig
                    for item in res.get("files") or []:
                        if self._on_restored is not None:
                            self._on_restored(item)
                    return
                except Exception:
                    if attempt == self._retry_attempts - 1:
                        return
                    if self._stop_event.wait(self._retry_delay):
                        return
        finally:
            with self._lock:
                self._in_flight.discard(key)

    def start(self) -> bool:
        if self._observer is not None:
            return True
        if not self.downloads_dir.is_dir():
            return False
        self._stop_event.clear()
        handler = _DownloadEventHandler(self._schedule_path)
        observer = Observer()
        observer.daemon = True
        observer.schedule(handler, str(self.downloads_dir), recursive=False)
        observer.start()
        self._observer = observer
        return True

    def stop(self) -> None:
        self._stop_event.set()
        observer = self._observer
        self._observer = None
        if observer is not None:
            try:
                observer.stop()
                observer.join(timeout=3.0)
            except Exception:
                pass
