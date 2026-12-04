"""跨平台文件剪贴板与防循环/防覆盖竞争的剪贴板文本监听器。

设计要点：
- Windows 通过纯 ctypes 写入原生 CF_HDROP（Explorer 文件对象列表）与 CF_UNICODETEXT，
  严格声明 64 位指针/句柄类型的 argtypes 与 restype；
- 程序自写剪贴板时记录 SHA-256 哈希，监听轮询命中自写哈希直接跳过，杜绝死循环；
- 开启「自动覆写」时，在还原后写回前再次比对剪贴板当前内容哈希，仅当仍等于最初捕获内容 A 时覆写，
  若用户期间已复制新内容 B 则放弃覆写、仅保留 A 的明文至阅读区；
- 全链路绝不将剪贴板明文写入日志或磁盘文件。
"""

from __future__ import annotations

import hashlib
import os
import shutil
import struct
import subprocess
import sys
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any, Callable, Deque, Dict, Optional, Sequence, Tuple

from desktop.service import PrivacyService

CF_UNICODETEXT = 13
CF_HDROP = 15
GMEM_MOVEABLE = 0x0002
GMEM_ZEROINIT = 0x0040


def text_sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


# ---------------------------------------------------------------------------
# Windows Win32 Clipboard (64-bit safe ctypes)
# ---------------------------------------------------------------------------

if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    _user32 = ctypes.WinDLL("user32", use_last_error=True)
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    _user32.OpenClipboard.argtypes = [wintypes.HWND]
    _user32.OpenClipboard.restype = wintypes.BOOL
    _user32.CloseClipboard.argtypes = []
    _user32.CloseClipboard.restype = wintypes.BOOL
    _user32.EmptyClipboard.argtypes = []
    _user32.EmptyClipboard.restype = wintypes.BOOL
    _user32.SetClipboardData.argtypes = [wintypes.UINT, ctypes.c_void_p]
    _user32.SetClipboardData.restype = ctypes.c_void_p
    _user32.GetClipboardData.argtypes = [wintypes.UINT]
    _user32.GetClipboardData.restype = ctypes.c_void_p
    _user32.IsClipboardFormatAvailable.argtypes = [wintypes.UINT]
    _user32.IsClipboardFormatAvailable.restype = wintypes.BOOL
    _user32.GetClipboardSequenceNumber.argtypes = []
    _user32.GetClipboardSequenceNumber.restype = wintypes.DWORD

    _kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
    _kernel32.GlobalAlloc.restype = ctypes.c_void_p
    _kernel32.GlobalLock.argtypes = [ctypes.c_void_p]
    _kernel32.GlobalLock.restype = ctypes.c_void_p
    _kernel32.GlobalUnlock.argtypes = [ctypes.c_void_p]
    _kernel32.GlobalUnlock.restype = wintypes.BOOL
    _kernel32.GlobalFree.argtypes = [ctypes.c_void_p]
    _kernel32.GlobalFree.restype = ctypes.c_void_p


def _win32_open_clipboard(retries: int = 6, delay: float = 0.025) -> bool:
    for _ in range(retries):
        if _user32.OpenClipboard(None):
            return True
        time.sleep(delay)
    return False


def _win32_set_hdrop(paths: Sequence[str]) -> Tuple[bool, str]:
    abs_paths = [os.path.abspath(p) for p in paths if p and os.path.isfile(p)]
    if not abs_paths:
        return False, "待复制的脱敏文件不存在"

    # DROPFILES struct (20 bytes): pFiles=20, pt.x=0, pt.y=0, fNC=0, fWide=1
    header = struct.pack("<IiiII", 20, 0, 0, 0, 1)
    files_bytes = ("\0".join(abs_paths) + "\0\0").encode("utf-16-le")
    payload = header + files_bytes

    hglobal = _kernel32.GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, len(payload))
    if not hglobal:
        return False, "剪贴板内存分配失败"

    transferred = False
    try:
        ptr = _kernel32.GlobalLock(hglobal)
        if not ptr:
            return False, "剪贴板内存锁定失败"
        try:
            ctypes.memmove(ptr, payload, len(payload))
        finally:
            _kernel32.GlobalUnlock(hglobal)

        if not _win32_open_clipboard():
            return False, "系统剪贴板当前被占用，请点击「定位目录」拖入"
        try:
            _user32.EmptyClipboard()
            handle = _user32.SetClipboardData(CF_HDROP, hglobal)
            if not handle:
                return False, "写入 CF_HDROP 文件剪贴板失败"
            transferred = True
            return True, ""
        finally:
            _user32.CloseClipboard()
    finally:
        if not transferred and hglobal:
            _kernel32.GlobalFree(hglobal)


def _win32_get_text() -> Optional[str]:
    if not _user32.IsClipboardFormatAvailable(CF_UNICODETEXT):
        return None
    if not _win32_open_clipboard(retries=3, delay=0.01):
        return None
    try:
        handle = _user32.GetClipboardData(CF_UNICODETEXT)
        if not handle:
            return None
        ptr = _kernel32.GlobalLock(handle)
        if not ptr:
            return None
        try:
            return ctypes.wstring_at(ptr)
        finally:
            _kernel32.GlobalUnlock(handle)
    finally:
        _user32.CloseClipboard()


def _win32_set_text(text: str) -> bool:
    data = (str(text) + "\0").encode("utf-16-le")
    hglobal = _kernel32.GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, len(data))
    if not hglobal:
        return False
    transferred = False
    try:
        ptr = _kernel32.GlobalLock(hglobal)
        if not ptr:
            return False
        try:
            ctypes.memmove(ptr, data, len(data))
        finally:
            _kernel32.GlobalUnlock(hglobal)

        if not _win32_open_clipboard():
            return False
        try:
            _user32.EmptyClipboard()
            handle = _user32.SetClipboardData(CF_UNICODETEXT, hglobal)
            if not handle:
                return False
            transferred = True
            return True
        finally:
            _user32.CloseClipboard()
    finally:
        if not transferred and hglobal:
            _kernel32.GlobalFree(hglobal)


# ---------------------------------------------------------------------------
# Cross-platform wrappers
# ---------------------------------------------------------------------------


def get_clipboard_sequence_number() -> Optional[int]:
    if sys.platform == "win32":
        try:
            return int(_user32.GetClipboardSequenceNumber())
        except Exception:
            return None
    return None


def copy_files_to_clipboard(paths: Sequence[str | Path]) -> Tuple[bool, str]:
    """将文件路径列表写入系统文件剪贴板（Windows CF_HDROP / macOS Pasteboard / Linux text/uri-list）。"""
    valid = [os.path.abspath(str(p)) for p in paths if p and os.path.isfile(str(p))]
    if not valid:
        return False, "没有可复制的有效文件"

    if sys.platform == "win32":
        try:
            return _win32_set_hdrop(valid)
        except Exception as exc:
            return False, f"文件剪贴板写入异常，请点击「定位目录」拖入 ({exc})"

    if sys.platform == "darwin":
        try:
            from AppKit import NSPasteboard  # type: ignore
            from Foundation import NSURL  # type: ignore

            pb = NSPasteboard.generalPasteboard()
            pb.clearContents()
            urls = [NSURL.fileURLWithPath_(p) for p in valid]
            if pb.writeObjects_(urls):
                return True, ""
        except Exception:
            pass
        try:
            items = ", ".join(f'POSIX file "{p.replace(chr(34), "")}"' for p in valid)
            script = f"set the clipboard to {{{items}}}" if len(valid) > 1 else f"set the clipboard to {items}"
            res = subprocess.run(["osascript", "-e", script], capture_output=True, text=True, timeout=5)
            if res.returncode == 0:
                return True, ""
        except Exception:
            pass
        return False, "macOS 文件剪贴板写入失败，请点击「定位目录」拖入"

    # Linux (Wayland / X11)
    uri_list = "\n".join(Path(p).as_uri() for p in valid) + "\n"
    if os.environ.get("WAYLAND_DISPLAY") and shutil.which("wl-copy"):
        try:
            res = subprocess.run(
                ["wl-copy", "--type", "text/uri-list"],
                input=uri_list.encode("utf-8"),
                capture_output=True,
                timeout=5,
            )
            if res.returncode == 0:
                return True, ""
        except Exception:
            pass
    if shutil.which("xclip"):
        try:
            res = subprocess.run(
                ["xclip", "-i", "-selection", "clipboard", "-t", "text/uri-list"],
                input=uri_list.encode("utf-8"),
                capture_output=True,
                timeout=5,
            )
            if res.returncode == 0:
                return True, ""
        except Exception:
            pass
    return False, "未检测到可用的文件剪贴板工具 (wl-copy/xclip)，请点击「定位目录」拖入"


def get_clipboard_text() -> Optional[str]:
    if sys.platform == "win32":
        try:
            return _win32_get_text()
        except Exception:
            return None

    if sys.platform == "darwin":
        try:
            res = subprocess.run(["pbpaste"], capture_output=True, text=True, encoding="utf-8", timeout=3)
            return res.stdout if res.returncode == 0 else None
        except Exception:
            return None

    for cmd in (
        ["wl-paste", "--no-newline"],
        ["xclip", "-o", "-selection", "clipboard"],
        ["xsel", "--clipboard", "--output"],
    ):
        if shutil.which(cmd[0]):
            try:
                res = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", timeout=3)
                if res.returncode == 0:
                    return res.stdout
            except Exception:
                continue
    return None


def set_clipboard_text(text: str) -> bool:
    if sys.platform == "win32":
        try:
            return _win32_set_text(text)
        except Exception:
            return False

    if sys.platform == "darwin":
        try:
            res = subprocess.run(["pbcopy"], input=text, text=True, encoding="utf-8", timeout=3)
            return res.returncode == 0
        except Exception:
            return False

    for cmd in (
        ["wl-copy"],
        ["xclip", "-i", "-selection", "clipboard"],
        ["xsel", "--clipboard", "--input"],
    ):
        if shutil.which(cmd[0]):
            try:
                res = subprocess.run(cmd, input=text, text=True, encoding="utf-8", timeout=3)
                if res.returncode == 0:
                    return True
            except Exception:
                continue
    return False


# ---------------------------------------------------------------------------
# Safe Clipboard Monitor (Anti-loop + Anti-overwrite race)
# ---------------------------------------------------------------------------


class ClipboardMonitor:
    """后台监听剪贴板文本：命中已知占位符时还原并推送阅读区，支持安全自动覆写。"""

    def __init__(
        self,
        service: PrivacyService,
        on_restored: Optional[Callable[[Dict[str, Any]], None]] = None,
        *,
        poll_interval: float = 0.5,
        auto_overwrite: bool = False,
        get_text_fn: Optional[Callable[[], Optional[str]]] = None,
        set_text_fn: Optional[Callable[[str], bool]] = None,
        get_seq_fn: Optional[Callable[[], Optional[int]]] = None,
    ) -> None:
        self._service = service
        self._on_restored = on_restored
        self._poll_interval = max(0.15, float(poll_interval))
        self._auto_overwrite = bool(auto_overwrite)
        self._get_text_fn = get_text_fn or get_clipboard_text
        self._set_text_fn = set_text_fn or set_clipboard_text
        if get_seq_fn is not None:
            self._get_seq_fn: Optional[Callable[[], Optional[int]]] = get_seq_fn
        elif get_text_fn is None:
            self._get_seq_fn = get_clipboard_sequence_number
        else:
            self._get_seq_fn = None

        self._lock = threading.RLock()
        self._self_write_hashes: Deque[str] = deque(maxlen=32)
        self._last_seen_hash: Optional[str] = None
        self._last_seq: Optional[int] = None
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def set_auto_overwrite(self, enabled: bool) -> None:
        with self._lock:
            self._auto_overwrite = bool(enabled)

    def record_self_write(self, text: str) -> str:
        h = text_sha256(str(text))
        with self._lock:
            self._self_write_hashes.append(h)
            self._last_seen_hash = h
        return h

    def write_text_safely(self, text: str) -> bool:
        """带自写哈希登记的剪贴板写入，防止监听器死循环二次捕获。"""
        val = str(text or "")
        self.record_self_write(val)
        ok = bool(self._set_text_fn(val))
        if ok and self._get_seq_fn is not None:
            with self._lock:
                self._last_seq = self._get_seq_fn()
        return ok

    def snapshot_initial(self) -> None:
        """记录启动时刻剪贴板快照，避免历史残留文本一启动就弹出阅读区。"""
        with self._lock:
            if self._get_seq_fn is not None:
                self._last_seq = self._get_seq_fn()
            initial = self._get_text_fn()
            self._last_seen_hash = text_sha256(initial) if initial else None

    def poll_once(self) -> Optional[Dict[str, Any]]:
        if self._get_seq_fn is not None:
            seq = self._get_seq_fn()
            with self._lock:
                if seq is not None and seq == self._last_seq:
                    return None
                self._last_seq = seq

        text = self._get_text_fn()
        if not text:
            with self._lock:
                self._last_seen_hash = None
            return None

        hash_a = text_sha256(text)
        with self._lock:
            if hash_a == self._last_seen_hash:
                return None
            self._last_seen_hash = hash_a
            if hash_a in self._self_write_hashes:
                return None

        if not self._service.has_known_placeholders(text):
            return None

        res = self._service.restore_text(text)
        if not res.get("changed") or not res.get("hasKnownHit"):
            return None

        plain_a = str(res["restoredText"])
        overwritten = False
        aborted_by_change = False

        with self._lock:
            do_overwrite = self._auto_overwrite

        if do_overwrite:
            # 写回前二次校验当前剪贴板哈希：仅当仍等于最初捕获的 A 时才允许覆写
            cur_text = self._get_text_fn()
            if cur_text is not None and text_sha256(cur_text) == hash_a:
                self.record_self_write(plain_a)
                overwritten = bool(self._set_text_fn(plain_a))
                if overwritten and self._get_seq_fn is not None:
                    with self._lock:
                        self._last_seq = self._get_seq_fn()
            else:
                aborted_by_change = True

        payload: Dict[str, Any] = {
            "restoredText": plain_a,
            "restoredCount": int(res.get("restoredCount", 0)),
            "missingCount": int(res.get("missingCount", 0)),
            "missingTokens": list(res.get("missingTokens") or []),
            "overwritten": overwritten,
            "abortedByChange": aborted_by_change,
        }
        if self._on_restored is not None:
            self._on_restored(payload)
        return payload

    def _run_loop(self) -> None:
        while not self._stop_event.wait(self._poll_interval):
            try:
                self.poll_once()
            except Exception:
                pass

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self.snapshot_initial()
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run_loop, name="pii-clipboard-monitor", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
