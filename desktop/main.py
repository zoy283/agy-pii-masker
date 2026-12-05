"""agy-pii-masker Desktop 窄条置顶小窗主入口与 DesktopBridge (pywebview js_api)。"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import urllib.parse
import webbrowser
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from desktop.clipboard import (
    ClipboardMonitor,
    copy_files_to_clipboard,
    get_clipboard_text,
)
from desktop.watcher import DownloadsWatcher
from desktop.service import PrivacyService

INDEX_HTML_PATH = Path(__file__).resolve().parent / "ui" / "index.html"


def _is_within_dir(target: Path, parent: Path) -> bool:
    try:
        target.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def open_local_file(path: str | Path) -> None:
    """使用系统默认程序打开本地文件。"""
    p = Path(path).resolve()
    if not p.is_file():
        raise FileNotFoundError(f"文件不存在: {p}")
    if sys.platform == "win32":
        os.startfile(str(p))  # type: ignore[attr-defined]
    elif sys.platform == "darwin":
        subprocess.Popen(["open", str(p)])
    else:
        subprocess.Popen(["xdg-open", str(p)])


def reveal_local_file(path: str | Path) -> None:
    """在系统文件管理器中高亮定位文件（或直接打开受管目录）。"""
    p = Path(path).resolve()
    if not p.exists():
        raise FileNotFoundError(f"路径不存在: {p}")
    if p.is_dir():
        if sys.platform == "win32":
            os.startfile(str(p))  # type: ignore[attr-defined]
        elif sys.platform == "darwin":
            subprocess.Popen(["open", str(p)])
        else:
            subprocess.Popen(["xdg-open", str(p)])
        return
    if sys.platform == "win32":
        norm = os.path.normpath(str(p))
        subprocess.Popen(["explorer.exe", f"/select,{norm}"])
    elif sys.platform == "darwin":
        subprocess.Popen(["open", "-R", str(p)])
    else:
        uri = p.as_uri()
        try:
            subprocess.Popen(
                [
                    "dbus-send",
                    "--session",
                    "--dest=org.freedesktop.FileManager1",
                    "--type=method_call",
                    "/org/freedesktop/FileManager1",
                    "org.freedesktop.FileManager1.ShowItems",
                    f"array:string:{uri}",
                    "string:",
                ]
            )
        except Exception:
            subprocess.Popen(["xdg-open", str(p.parent)])


def open_external_url(url: str) -> bool:
    """严格校验仅允许 http/https 外部链接，交由系统默认浏览器打开。"""
    raw = str(url or "").strip()
    if not raw:
        raise ValueError("空链接")
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        raise ValueError("仅允许在外部浏览器打开 http/https 链接")
    return bool(webbrowser.open(raw))


def _default_copy_files(paths: Sequence[str | Path]) -> Tuple[bool, str]:
    _ = paths
    return False, "文件剪贴板未就绪，请点击「定位目录」后拖入"


def _default_get_text() -> Optional[str]:
    return None


def _default_set_text(text: str) -> bool:
    _ = text
    return False


class DesktopBridge:
    """暴露给 pywebview 前端的 js_api 桥接对象（所有内部属性均以下划线开头）。"""

    def __init__(
        self,
        service: PrivacyService,
        *,
        copy_files_fn: Optional[Callable[[Sequence[str | Path]], Tuple[bool, str]]] = None,
        get_text_fn: Optional[Callable[[], Optional[str]]] = None,
        set_text_fn: Optional[Callable[[str], bool]] = None,
        on_options_changed: Optional[Callable[[Dict[str, bool]], None]] = None,
    ) -> None:
        self._service = service
        self._window: Any = None
        self._copy_files_fn = copy_files_fn or _default_copy_files
        self._get_text_fn = get_text_fn or _default_get_text
        self._set_text_fn = set_text_fn or _default_set_text
        self._on_options_changed = on_options_changed

    def _set_window(self, window: Any) -> None:
        self._window = window

    def _set_clipboard_handlers(
        self,
        *,
        copy_files_fn: Optional[Callable[[Sequence[str | Path]], Tuple[bool, str]]] = None,
        get_text_fn: Optional[Callable[[], Optional[str]]] = None,
        set_text_fn: Optional[Callable[[str], bool]] = None,
    ) -> None:
        if copy_files_fn is not None:
            self._copy_files_fn = copy_files_fn
        if get_text_fn is not None:
            self._get_text_fn = get_text_fn
        if set_text_fn is not None:
            self._set_text_fn = set_text_fn

    def _assert_managed_file(self, path: str) -> Path:
        raw = str(path or "").strip()
        if not raw:
            raise ValueError("文件路径为空")
        p = Path(raw).resolve()
        if not p.is_file():
            raise FileNotFoundError(f"文件不存在: {p.name}")
        if _is_within_dir(p, self._service.masked_dir) or _is_within_dir(
            p, self._service.restored_dir
        ):
            return p
        raise ValueError("仅允许操作受管脱敏或还原目录中的文件")

    def _try_copy_files(self, paths: Sequence[str | Path]) -> Tuple[bool, str]:
        valid = [str(p) for p in paths if p and os.path.isfile(str(p))]
        if not valid:
            return False, ""
        try:
            return self._copy_files_fn(valid)
        except Exception as exc:
            return False, str(exc)

    def get_state(self) -> Dict[str, Any]:
        return self._service.get_state()

    def pick_files(self, mode: str = "mask") -> Dict[str, Any]:
        if self._window is None:
            raise RuntimeError("桌面窗口尚未就绪")
        import webview

        dialog_type = (
            webview.FileDialog.OPEN
            if hasattr(webview, "FileDialog")
            else webview.OPEN_DIALOG
        )
        selected = self._window.create_file_dialog(dialog_type, allow_multiple=True)
        if not selected:
            return {"cancelled": True, "files": [], "errors": []}
        paths = [str(p) for p in selected if p]
        if not paths:
            return {"cancelled": True, "files": [], "errors": []}
        is_restore = str(mode).strip().lower() == "restore"
        _push_ui_event(
            self._window,
            "restore-start" if is_restore else "mask-start",
            {"count": len(paths)},
        )
        if is_restore:
            res = self.restore_files(paths)
        else:
            res = self.mask_files(paths)
        res["cancelled"] = False
        return res

    def mask_files(self, file_paths: Sequence[str]) -> Dict[str, Any]:
        res = self._service.mask_files(file_paths or [])
        ready_paths = [
            f["maskedPath"]
            for f in (res.get("files") or [])
            if isinstance(f, dict) and not f.get("pendingReview") and f.get("maskedPath")
        ]
        if ready_paths:
            copied, err = self._try_copy_files(ready_paths)
            res["clipboardCopied"] = bool(copied)
            res["clipboardError"] = str(err or "")
        else:
            res["clipboardCopied"] = False
            res["clipboardError"] = ""
        return res

    def resolve_ner_alerts(self, job_id: str, actions: Any) -> Dict[str, Any]:
        res = self._service.resolve_ner_alerts(job_id, actions)
        item = res.get("file") or {}
        if not item.get("pendingReview") and item.get("maskedPath"):
            copied, err = self._try_copy_files([item["maskedPath"]])
            res["clipboardCopied"] = bool(copied)
            res["clipboardError"] = str(err or "")
        else:
            res["clipboardCopied"] = False
            res["clipboardError"] = ""
        return res

    def mask_clipboard_text(self) -> Dict[str, Any]:
        raw = self._get_text_fn()
        if raw is None or not str(raw).strip():
            return {
                "empty": True,
                "changed": False,
                "maskedCount": 0,
                "stats": {},
                "written": False,
            }
        res = self._service.mask_text(str(raw))
        written = False
        if res["changed"] or res["maskedCount"] > 0:
            written = bool(self._set_text_fn(res["maskedText"]))
        return {
            "empty": False,
            "changed": bool(res["changed"]),
            "maskedCount": int(res["maskedCount"]),
            "stats": dict(res["stats"]),
            "written": written,
        }

    def restore_text(self, text: str) -> Dict[str, Any]:
        return self._service.restore_text(text)

    def restore_files(self, file_paths: Sequence[str]) -> Dict[str, Any]:
        return self._service.restore_files(file_paths or [], source="manual")

    def get_lists(self) -> Dict[str, List[str]]:
        return self._service.get_lists()

    def update_lists(
        self,
        whitelist: Optional[List[str]] = None,
        blacklist: Optional[List[str]] = None,
    ) -> Dict[str, List[str]]:
        return self._service.update_lists(whitelist=whitelist, blacklist=blacklist)

    def copy_file_to_clipboard(self, path: str) -> Dict[str, Any]:
        p = self._assert_managed_file(path)
        copied, err = self._try_copy_files([str(p)])
        return {"ok": bool(copied), "error": str(err or "")}

    def copy_plain_text(self, text: str) -> Dict[str, Any]:
        ok = bool(self._set_text_fn(str(text or "")))
        return {"ok": ok}

    def open_file(self, path: str) -> Dict[str, Any]:
        p = self._assert_managed_file(path)
        open_local_file(p)
        return {"ok": True}

    def reveal_file(self, path: str) -> Dict[str, Any]:
        raw = str(path or "").strip()
        if raw:
            candidate = Path(raw).resolve()
            if candidate in (
                self._service.masked_dir.resolve(),
                self._service.restored_dir.resolve(),
            ):
                candidate.mkdir(parents=True, exist_ok=True)
                reveal_local_file(candidate)
                return {"ok": True}
        p = self._assert_managed_file(path)
        reveal_local_file(p)
        return {"ok": True}

    def open_external_url(self, url: str) -> Dict[str, Any]:
        ok = open_external_url(url)
        return {"ok": ok}

    def set_window_options(
        self,
        on_top: Optional[bool] = None,
        auto_overwrite: Optional[bool] = None,
    ) -> Dict[str, bool]:
        opts = self._service.set_window_options(
            on_top=on_top, auto_overwrite=auto_overwrite
        )
        if on_top is not None and self._window is not None:
            try:
                self._window.on_top = bool(opts["onTop"])
            except Exception:
                pass
        if self._on_options_changed is not None:
            try:
                self._on_options_changed(opts)
            except Exception:
                pass
        return opts

    def clear_masked_list(self) -> Dict[str, Any]:
        return {"maskedFiles": self._service.clear_masked_files()}

    def clear_restored_list(self) -> Dict[str, Any]:
        return {"restoredFiles": self._service.clear_restored_files()}

    def remove_list_item(self, kind: str, path: str) -> Dict[str, Any]:
        norm_kind = str(kind or "").strip().lower()
        items = self._service.remove_list_item(norm_kind, path)
        if norm_kind == "masked":
            return {"maskedFiles": items}
        return {"restoredFiles": items}


def _push_ui_event(window: Any, event_name: str, payload: Any) -> None:
    if window is None:
        return
    try:
        js = f"window.__desktopPush && window.__desktopPush({json.dumps(event_name)}, {json.dumps(payload, ensure_ascii=False)});"
        window.evaluate_js(js)
    except Exception:
        pass


def _extract_dropped_paths(event: Dict[str, Any]) -> List[str]:
    dt = event.get("dataTransfer") if isinstance(event, dict) else None
    files = dt.get("files") if isinstance(dt, dict) else None
    if not isinstance(files, list):
        return []
    paths: List[str] = []
    for f in files:
        if isinstance(f, dict):
            full_path = str(f.get("pywebviewFullPath") or "").strip()
            if full_path and os.path.isfile(full_path):
                paths.append(full_path)
    return paths


def _bind_drop_handlers(window: Any, bridge: DesktopBridge) -> None:
    try:
        from webview.dom import DOMEventHandler
    except Exception:
        return

    def _on_mask_drop(event: Dict[str, Any]) -> None:
        paths = _extract_dropped_paths(event)
        if not paths:
            _push_ui_event(window, "drop-no-path", {"mode": "mask"})
            return
        res = bridge.mask_files(paths)
        _push_ui_event(window, "mask-result", res)

    def _on_restore_drop(event: Dict[str, Any]) -> None:
        paths = _extract_dropped_paths(event)
        if not paths:
            _push_ui_event(window, "drop-no-path", {"mode": "restore"})
            return
        res = bridge.restore_files(paths)
        _push_ui_event(window, "restore-result", res)

    try:
        mask_el = window.dom.get_element("#maskDrop")
        if mask_el is not None:
            mask_el.on(
                "drop",
                DOMEventHandler(_on_mask_drop, prevent_default=True, stop_propagation=True),
            )
        restore_el = window.dom.get_element("#restoreDrop")
        if restore_el is not None:
            restore_el.on(
                "drop",
                DOMEventHandler(_on_restore_drop, prevent_default=True, stop_propagation=True),
            )
    except Exception:
        pass


def _get_windows_dpi_scale() -> float:
    """获取 Windows 系统 DPI 缩放比例（失败时退回 1.0）。"""
    if sys.platform != "win32":
        return 1.0
    try:
        import ctypes

        user32 = ctypes.windll.user32
        dpi = 0
        if hasattr(user32, "GetDpiForSystem"):
            dpi = int(user32.GetDpiForSystem() or 0)
        if dpi <= 0:
            hdc = user32.GetDC(0)
            if hdc:
                try:
                    dpi = int(ctypes.windll.gdi32.GetDeviceCaps(hdc, 88) or 0)
                finally:
                    user32.ReleaseDC(0, hdc)
        scale = dpi / 96.0 if dpi > 0 else 1.0
        return scale if scale >= 1.0 else 1.0
    except Exception:
        return 1.0


def _compute_window_position(width: int, height: int) -> Tuple[Optional[int], Optional[int]]:
    try:
        import webview

        screens = getattr(webview, "screens", None) or []
        if screens:
            primary = next(
                (
                    s
                    for s in screens
                    if int(getattr(s, "x", 0) or 0) == 0 and int(getattr(s, "y", 0) or 0) == 0
                ),
                screens[0],
            )
            raw_x = int(getattr(primary, "x", 0) or 0)
            raw_y = int(getattr(primary, "y", 0) or 0)
            raw_w = int(getattr(primary, "width", 0) or 0)
            raw_h = int(getattr(primary, "height", 0) or 0)
            reported_scale = float(getattr(primary, "scale", 1.0) or 1.0)

            sx, sy, sw, sh = raw_x, raw_y, raw_w, raw_h
            if sys.platform == "win32":
                dpi_scale = _get_windows_dpi_scale()
                # pywebview WinForms backend enables SetProcessDPIAware so Screen.Bounds
                # reports physical pixels with scale=1.0, while BrowserForm multiplies x/y by _scale.
                if dpi_scale > 1.0 and reported_scale <= 1.01:
                    sx = int(round(raw_x / dpi_scale))
                    sy = int(round(raw_y / dpi_scale))
                    sw = int(round(raw_w / dpi_scale))
                    sh = int(round(raw_h / dpi_scale))

            if sw > width + 40 and sh > height + 40:
                x = sx + max(12, sw - width - 20)
                y = sy + max(24, (sh - height) // 3)
                return x, y
    except Exception:
        pass
    return None, None


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="agy-pii-masker 桌面工作台")
    parser.add_argument("--data-dir", help="覆盖数据目录路径")
    parser.add_argument("--debug", action="store_true", help="启用 pywebview 调试模式")
    parser.add_argument(
        "--smoke-test",
        action="store_true",
        help="启动真实窗口执行自检（pywebviewready/CSP/XSS 拦截）后自动退出",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    import time
    import webview

    service = PrivacyService(data_dir=args.data_dir)
    service.startup_cleanup()
    init_state = service.get_state()

    bridge = DesktopBridge(
        service,
        copy_files_fn=copy_files_to_clipboard,
        get_text_fn=get_clipboard_text,
    )
    width, height = 420, 760
    pos_x, pos_y = _compute_window_position(width, height)
    html_content = INDEX_HTML_PATH.read_text(encoding="utf-8")

    create_kwargs: Dict[str, Any] = {
        "title": "隐私保护 · 桌面工作台",
        "html": html_content,
        "js_api": bridge,
        "width": width,
        "height": height,
        "min_size": (360, 520),
        "resizable": True,
        "on_top": bool(init_state.get("onTop", True)),
        "text_select": True,
    }
    if pos_x is not None and pos_y is not None:
        create_kwargs["x"] = pos_x
        create_kwargs["y"] = pos_y
    if args.smoke_test:
        create_kwargs["hidden"] = True

    window = webview.create_window(**create_kwargs)
    if window is None:
        raise RuntimeError("创建桌面窗口失败")
    bridge._set_window(window)

    monitor = ClipboardMonitor(
        service,
        on_restored=lambda payload: _push_ui_event(window, "clipboard-restored", payload),
        auto_overwrite=bool(init_state.get("autoOverwrite", False)),
    )
    watcher = DownloadsWatcher(
        service,
        on_restored=lambda item: _push_ui_event(window, "auto-restored", item),
    )
    bridge._set_clipboard_handlers(set_text_fn=monitor.write_text_safely)
    bridge._on_options_changed = lambda opts: monitor.set_auto_overwrite(
        bool(opts.get("autoOverwrite", False))
    )

    def _on_closed() -> None:
        monitor.stop()
        watcher.stop()

    window.events.closed += _on_closed

    smoke_result: Dict[str, Any] = {"ok": False}

    def _on_start(win: Any) -> None:
        if not win.events.loaded.wait(15):
            if args.smoke_test:
                smoke_result["error"] = "window loaded timeout"
                try:
                    win.destroy()
                except Exception:
                    pass
            return

        _bind_drop_handlers(win, bridge)
        if not args.smoke_test:
            monitor.start()
            watcher.start()
            return

        try:
            win.evaluate_js(
                r"""
                (function () {
                  window.__smokeProbe = null;
                  (async function () {
                    try {
                      if (!window.pywebview || !window.pywebview.api) {
                        window.__smokeProbe = { ok: false, reason: 'missing_api' };
                        return;
                      }
                      const st = await window.pywebview.api.get_state();
                      const xssPayload = '# 标题\n\n<script>window.__xss=1</script><img src=x onerror="window.__xss=2">\n\n[坏链接](javascript:alert(1))\n\n[外链](https://example.com/a)';
                      if (typeof window.__testRenderMarkdown === 'function') {
                        window.__testRenderMarkdown(xssPayload);
                      }
                      const reader = document.getElementById('readerContent');
                      const hasScript = reader ? reader.querySelectorAll('script,img').length : -1;
                      const textOk = reader ? reader.textContent.includes('<script>') : false;
                      const badLinks = reader ? reader.querySelectorAll('a[href^="javascript"]').length : -1;
                      const extLink = reader ? reader.querySelector('a[data-external-url="https://example.com/a"]') : null;
                      window.__smokeProbe = {
                        ok: Boolean(st && typeof st.onTop === 'boolean' && hasScript === 0 && textOk && badLinks === 0 && extLink && !window.__xss),
                        hasScript,
                        textOk,
                        badLinks,
                        hasExtLink: Boolean(extLink),
                        xss: Boolean(window.__xss),
                        vaultEntries: st && st.vaultStats ? st.vaultStats.entries : -1
                      };
                    } catch (e) {
                      window.__smokeProbe = { ok: false, reason: String(e) };
                    }
                  })();
                })();
                """
            )
            for _ in range(40):
                probe = win.evaluate_js("window.__smokeProbe")
                if probe is not None:
                    smoke_result.clear()
                    if isinstance(probe, dict):
                        smoke_result.update(probe)
                    else:
                        smoke_result["raw"] = probe
                    break
                time.sleep(0.1)
        except Exception as exc:
            smoke_result["error"] = repr(exc)
        finally:
            try:
                win.destroy()
            except Exception:
                pass

    webview.start(_on_start, window, debug=bool(args.debug))
    if args.smoke_test:
        print(json.dumps(smoke_result, ensure_ascii=False))
        return 0 if smoke_result.get("ok") else 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
