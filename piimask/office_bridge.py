"""WPS 与旧版 Office 专有格式（.wps / .et / .dps / .doc / .xls / .ppt）本地静默转换桥接层。

三级自动降级策略：
1. 快路径（全平台）：若文件本身已是新版 OOXML/ZIP 结构（常见于新版 WPS），直接复制为对应现代扩展名，零外部进程开销。
2. 本机办公套件静默中转：
   - Windows：优先调用本机 WPS COM（Kwps / Ket / Kwpp），其次回退 Microsoft Office COM（Word / Excel / PowerPoint），
     强制静默无弹窗、防密码框阻塞、25 秒超时保护与 finally 强制退出防残留进程。
   - Linux：若已安装 `pywpsrpc`，优先尝试本机 WPS for Linux RPC 转换。
3. 跨平台兜底：自动检测 LibreOffice（`soffice --headless --convert-to`），使用独立临时 Profile 避免与桌面实例冲突。
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Optional

LEGACY_OFFICE_MAP = {
    ".wps": ".docx",
    ".doc": ".docx",
    ".et": ".xlsx",
    ".xls": ".xlsx",
    ".dps": ".pptx",
    ".ppt": ".pptx",
}

_OOXML_MARKER = {
    ".docx": "word/document.xml",
    ".xlsx": "xl/workbook.xml",
    ".pptx": "ppt/presentation.xml",
}

_DEFAULT_TIMEOUT = 25


def target_modern_ext(ext: str) -> Optional[str]:
    """返回旧版/WPS 扩展名对应的现代 OOXML 扩展名（如 .wps -> .docx），否则 None。"""
    return LEGACY_OFFICE_MAP.get(ext.lower())


def is_legacy_office_ext(ext: str) -> bool:
    return ext.lower() in LEGACY_OFFICE_MAP


def _try_ooxml_fast_path(src: Path, target_ext: str, dst: Path) -> bool:
    """新版 WPS 保存的部分 .wps/.et/.dps 实际已是标准 OOXML ZIP 包，可直接零耗时复用。"""
    marker = _OOXML_MARKER.get(target_ext)
    if not marker or not zipfile.is_zipfile(src):
        return False
    try:
        with zipfile.ZipFile(src, "r") as zf:
            if marker in zf.namelist():
                shutil.copy2(src, dst)
                return dst.is_file() and dst.stat().st_size > 0
    except Exception:
        return False
    return False


def _try_windows_com(
    src: Path,
    target_ext: str,
    dst: Path,
    timeout: int = _DEFAULT_TIMEOUT,
    retries: int = 1,
    retry_delay: float = 1.0,
) -> bool:
    """Windows 下通过无窗口 PowerShell 调用本机 WPS COM 或 Microsoft Office COM 静默转换（含瞬时故障重试）。"""
    if sys.platform != "win32":
        return False

    if target_ext == ".docx":
        # WdSaveFormat.wdFormatXMLDocument = 12
        ps_script = r"""
$ErrorActionPreference = 'Stop'
$src = $env:PII_CONV_SRC
$dst = $env:PII_CONV_DST
$app = $null
$doc = $null
foreach ($progId in @('Kwps.Application', 'KWPS.Application', 'Word.Application')) {
    try {
        $app = New-Object -ComObject $progId
        break
    } catch {}
}
if (-not $app) { exit 2 }
try {
    $app.Visible = $false
    try { $app.DisplayAlerts = 0 } catch {}
    $doc = $app.Documents.Open($src, $false, $true, $false, '__pii_dummy_pw__')
    $doc.SaveAs2($dst, 12)
} finally {
    if ($doc) { try { $doc.Close($false) } catch {} }
    if ($app) { try { $app.Quit() } catch {} }
}
"""
    elif target_ext == ".xlsx":
        # XlFileFormat.xlOpenXMLWorkbook = 51
        ps_script = r"""
$ErrorActionPreference = 'Stop'
$src = $env:PII_CONV_SRC
$dst = $env:PII_CONV_DST
$app = $null
$wb = $null
foreach ($progId in @('Ket.Application', 'KET.Application', 'Excel.Application')) {
    try {
        $app = New-Object -ComObject $progId
        break
    } catch {}
}
if (-not $app) { exit 2 }
try {
    $app.Visible = $false
    try { $app.DisplayAlerts = $false } catch {}
    $wb = $app.Workbooks.Open($src, 0, $true, 5, '__pii_dummy_pw__')
    $wb.SaveAs($dst, 51)
} finally {
    if ($wb) { try { $wb.Close($false) } catch {} }
    if ($app) { try { $app.Quit() } catch {} }
}
"""
    elif target_ext == ".pptx":
        # PpSaveAsFileType.ppSaveAsOpenXMLPresentation = 24
        ps_script = r"""
$ErrorActionPreference = 'Stop'
$src = $env:PII_CONV_SRC
$dst = $env:PII_CONV_DST
$app = $null
$pres = $null
foreach ($progId in @('Kwpp.Application', 'KWPP.Application', 'PowerPoint.Application')) {
    try {
        $app = New-Object -ComObject $progId
        break
    } catch {}
}
if (-not $app) { exit 2 }
try {
    try { $app.DisplayAlerts = 1 } catch {}
    try { $app.AutomationSecurity = 3 } catch {}
    $pres = $app.Presentations.Open($src, -1, 0, 0)
    $pres.SaveAs($dst, 24)
} finally {
    if ($pres) { try { $pres.Close() } catch {} }
    if ($app) { try { $app.Quit() } catch {} }
}
"""
    else:
        return False

    env = os.environ.copy()
    env["PII_CONV_SRC"] = str(src.resolve())
    env["PII_CONV_DST"] = str(dst.resolve())
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    attempts = max(0, int(retries)) + 1
    for attempt in range(attempts):
        if attempt > 0:
            try:
                if dst.exists():
                    dst.unlink()
            except OSError:
                pass
        try:
            res = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
                capture_output=True,
                text=True,
                timeout=timeout,
                env=env,
                creationflags=creationflags,
            )
            if res.returncode == 0 and dst.is_file() and dst.stat().st_size > 0:
                return True
            if res.returncode == 2:
                # 确认未安装可用的 WPS / Office COM，无需重试
                return False
        except (subprocess.TimeoutExpired, OSError):
            pass
        if attempt + 1 < attempts and retry_delay > 0:
            time.sleep(retry_delay)
    return False


def _try_linux_wps_rpc(src: Path, target_ext: str, dst: Path) -> bool:
    """Linux 下若安装了 pywpsrpc，尝试调用本机 WPS for Linux 静默转换。"""
    if not sys.platform.startswith("linux"):
        return False
    try:
        if target_ext == ".docx":
            from pywpsrpc.rpcwpsapi import createWpsRpcInstance, wpsapi  # type: ignore

            hr, rpc = createWpsRpcInstance()
            if hr != 0:
                return False
            hr, app = rpc.getWpsApplication()
            if hr != 0 or app is None:
                return False
            try:
                app.Visible = False
                hr, doc = app.Documents.Open(str(src.resolve()), ReadOnly=True)
                if hr != 0 or doc is None:
                    return False
                try:
                    doc.SaveAs2(str(dst.resolve()), FileFormat=wpsapi.wdFormatXMLDocument)
                finally:
                    doc.Close(wpsapi.wdDoNotSaveChanges)
            finally:
                app.Quit()
            return dst.is_file() and dst.stat().st_size > 0

        if target_ext == ".xlsx":
            from pywpsrpc.rpcetapi import createEtRpcInstance, etapi  # type: ignore

            hr, rpc = createEtRpcInstance()
            if hr != 0:
                return False
            hr, app = rpc.getEtApplication()
            if hr != 0 or app is None:
                return False
            try:
                app.Visible = False
                hr, wb = app.Workbooks.Open(str(src.resolve()), ReadOnly=True)
                if hr != 0 or wb is None:
                    return False
                try:
                    wb.SaveAs(str(dst.resolve()), FileFormat=etapi.xlOpenXMLWorkbook)
                finally:
                    wb.Close(False)
            finally:
                app.Quit()
            return dst.is_file() and dst.stat().st_size > 0

        if target_ext == ".pptx":
            from pywpsrpc.rpcwppapi import createWppRpcInstance, wppapi  # type: ignore

            hr, rpc = createWppRpcInstance()
            if hr != 0:
                return False
            hr, app = rpc.getWppApplication()
            if hr != 0 or app is None:
                return False
            try:
                hr, pres = app.Presentations.Open(str(src.resolve()), ReadOnly=True, WithWindow=False)
                if hr != 0 or pres is None:
                    return False
                try:
                    pres.SaveAs(str(dst.resolve()), FileFormat=wppapi.ppSaveAsOpenXMLPresentation)
                finally:
                    pres.Close()
            finally:
                app.Quit()
            return dst.is_file() and dst.stat().st_size > 0
    except Exception:
        return False
    return False


def _find_soffice() -> Optional[str]:
    for cand in ("soffice", "libreoffice"):
        found = shutil.which(cand)
        if found:
            return found
    extra_paths = [
        r"C:\Program Files\LibreOffice\program\soffice.exe",
        r"C:\Program Files (x86)\LibreOffice\program\soffice.exe",
        "/Applications/LibreOffice.app/Contents/MacOS/soffice",
    ]
    for p in extra_paths:
        if os.path.isfile(p):
            return p
    return None


def _try_libreoffice(src: Path, target_ext: str, dst: Path, timeout: int = _DEFAULT_TIMEOUT) -> bool:
    """跨平台回退：使用 LibreOffice headless 模式转换（隔离临时配置目录防冲突）。"""
    soffice = _find_soffice()
    if not soffice:
        return False
    fmt = target_ext.lstrip(".")
    out_dir = dst.parent
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    with tempfile.TemporaryDirectory(prefix="piimask_lo_profile_") as prof_dir:
        profile_uri = Path(prof_dir).resolve().as_uri()
        cmd = [
            soffice,
            "--headless",
            "--nologo",
            "--nofirststartwizard",
            f"-env:UserInstallation={profile_uri}",
            "--convert-to",
            fmt,
            "--outdir",
            str(out_dir),
            str(src.resolve()),
        ]
        try:
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                creationflags=creationflags,
            )
            if res.returncode != 0:
                return False
            produced = out_dir / f"{src.stem}{target_ext}"
            if produced.is_file() and produced.stat().st_size > 0:
                if produced.resolve() != dst.resolve():
                    shutil.move(str(produced), str(dst))
                return True
        except Exception:
            return False
    return False


def convert_legacy_office(src_path: str | Path, out_dir: str | Path) -> Path:
    """将 .wps/.et/.dps/.doc/.xls/.ppt 静默转换为 .docx/.xlsx/.pptx 并返回新文件路径。"""
    src = Path(src_path)
    ext = src.suffix.lower()
    target_ext = target_modern_ext(ext)
    if not target_ext:
        raise ValueError(f"非旧版/WPS 办公格式：{ext}")

    dst_dir = Path(out_dir)
    dst_dir.mkdir(parents=True, exist_ok=True)
    dst = dst_dir / f"{src.stem}{target_ext}"

    # 1. 快路径：检测新版 OOXML ZIP 壳
    if _try_ooxml_fast_path(src, target_ext, dst):
        return dst

    # 2. Windows: WPS COM -> Microsoft Office COM
    if sys.platform == "win32" and _try_windows_com(src, target_ext, dst):
        return dst

    # 3. Linux: pywpsrpc (WPS for Linux)
    if sys.platform.startswith("linux") and _try_linux_wps_rpc(src, target_ext, dst):
        return dst

    # 4. 跨平台兜底: LibreOffice headless
    if _try_libreoffice(src, target_ext, dst):
        return dst

    raise RuntimeError(
        f"无法自动转换 {ext} 格式：未检测到可用的 WPS / Office / LibreOffice 转换环境，"
        f"或文件已加密损坏。请在 WPS/Office 中另存为 {target_ext} 后再导入，或安装 LibreOffice。"
    )
