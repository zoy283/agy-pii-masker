@echo off
setlocal EnableExtensions
chcp 65001 >nul

set "ROOT=%~dp0"
if "%ROOT:~-1%"=="\" set "ROOT=%ROOT:~0,-1%"
set "FALLBACK_VENV_DIR=%LOCALAPPDATA%\pii-masker\.venv-desktop"
if not defined LOCALAPPDATA set "FALLBACK_VENV_DIR=%USERPROFILE%\.pii-masker\.venv-desktop"
set "USE_CUSTOM_VENV=0"
if defined PII_MASKER_VENV_DIR (
    set "VENV_DIR=%PII_MASKER_VENV_DIR%"
    set "USE_CUSTOM_VENV=1"
) else (
    set "VENV_DIR=%ROOT%\.venv-desktop"
)
if "%USE_CUSTOM_VENV%"=="0" (
    icacls "%ROOT%" 2>nul | findstr /i /c:"Low Mandatory Level" /c:"Untrusted Mandatory Level" >nul 2>&1
    if not errorlevel 1 (
        echo [提示] 检测到当前目录受 Windows 低完整性标签限制，为避免 venv/pip 异常，将使用 "%FALLBACK_VENV_DIR%"。
        set "VENV_DIR=%FALLBACK_VENV_DIR%"
    )
)
set "VENV_PY=%VENV_DIR%\Scripts\python.exe"
set "VENV_PYW=%VENV_DIR%\Scripts\pythonw.exe"
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"
set "PYTHONPATH=%ROOT%;%PYTHONPATH%"

if not exist "%ROOT%\requirements-desktop.txt" (
    echo [错误] 未找到 requirements-desktop.txt，请在项目根目录运行 start_desktop.bat。
    if "%~1"=="" if "%PII_MASKER_NO_PAUSE%"=="" pause
    exit /b 1
)

if exist "%VENV_PY%" (
    "%VENV_PY%" -c "import sys, ctypes, ssl; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
    if not errorlevel 1 goto :check_deps
    echo [提示] 检测到旧版或异常虚拟环境（低于 Python 3.10 或核心扩展不可用），将重新查找 Python 3.10+ 并重建环境...
)

set "SYS_PY="
if defined PII_MASKER_PYTHON (
    if exist "%PII_MASKER_PYTHON%" (
        "%PII_MASKER_PYTHON%" -c "import sys, ctypes, ssl; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
        if not errorlevel 1 set "SYS_PY=%PII_MASKER_PYTHON%"
    )
)

set "PROBE_OUT=%TEMP%\piimask_py310_%RANDOM%.txt"
if not defined SYS_PY (
    powershell -NoProfile -ExecutionPolicy Bypass -Command "$cands = @(); $pyCmd = Get-Command py -ErrorAction SilentlyContinue; if ($pyCmd) { try { $p = & py -3 -c 'import sys; print(sys.executable) if sys.version_info >= (3,10) else exit(1)' 2>$null; if ($LASTEXITCODE -eq 0 -and $p) { $cands += $p.Trim() } } catch {} }; $cands += @(Get-Command python -All -ErrorAction SilentlyContinue | ForEach-Object { $_.Source } | Where-Object { $_ }); $cands += @((Join-Path $env:USERPROFILE 'miniconda3\python.exe'), (Join-Path $env:USERPROFILE 'anaconda3\python.exe'), (Join-Path $env:LOCALAPPDATA 'miniconda3\python.exe'), (Join-Path $env:LOCALAPPDATA 'anaconda3\python.exe'), 'C:\ProgramData\miniconda3\python.exe', 'C:\ProgramData\anaconda3\python.exe'); foreach ($pat in @((Join-Path $env:LOCALAPPDATA 'Programs\Python\Python3*\python.exe'), (Join-Path $env:USERPROFILE 'miniconda3\envs\*\python.exe'), (Join-Path $env:USERPROFILE 'anaconda3\envs\*\python.exe'), 'C:\Python3*\python.exe', 'C:\Program Files\Python3*\python.exe')) { $cands += @(Get-Item $pat -ErrorAction SilentlyContinue | Sort-Object FullName -Descending | ForEach-Object { $_.FullName }) }; foreach ($c in ($cands | Select-Object -Unique)) { if ($c -and (Test-Path -LiteralPath $c)) { try { & $c -c 'import sys, ctypes, ssl; raise SystemExit(0 if sys.version_info >= (3,10) else 1)' 2>$null; if ($LASTEXITCODE -eq 0) { Write-Output $c; break } } catch {} } }" > "%PROBE_OUT%" 2>nul
    if exist "%PROBE_OUT%" (
        set /p SYS_PY=<"%PROBE_OUT%"
        del /q "%PROBE_OUT%" >nul 2>&1
    )
)

if not defined SYS_PY (
    echo [错误] Desktop 桌面端要求 Python 3.10 及以上版本，未检测到可用解释器。
    echo 请安装 Python 3.10+（https://www.python.org/downloads/）或设置环境变量 PII_MASKER_PYTHON 指向 python.exe。
    if "%~1"=="" if "%PII_MASKER_NO_PAUSE%"=="" pause
    exit /b 1
)

:prepare_venv
if exist "%VENV_PY%" (
    "%VENV_PY%" -c "import sys, ctypes, ssl; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
    if errorlevel 1 (
        rmdir /s /q "%VENV_DIR%" >nul 2>&1
    )
)

if not exist "%VENV_PY%" (
    echo [1/2] 正在基于 "%SYS_PY%" 创建独立桌面虚拟环境 "%VENV_DIR%" ...
    "%SYS_PY%" -m venv "%VENV_DIR%"
    if errorlevel 1 (
        echo [错误] 创建虚拟环境 "%VENV_DIR%" 失败。
        if "%~1"=="" if "%PII_MASKER_NO_PAUSE%"=="" pause
        exit /b 1
    )
)

"%VENV_PY%" -c "import sys, ctypes, ssl; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
if errorlevel 1 (
    if "%USE_CUSTOM_VENV%"=="0" if /i not "%VENV_DIR%"=="%FALLBACK_VENV_DIR%" (
        rmdir /s /q "%VENV_DIR%" >nul 2>&1
        echo [提示] 虚拟环境 "%VENV_DIR%" 核心扩展不可用（ctypes/ssl），将改用 "%FALLBACK_VENV_DIR%" ...
        goto :use_fallback_venv
    )
    echo [错误] 虚拟环境 "%VENV_DIR%" 核心扩展（ctypes/ssl）初始化失败。
    if "%~1"=="" if "%PII_MASKER_NO_PAUSE%"=="" pause
    exit /b 1
)
goto :check_deps

:use_fallback_venv
set "VENV_DIR=%FALLBACK_VENV_DIR%"
set "VENV_PY=%VENV_DIR%\Scripts\python.exe"
set "VENV_PYW=%VENV_DIR%\Scripts\pythonw.exe"
goto :prepare_venv

:check_deps
"%VENV_PY%" -c "import webview, watchdog, docx, openpyxl, pypdf, pptx" >nul 2>&1
if not errorlevel 1 goto :launch

echo [2/2] 正在安装桌面端与引擎依赖至 "%VENV_DIR%" ...
"%VENV_PY%" -m pip install --upgrade pip -i https://pypi.tuna.tsinghua.edu.cn/simple --default-timeout=30 >nul 2>&1
"%VENV_PY%" -m pip install -r "%ROOT%\requirements.txt" -r "%ROOT%\requirements-desktop.txt" -i https://pypi.tuna.tsinghua.edu.cn/simple --default-timeout=60
if errorlevel 1 (
    echo [提示] 清华镜像源安装失败，尝试使用默认源重试...
    "%VENV_PY%" -m pip install -r "%ROOT%\requirements.txt" -r "%ROOT%\requirements-desktop.txt" --default-timeout=60
    if errorlevel 1 (
        echo [错误] 依赖安装失败，请检查网络连接后重试。
        if "%~1"=="" if "%PII_MASKER_NO_PAUSE%"=="" pause
        exit /b 1
    )
)

:launch
if "%~1"=="" if not defined PII_MASKER_CONSOLE if exist "%VENV_PYW%" (
    start "" /D "%ROOT%" "%VENV_PYW%" -m desktop.main
    exit /b 0
)
"%VENV_PY%" -m desktop.main %*
set "EXIT_CODE=%ERRORLEVEL%"
if not "%EXIT_CODE%"=="0" (
    if "%~1"=="" if "%PII_MASKER_NO_PAUSE%"=="" pause
)
exit /b %EXIT_CODE%
