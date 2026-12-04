[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

Write-Host "=================================================="
Write-Host "  pii-masker (隐私保护) 一键安装向导 (Windows)"
Write-Host "=================================================="
Write-Host ""

$Src = Split-Path -Parent $PSScriptRoot
$Target = Join-Path $env:USERPROFILE ".gemini\config\plugins\pii-masker"
$DataDir = Join-Path $env:USERPROFILE ".gemini\antigravity\plugin_data\pii-masker"

if (-not (Test-Path (Join-Path $Src "plugin.json"))) {
    Write-Host "[错误] 未找到 plugin.json，请在项目根目录运行 install.bat。"
    exit 1
}

function Test-Python39 {
    param(
        [string]$Exe,
        [string[]]$PrefixArgs = @()
    )
    try {
        $cmd = Get-Command $Exe -ErrorAction SilentlyContinue
        if (-not $cmd) { return $false }
        & $Exe @PrefixArgs -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)" *> $null
        return ($LASTEXITCODE -eq 0)
    } catch {
        return $false
    }
}

# 1. 检测本机 Python 3.9+（依次检查 py -3、PATH 中的 python、以及常见 Miniconda/Anaconda/Python 安装目录）
$SysPyExe = $null
$SysPyArgs = @()

if (Test-Python39 -Exe "py" -PrefixArgs @("-3")) {
    $SysPyExe = "py"
    $SysPyArgs = @("-3")
}

if (-not $SysPyExe) {
    $PathPythons = @(Get-Command python -All -ErrorAction SilentlyContinue | ForEach-Object { $_.Source } | Where-Object { $_ })
    $CandidatePaths = @()
    $CandidatePaths += $PathPythons
    $CandidatePaths += @(
        (Join-Path $env:USERPROFILE "miniconda3\python.exe"),
        (Join-Path $env:USERPROFILE "anaconda3\python.exe"),
        (Join-Path $env:LOCALAPPDATA "miniconda3\python.exe"),
        (Join-Path $env:LOCALAPPDATA "anaconda3\python.exe"),
        "C:\ProgramData\miniconda3\python.exe",
        "C:\ProgramData\anaconda3\python.exe"
    )
    $WildcardDirs = @(
        (Join-Path $env:LOCALAPPDATA "Programs\Python\Python3*\python.exe"),
        (Join-Path $env:USERPROFILE "miniconda3\envs\*\python.exe"),
        (Join-Path $env:USERPROFILE "anaconda3\envs\*\python.exe")
    )
    foreach ($pattern in $WildcardDirs) {
        $CandidatePaths += @(Get-Item $pattern -ErrorAction SilentlyContinue | Sort-Object FullName -Descending | ForEach-Object { $_.FullName })
    }

    foreach ($cand in ($CandidatePaths | Select-Object -Unique)) {
        if ((Test-Path $cand -ErrorAction SilentlyContinue) -and (Test-Python39 -Exe $cand)) {
            $SysPyExe = $cand
            $SysPyArgs = @()
            break
        }
    }
}

if (-not $SysPyExe) {
    Write-Host "[错误] 未检测到 Python 3.9 及以上版本。"
    Write-Host "请先前往 https://www.python.org/downloads/ 安装 Python（安装时勾选 Add Python to PATH），再重新运行本脚本。"
    exit 1
}

$PyDisplay = if ($SysPyArgs.Count -gt 0) { "$SysPyExe $($SysPyArgs -join ' ')" } else { $SysPyExe }
Write-Host "[1/4] 检测到可用 Python：$PyDisplay"
Write-Host "[2/4] 正在同步插件文件至：$Target"

if (-not (Test-Path $Target)) {
    New-Item -ItemType Directory -Path $Target -Force | Out-Null
}

& robocopy $Src $Target /E /R:2 /W:1 /NP /NFL /NDL `
    /XD ".tmp" "out" "samples" "tests" "__pycache__" ".venv" ".venv-desktop" ".desktop_data" "venv" ".git" `
    /XF "hook_debug.log" "REFACTOR_PLAN.md" "whitelist.json" "blacklist.json" "places.json" "desktop_state.json" "install.bat" "install.sh" "install.ps1" "*.pyc" "*.pyo" | Out-Null

if ($LASTEXITCODE -ge 8) {
    Write-Host "[错误] 文件同步失败，robocopy 退出码：$LASTEXITCODE"
    exit 1
}

$deprecatedRelPaths = @(
    "piimask\handlers.py",
    "piimask\rules.py",
    "pre_invoc.cmd",
    "hooks\pre_invoc.py",
    "hooks\pre_invoc.cmd",
    "hooks\post_invoc.cmd"
)
foreach ($rel in $deprecatedRelPaths) {
    $full = Join-Path $Target $rel
    if (Test-Path -LiteralPath $full) {
        Remove-Item -LiteralPath $full -Force -ErrorAction SilentlyContinue
    }
}

$TargetWhitelist = Join-Path $Target "whitelist.json"
$SrcWhitelist = Join-Path $Src "whitelist.json"
if (-not (Test-Path $TargetWhitelist) -and (Test-Path $SrcWhitelist)) {
    Copy-Item -Path $SrcWhitelist -Destination $TargetWhitelist -Force
}

$TargetBlacklist = Join-Path $Target "blacklist.json"
$SrcBlacklist = Join-Path $Src "blacklist.json"
if (-not (Test-Path $TargetBlacklist) -and (Test-Path $SrcBlacklist)) {
    Copy-Item -Path $SrcBlacklist -Destination $TargetBlacklist -Force
}

Write-Host "[3/4] 正在创建独立虚拟环境并安装依赖（首次可能需要 1~2 分钟）..."
$VenvPy = Join-Path $Target ".venv\Scripts\python.exe"
if (-not (Test-Path $VenvPy)) {
    & $SysPyExe @SysPyArgs -m venv (Join-Path $Target ".venv")
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[错误] 创建虚拟环境失败，请检查 Python 安装是否完整。"
        exit 1
    }
}

& $VenvPy -m pip install --upgrade pip *> $null
$ReqFile = Join-Path $Target "requirements.txt"
& $VenvPy -m pip install -r $ReqFile
if ($LASTEXITCODE -ne 0) {
    Write-Host ""
    Write-Host "[提示] 默认源安装失败，正在尝试使用清华镜像源重试..."
    & $VenvPy -m pip install -r $ReqFile -i https://pypi.tuna.tsinghua.edu.cn/simple
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[错误] 依赖安装失败，请检查网络连接后重试。"
        exit 1
    }
}

Write-Host "[4/4] 正在写入本机插件路径配置..."
$McpConfigPath = Join-Path $Target "mcp_config.json"
try {
    $RootFwd = $Target.Replace("\", "/")
    $DataFwd = $DataDir.Replace("\", "/")
    $Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $Content = [System.IO.File]::ReadAllText($McpConfigPath, $Utf8NoBom)
    $Content = $Content.Replace('${PLUGIN_ROOT}', $RootFwd).Replace('${PLUGIN_DATA}', $DataFwd)
    [System.IO.File]::WriteAllText($McpConfigPath, $Content, $Utf8NoBom)
} catch {
    Write-Host "[错误] 更新 mcp_config.json 失败：$($_.Exception.Message)"
    exit 1
}

Write-Host ""
Write-Host "=================================================="
Write-Host "  安装完成！"
Write-Host "  插件目录：$Target"
Write-Host "  请在 Antigravity 的 Customizations 页面重启/刷新 pii-masker 插件即可使用。"
Write-Host "=================================================="
exit 0
