<#
.SYNOPSIS
    将本地开发目录按白名单同步部署到 Antigravity 全局插件目录 (pii-masker)。

.DESCRIPTION
    委托 scripts/deploy_plugin.py 执行白名单部署：
    - 校验源目录 agy_plugin/plugin.json
    - 仅同步插件必需资产，绝不拷入 desktop/、docs/、tests/、scripts/ 等非插件文件
    - 严格保护目标目录已有 whitelist.json / blacklist.json / places.json
    - 展开目标 mcp_config.json 并清理老版本残留文件
#>

[CmdletBinding()]
param(
    [string]$SourceDir = "",
    [string]$TargetDir = "",
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if (-not $SourceDir) {
    $scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
    $SourceDir = Split-Path -Parent $scriptDir
}
if (-not $TargetDir) {
    $TargetDir = Join-Path $env:USERPROFILE ".gemini\config\plugins\pii-masker"
}

$SourceDir = (Resolve-Path -LiteralPath $SourceDir).Path
$ManifestPath = Join-Path $SourceDir "agy_plugin\plugin.json"
if (-not (Test-Path -LiteralPath $ManifestPath)) {
    throw "源目录无效，未找到 agy_plugin\plugin.json: $SourceDir"
}

$PyExe = $null
$PyPrefixArgs = @()
$candidates = @(
    @{ Exe = (Join-Path $SourceDir ".venv-desktop\Scripts\python.exe"); Args = @() },
    @{ Exe = (Join-Path $TargetDir ".venv\Scripts\python.exe"); Args = @() },
    @{ Exe = "py"; Args = @("-3") },
    @{ Exe = "python"; Args = @() }
)

foreach ($cand in $candidates) {
    $exe = $cand.Exe
    $prefix = $cand.Args
    try {
        if ($exe -like "*\*") {
            if (-not (Test-Path -LiteralPath $exe)) { continue }
        } else {
            if (-not (Get-Command $exe -ErrorAction SilentlyContinue)) { continue }
        }
        & $exe @prefix -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)" *> $null
        if ($LASTEXITCODE -eq 0) {
            $PyExe = $exe
            $PyPrefixArgs = $prefix
            break
        }
    } catch {
        continue
    }
}

if (-not $PyExe) {
    throw "未找到 Python 3.9+ 解释器，无法运行 scripts\deploy_plugin.py"
}

$deployScript = Join-Path $SourceDir "scripts\deploy_plugin.py"
$deployArgs = @($deployScript, "--source", $SourceDir, "--target", $TargetDir, "--platform", "windows")
if ($DryRun) {
    $deployArgs += "--dry-run"
}

& $PyExe @PyPrefixArgs @deployArgs
if ($LASTEXITCODE -ne 0) {
    throw "deploy_plugin.py 执行失败，退出码: $LASTEXITCODE"
}
