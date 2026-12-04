<#
.SYNOPSIS
    将本地开发目录同步部署到 Antigravity 全局插件目录 (pii-masker)。

.DESCRIPTION
    - 默认源目录为脚本上一级目录 （项目根目录）
    - 默认目标目录为 "$env:USERPROFILE\.gemini\config\plugins\pii-masker"
    - 排除开发/测试/临时产物：.tmp、out、samples、tests、__pycache__、.git、
      hook_debug.log、REFACTOR_PLAN.md、*.pyc、*.pyo
    - 严格保护目标目录已有的 whitelist.json 不被覆盖（仅在目标不存在时复制默认版）
    - 同步后清理目标目录中残留的废弃 PreInvocation 旧钩子文件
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

if (-not (Test-Path -LiteralPath (Join-Path $SourceDir "plugin.json"))) {
    throw "源目录无效，未找到 plugin.json: $SourceDir"
}

Write-Host "[sync_plugin] 源目录: $SourceDir"
Write-Host "[sync_plugin] 目标目录: $TargetDir"
if ($DryRun) {
    Write-Host "[sync_plugin] 模式: DryRun（仅预览，不写入）" -ForegroundColor Yellow
}

if (-not $DryRun -and -not (Test-Path -LiteralPath $TargetDir)) {
    New-Item -ItemType Directory -Path $TargetDir -Force | Out-Null
}

# 1. 使用 robocopy 同步有效插件文件（排除开发/测试目录及 whitelist.json / blacklist.json / places.json）
$excludeDirs = @(
    ".tmp",
    "out",
    "samples",
    "tests",
    "__pycache__",
    ".venv",
    ".venv-desktop",
    ".desktop_data",
    "venv",
    ".git"
)

$excludeFiles = @(
    "hook_debug.log",
    "REFACTOR_PLAN.md",
    "whitelist.json",
    "blacklist.json",
    "places.json",
    "desktop_state.json",
    "*.pyc",
    "*.pyo"
)

$roboArgs = @(
    $SourceDir,
    $TargetDir,
    "/E",
    "/R:2",
    "/W:1",
    "/NP",
    "/NFL",
    "/NDL",
    "/XD"
) + $excludeDirs + @(
    "/XF"
) + $excludeFiles

if ($DryRun) {
    $roboArgs += "/L"
}

& robocopy @roboArgs | Out-Null
$rc = $LASTEXITCODE
if ($rc -ge 8) {
    throw "robocopy 同步失败，退出码: $rc"
}
Write-Host "[sync_plugin] 主体文件同步完成 (robocopy exit=$rc)"

# 2. 保护目标目录已有 whitelist.json 与 blacklist.json（仅当目标不存在时复制默认版；places.json 严格只读不覆盖不删除）
$srcWhitelist = Join-Path $SourceDir "whitelist.json"
$dstWhitelist = Join-Path $TargetDir "whitelist.json"
if (Test-Path -LiteralPath $dstWhitelist) {
    Write-Host "[sync_plugin] 已保留目标目录现有 whitelist.json（未覆盖）" -ForegroundColor Green
} elseif (Test-Path -LiteralPath $srcWhitelist) {
    if ($DryRun) {
        Write-Host "[sync_plugin] [DryRun] 目标缺少 whitelist.json，将复制默认版"
    } else {
        Copy-Item -LiteralPath $srcWhitelist -Destination $dstWhitelist -Force
        Write-Host "[sync_plugin] 目标缺少 whitelist.json，已初始化复制默认版" -ForegroundColor Cyan
    }
}

$srcBlacklist = Join-Path $SourceDir "blacklist.json"
$dstBlacklist = Join-Path $TargetDir "blacklist.json"
if (Test-Path -LiteralPath $dstBlacklist) {
    Write-Host "[sync_plugin] 已保留目标目录现有 blacklist.json（未覆盖）" -ForegroundColor Green
} elseif (Test-Path -LiteralPath $srcBlacklist) {
    if ($DryRun) {
        Write-Host "[sync_plugin] [DryRun] 目标缺少 blacklist.json，将复制默认版"
    } else {
        Copy-Item -LiteralPath $srcBlacklist -Destination $dstBlacklist -Force
        Write-Host "[sync_plugin] 目标缺少 blacklist.json，已初始化复制默认版" -ForegroundColor Cyan
    }
}

# 3. 清理目标目录中残留的废弃旧钩子文件与调试日志
$deprecatedRelPaths = @(
    "piimask\handlers.py",
    "piimask\rules.py",
    "pre_invoc.cmd",
    "hooks\pre_invoc.py",
    "hooks\pre_invoc.cmd",
    "hooks\post_invoc.cmd",
    "hook_debug.log"
)

foreach ($rel in $deprecatedRelPaths) {
    $full = Join-Path $TargetDir $rel
    if (Test-Path -LiteralPath $full) {
        if ($DryRun) {
            Write-Host "[sync_plugin] [DryRun] 将删除废弃文件: $full"
        } else {
            Remove-Item -LiteralPath $full -Force
            Write-Host "[sync_plugin] 已清理废弃文件: $rel" -ForegroundColor DarkYellow
        }
    }
}

# 4. 展开目标目录 mcp_config.json 中的模板占位符（Antigravity 加载器不会自动展开 ${PLUGIN_ROOT}/${PLUGIN_DATA}）
$dstMcpConfig = Join-Path $TargetDir "mcp_config.json"
if (Test-Path -LiteralPath $dstMcpConfig) {
    $pluginRootSlash = $TargetDir.Replace("\", "/")
    $pluginDataSlash = (Join-Path $env:USERPROFILE ".gemini\antigravity\plugin_data\pii-masker").Replace("\", "/")
    if ($DryRun) {
        Write-Host "[sync_plugin] [DryRun] 将展开 mcp_config.json 占位符 -> $pluginRootSlash"
    } else {
        $rawCfg = Get-Content -LiteralPath $dstMcpConfig -Raw -Encoding UTF8
        $resolvedCfg = $rawCfg.Replace('${PLUGIN_ROOT}', $pluginRootSlash).Replace('${PLUGIN_DATA}', $pluginDataSlash)
        [System.IO.File]::WriteAllText($dstMcpConfig, $resolvedCfg, (New-Object System.Text.UTF8Encoding($false)))
        Write-Host "[sync_plugin] 已将目标 mcp_config.json 中的模板路径展开为本机绝对路径" -ForegroundColor Cyan
    }
}

Write-Host "[sync_plugin] 全部完成。" -ForegroundColor Green
