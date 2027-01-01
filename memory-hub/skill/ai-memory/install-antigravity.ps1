#requires -Version 5.1
<#
.SYNOPSIS
  在 Windows 本机安装唯一一份共享的 AI Memory 零落盘工具与弹窗，并接入 Antigravity（支持多 AI 共用）。

.DESCRIPTION
  1. 将唯一一份共享脚本（vault_broker.py / vault_ui.py / vault_store.py / mcp_server.py 等）安装到中立目录：
       %LOCALAPPDATA%\ai-memory\
  2. 为 Antigravity 配置插件目录（%USERPROFILE%\.gemini\config\plugins\ai-memory\），指向上述唯一共享的 mcp_server.py。
  3. 输出 Codex / Cursor / Claude Desktop 指向同一份 mcp_server.py 的配置片段，实现多个 AI 共用同一弹窗和同一次解锁会话。

.EXAMPLE
  .\install-antigravity.ps1
  .\install-antigravity.ps1 -Username alice
#>
[CmdletBinding()]
param(
  [string]$Username = '',
  [string]$BaseUrl = 'https://memory.net.ai/memory',
  [string]$PythonPath = ''
)

$ErrorActionPreference = 'Stop'
$pkgRoot = $PSScriptRoot

function Resolve-Python([string]$Explicit) {
  if ($Explicit) {
    if (-not (Test-Path -LiteralPath $Explicit)) { throw "指定的 Python 不存在：$Explicit" }
    return (Resolve-Path -LiteralPath $Explicit).Path
  }
  $cmd = Get-Command python -ErrorAction SilentlyContinue
  if ($cmd -and $cmd.Source -and ($cmd.Source -notlike '*WindowsApps\python.exe')) {
    return $cmd.Source
  }
  $pyLauncher = Get-Command py -ErrorAction SilentlyContinue
  if ($pyLauncher) {
    $resolved = & py -3 -c "import sys; print(sys.executable)" 2>$null
    if ($LASTEXITCODE -eq 0 -and $resolved) { return $resolved.Trim() }
  }
  if ($cmd -and $cmd.Source) { return $cmd.Source }
  throw '未找到 Python 3.8+，请先安装 Python（https://www.python.org/downloads/）或用 -PythonPath 指定 python.exe 路径。'
}

$pythonExe = Resolve-Python $PythonPath
$verCheck = & $pythonExe -c "import sys, tkinter; print(f'{sys.version_info.major}.{sys.version_info.minor} tk={tkinter.TkVersion}')" 2>&1
if ($LASTEXITCODE -ne 0) {
  throw "Python / Tkinter 环境检测失败：$verCheck"
}
Write-Host ("检测到 Python：$pythonExe ($verCheck)") -ForegroundColor Cyan

# 1. 唯一共享工具安装目录（所有 AI 客户端共用这同一份弹窗和 Broker）
$sharedDir = Join-Path $env:LOCALAPPDATA 'ai-memory'
New-Item -ItemType Directory -Force -Path $sharedDir | Out-Null

$scriptFiles = @(
  'vault_broker.py',
  'vault_ui.py',
  'vault_store.py',
  'mcp_server.py',
  'ai_crypto.py',
  'memory_cli.py',
  'memory_agent.py'
)
foreach ($name in $scriptFiles) {
  $srcFile = Join-Path $pkgRoot ("scripts\$name")
  if (Test-Path -LiteralPath $srcFile) {
    Copy-Item -Force -LiteralPath $srcFile -Destination (Join-Path $sharedDir $name)
  }
}

$mcpServerPath = Join-Path $sharedDir 'mcp_server.py'
$baseClean = $BaseUrl.TrimEnd('/')
$userClean = $Username.Trim()

# 2. 配置 Antigravity 插件（只放清单、Skill 与指向共享工具的 mcp_config.json）
$agyPlugin = Join-Path $env:USERPROFILE '.gemini\config\plugins\ai-memory'
$skillDst = Join-Path $agyPlugin 'skills\ai-memory'
$refsDst = Join-Path $skillDst 'references'
New-Item -ItemType Directory -Force -Path $refsDst | Out-Null

Copy-Item -Force -LiteralPath (Join-Path $pkgRoot 'SKILL.md') -Destination (Join-Path $skillDst 'SKILL.md')
Copy-Item -Force -LiteralPath (Join-Path $pkgRoot 'README.md') -Destination (Join-Path $agyPlugin 'README.md')
if (Test-Path -LiteralPath (Join-Path $pkgRoot 'references\api.md')) {
  Copy-Item -Force -LiteralPath (Join-Path $pkgRoot 'references\api.md') -Destination (Join-Path $refsDst 'api.md')
}

$envMap = [ordered]@{
  AI_VAULT_MODE = 'shared-cloud-broker'
  MEMORY_HUB_BASE   = $baseClean
  PYTHONUTF8        = '1'
}
if ($userClean) {
  $envMap['AI_VAULT_USERNAME'] = $userClean
}

$mcpConfig = [ordered]@{
  mcpServers = [ordered]@{
    'ai-memory' = [ordered]@{
      command = $pythonExe
      args    = @('-u', $mcpServerPath, '--client', 'Antigravity')
      env     = $envMap
    }
  }
}

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$mcpJsonText = ($mcpConfig | ConvertTo-Json -Depth 6) + "`n"
[System.IO.File]::WriteAllText((Join-Path $agyPlugin 'mcp_config.json'), $mcpJsonText, $utf8NoBom)
Copy-Item -Force -LiteralPath (Join-Path $pkgRoot 'plugin.json') -Destination (Join-Path $agyPlugin 'plugin.json')

Write-Host ''
Write-Host "共享工具目录（全机唯一一份弹窗与 Broker）：$sharedDir" -ForegroundColor Green
Write-Host "Antigravity 插件已配置：$agyPlugin" -ForegroundColor Green
Write-Host '特性：零本地凭据文件；本机多个 AI 共用同一份 vault_ui.py 弹窗与共享内存会话。'

Write-Host ''
Write-Host '── 其他 AI 客户端共用同一份弹窗的配置片段 ──' -ForegroundColor Yellow

Write-Host "`n[Codex] 追加到 %USERPROFILE%\.codex\config.toml：" -ForegroundColor Cyan
$tomlUserLine = if ($userClean) { "`nAI_VAULT_USERNAME = `"$userClean`"" } else { '' }
Write-Host @"
[mcp_servers.ai-memory]
command = '$pythonExe'
args = ["-u", '$mcpServerPath', "--client", "Codex"]

[mcp_servers.ai-memory.env]
AI_VAULT_MODE = "shared-cloud-broker"
MEMORY_HUB_BASE = "$baseClean"
PYTHONUTF8 = "1"$tomlUserLine
"@

Write-Host "`n[Cursor / Claude Desktop] 添加到 mcpServers：" -ForegroundColor Cyan
$cursorCfg = [ordered]@{
  'ai-memory' = [ordered]@{
    command = $pythonExe
    args    = @('-u', $mcpServerPath, '--client', 'Cursor')
    env     = $envMap
  }
}
Write-Host ($cursorCfg | ConvertTo-Json -Depth 6)
