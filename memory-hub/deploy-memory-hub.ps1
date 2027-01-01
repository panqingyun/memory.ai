#requires -Version 5.1
<#
.SYNOPSIS
  部署 memory-hub 多用户记忆库到阿里云 ECS。

.DESCRIPTION
  把 memory-hub/ 下的服务端代码与 web 页面同步到 /opt/memory-hub，
  建 memoryhub 系统用户与 /srv/memory-hub 数据目录，装 memoryhub.service，
  给 nginx 加上 /memory/ 反向代理并重载，最后在服务器上做健康检查。

  账号创建、旧数据迁移、插件配置不在这里做，见 README。

.PARAMETER DryRun
  只打印将要执行的动作，不做任何修改。

.EXAMPLE
  .\deploy-memory-hub.ps1
#>
[CmdletBinding()]
param(
  [string]$Server = 'root@your-server',
  [string]$KeyPath = (Join-Path $env:USERPROFILE '.ssh\id_ed25519'),
  [string]$WindowsAgentPackage,
  [switch]$DryRun
)

$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot

$sshOpts = @(
  '-i', $KeyPath,
  '-o', 'IdentitiesOnly=yes',
  '-o', 'BatchMode=yes',
  '-o', 'ConnectTimeout=15'
)

function Step([string]$Message) {
  Write-Host ''
  Write-Host ("==> " + $Message) -ForegroundColor Cyan
}

function Invoke-SshBash([string]$Script) {
  # 远端 bash 不接受 CRLF，统一换行后再 base64 发送
  $Script = $Script.Replace("`r`n", "`n").Replace("`r", "`n")
  # 远端脚本整体 base64 传入，绕开 PowerShell 5.1 的原生参数引号问题
  $b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($Script))
  $out = & ssh @sshOpts $Server "echo $b64 | base64 -d | bash"
  if ($LASTEXITCODE -ne 0) { throw "远端脚本执行失败（exit $LASTEXITCODE）" }
  return ($out -join "`n")
}

if ($WindowsAgentPackage) {
  $WindowsAgentPackage = (Resolve-Path -LiteralPath $WindowsAgentPackage).Path
  if (-not (Test-Path -LiteralPath $WindowsAgentPackage -PathType Leaf) -or $WindowsAgentPackage -notlike "*.zip") { throw "请指定已验证的 Windows 代理 zip 包" }
}
Step '预检'
if (-not (Test-Path -LiteralPath $KeyPath)) { throw "找不到部署私钥：$KeyPath" }
$probe = & ssh @sshOpts $Server 'echo OK'
if ($probe -notcontains 'OK') { throw 'SSH 探测失败' }
Write-Host "    服务器 $Server，私钥存在，SSH 连通"

$files = @(
  'server.py',
  'encstore.py',
  'retention-policy.json',
  'web\index.html',
  'web\guide.html',
  'guide\integration.md',
  'skill\ai-memory\SKILL.md',
  'skill\ai-memory\README.md',
  'skill\ai-memory\references\api.md',
  'skill\ai-memory\scripts\memory_cli.py',
  'skill\ai-memory\scripts\ai_crypto.py',
  'deploy\memoryhub.service',
  'deploy\patch-nginx.py'
)
$tools = Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'tools') -File -Filter *.py | Select-Object -ExpandProperty Name
foreach ($name in $tools) { $files += ('tools\' + $name) }

if ($DryRun) {
  Step 'DryRun'
  Write-Host "    将上传到 /opt/memory-hub："
  foreach ($f in $files) { Write-Host ("      " + $f) }
  Write-Host '    将创建系统用户 memoryhub、数据目录 /srv/memory-hub、systemd 单元 memoryhub.service'
  Write-Host '    将给 nginx 的 default 与 memory.net.ai.conf 加 /memory/ 反代并 reload'
  return
}

Step '上传服务端代码'
& ssh @sshOpts $Server 'mkdir -p /opt/memory-hub/tools /opt/memory-hub/web /opt/memory-hub/deploy /opt/memory-hub/guide /opt/memory-hub/skill/ai-memory/references /opt/memory-hub/skill/ai-memory/scripts'
if ($LASTEXITCODE -ne 0) { throw '创建远程目录失败' }
foreach ($f in $files) {
  $local = Join-Path $PSScriptRoot $f
  if (-not (Test-Path -LiteralPath $local)) { throw "缺少文件：$local" }
  $remote = '/opt/memory-hub/' + ($f -replace '\\', '/')
  & scp @sshOpts $local ("{0}:{1}" -f $Server, $remote)
  if ($LASTEXITCODE -ne 0) { throw "上传失败：$f" }
  Write-Host ("    " + $f)
}

if ($WindowsAgentPackage) {
  Invoke-SshBash "mkdir -p /opt/memory-hub/downloads" | Out-Null
  & scp @sshOpts $WindowsAgentPackage ("{0}:/opt/memory-hub/downloads/ai-memory-windows.zip.tmp" -f $Server)
  if ($LASTEXITCODE -ne 0) { throw "上传代理包失败" }
  $digest = (Get-FileHash -LiteralPath $WindowsAgentPackage -Algorithm SHA256).Hash.ToLowerInvariant()
  Invoke-SshBash "cd /opt/memory-hub/downloads && echo '$digest  ai-memory-windows.zip.tmp' | sha256sum -c - && mv ai-memory-windows.zip.tmp ai-memory-windows.zip" | Out-Null
}

Step '安装系统用户与 systemd 服务'
$installScript = @'
set -euo pipefail
id -u memoryhub >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /srv/memory-hub --shell /usr/sbin/nologin memoryhub
mkdir -p /srv/memory-hub/users
chown root:root /opt/memory-hub
find /opt/memory-hub -type d -exec chmod 755 {} +
find /opt/memory-hub -type f -exec chmod 644 {} +
chown -R memoryhub:memoryhub /srv/memory-hub
chmod 750 /srv/memory-hub
chmod 700 /srv/memory-hub/users
install -m 644 /opt/memory-hub/deploy/memoryhub.service /etc/systemd/system/memoryhub.service
systemctl daemon-reload
systemctl enable memoryhub >/dev/null 2>&1 || true
systemctl restart memoryhub
sleep 1.5
systemctl is-active memoryhub
curl -fsS --max-time 5 http://127.0.0.1:3190/api/health
'@
$result = Invoke-SshBash $installScript
Write-Host ("    " + (($result -split "`n") -join "`n    "))

Step '配置 nginx 路由'
& scp @sshOpts (Join-Path $PSScriptRoot 'deploy\patch-nginx.py') ("{0}:/tmp/patch_memoryhub_nginx.py" -f $Server)
if ($LASTEXITCODE -ne 0) { throw '上传 nginx 补丁脚本失败' }
$nginxScript = @'
set -euo pipefail
python3 /tmp/patch_memoryhub_nginx.py
nginx -t
systemctl reload nginx
rm -f /tmp/patch_memoryhub_nginx.py
'@
$result = Invoke-SshBash $nginxScript
Write-Host ("    " + (($result -split "`n") -join "`n    "))

Step '线上验证'
$health = Invoke-SshBash 'curl -fsS --max-time 10 https://memory.net.ai/memory/api/health; echo; curl -fsS --max-time 10 http://127.0.0.1:3190/api/health'
Write-Host ("    " + (($health -split "`n") -join "`n    "))

Write-Host ''
Write-Host '部署完成。' -ForegroundColor Green
Write-Host '下一步（首次部署需执行一次；CLI 要以 memoryhub 用户运行，保证数据文件属主正确）：'
Write-Host '  ssh root@your-server "echo 强密码 | runuser -u memoryhub -- python3 /opt/memory-hub/server.py create-user 你的用户名 --admin --password-stdin"'
Write-Host '  ssh root@your-server "runuser -u memoryhub -- python3 /opt/memory-hub/server.py migrate-user 你的用户名 --from /opt/memory"'
Write-Host '然后打开 https://memory.net.ai/memory/ 登录。'
