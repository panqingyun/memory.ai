$ErrorActionPreference='Stop'
$sandbox=Join-Path (Resolve-Path bin) ("isolated-"+[guid]::NewGuid())
Expand-Archive -LiteralPath bin\ai-memory-windows.zip -DestinationPath $sandbox
$path=Join-Path $sandbox 'Install.ps1'
$source=(Get-Content -Raw $path).Replace("([Environment]::GetFolderPath('ProgramFiles'))",'$PSScriptRoot').Replace('if (!([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))','if ($false)')
$source | Set-Content $path -Encoding ascii
& $path -MachineOnly
foreach($dir in 'ai-one','ai-two','ai-one'){ & $path -SkillsDir "$sandbox\$dir" }
foreach($dir in 'ai-one','ai-two'){
    $j=Get-Item -LiteralPath "$sandbox\$dir\ai-memory"
    if($j.LinkType -ne 'Junction' -or $j.Target -notcontains "$sandbox\Vault Agent"){throw 'Sharing failed'}
}
$exe=Join-Path $sandbox 'Vault Agent\agent\VaultAgent.exe'
if (!(Test-Path $exe)){throw 'Missing binary'}
Write-Host 'PASS shared installation'
