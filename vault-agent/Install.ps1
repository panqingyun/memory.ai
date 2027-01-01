#requires -Version 5.1
param([string]$SkillsDir = (Join-Path $HOME '.agents\skills'),[switch]$MachineOnly)
$ErrorActionPreference = 'Stop'
if (-not [Environment]::Is64BitProcess) { throw 'Use 64-bit PowerShell.' }
$target = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Vault Agent'
$manifest = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'manifest.json') | ConvertFrom-Json
function Test-VaultPackage([string]$Root) {
    foreach ($prop in $manifest.psobject.Properties) {
        if ($prop.Name -notmatch '^(agent|scripts)\\[A-Za-z0-9_.-]+$|^SKILL\.md$') { throw 'Unexpected file name.' }
        $file = Join-Path $Root $prop.Name
        if (!(Test-Path -LiteralPath $file -PathType Leaf) -or (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $prop.Value) {throw "Missing or mismatched file: $file"}
    }
}
if (!(Test-Path -LiteralPath $target)) {
    if (!([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'First install requires administrator PowerShell: .\Install.ps1 -MachineOnly. Then rerun as your own user.'
    }
    $source = Join-Path $PSScriptRoot 'ai-memory'
    Test-VaultPackage $source
    $stage = "$target.stage-$([guid]::NewGuid())"
    foreach ($folder in @($stage, "$stage\agent", "$stage\scripts")) {New-Item -ItemType Directory -Path $folder | Out-Null}
    foreach ($name in $manifest.psobject.Properties.Name) {
        Copy-Item -LiteralPath (Join-Path $source $name) -Destination (Join-Path $stage $name)
    }
    Test-VaultPackage $stage
    try { [IO.Directory]::Move($stage,$target) }
    catch {
        if (!(Test-Path -LiteralPath $target)) {throw}
        Test-VaultPackage $target
        if ((Get-Item -LiteralPath $stage).FullName -match ('^'+[regex]::Escape($target)+'\.stage-[a-f0-9-]{36}$')) {
            Remove-Item -LiteralPath $stage -Recurse
        }
    }
}
Test-VaultPackage $target
Write-Output "Shared installation verified: $target"
if ($MachineOnly) {return}
$link = Join-Path $SkillsDir 'ai-memory'
if (Test-Path -LiteralPath $link) {
    $old = Get-Item -LiteralPath $link -Force
    if ($old.LinkType -ne 'Junction' -or $old.Target -notcontains $target) {
        throw 'An existing unrelated skill is present. It has not been changed.'
    }
} else {
    New-Item -ItemType Directory -Force -Path $SkillsDir | Out-Null
    New-Item -ItemType Junction -Path $link -Target $target | Out-Null
}
Write-Output "Skill ready: $link"
