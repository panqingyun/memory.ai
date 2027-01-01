$ErrorActionPreference='Stop'
Set-Location -LiteralPath $PSScriptRoot
$pkg=Join-Path $PSScriptRoot ("bin\package-"+[guid]::NewGuid())
$root=Join-Path $pkg 'ai-memory'
$out=Join-Path $root 'agent'
New-Item -ItemType Directory -Path $out -Force | Out-Null
& .\Get-Sdk.ps1
dotnet publish VaultAgent.csproj -c Release --no-restore --no-self-contained -p:DebugType=None -o $out
if($LASTEXITCODE){throw 'Build failed'}
Copy-Item -LiteralPath skill\SKILL.md -Destination $root
New-Item -ItemType Directory -Path "$root\scripts"|Out-Null
Copy-Item -LiteralPath skill\scripts\memory_cli.py -Destination "$root\scripts"
Copy-Item -LiteralPath Install.ps1,README.md -Destination $pkg
$manifest=[ordered]@{}
Get-ChildItem -LiteralPath $root -Recurse -File | ForEach-Object {
    $manifest[$_.FullName.Substring($root.Length+1)]=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash
}
$manifest | ConvertTo-Json | Set-Content "$pkg\manifest.json" -Encoding ascii
Compress-Archive -Path "$pkg\*" -DestinationPath bin\ai-memory-windows.zip -Force
Write-Output $pkg

