#requires -Version 5.1
param([switch]$TestFixtures)
$ErrorActionPreference='Stop'
Set-Location $PSScriptRoot
$sdk=Join-Path $PSScriptRoot 'bin\sdk'
New-Item -ItemType Directory -Force -Path $sdk | Out-Null
$archive=Join-Path $sdk 'bitwarden-sdk-internal-0.2.0-main.1390.tgz'
if (!(Test-Path -LiteralPath $archive)) {
    Invoke-WebRequest -UseBasicParsing -Uri https://registry.npmjs.org/@bitwarden/sdk-internal/-/sdk-internal-0.2.0-main.1390.tgz -OutFile $archive
}
if ((Get-FileHash $archive).Hash -ne '205A941CCE440B31B134A1EA7DFBDF45C4DE1465D5C6492AD3A2CB97547DA0A0') {throw 'SDK archive hash mismatch'}
tar.exe -xf $archive -C $sdk
if ($LASTEXITCODE) {throw 'SDK extraction failed'}
if ($TestFixtures) {
    $fixture=Join-Path $sdk 'v2.ts'
    if (!(Test-Path -LiteralPath $fixture)) {
        Invoke-WebRequest -UseBasicParsing -Uri https://raw.githubusercontent.com/bitwarden/sdk-internal/1de9a6a8fa3a2839601cf5b0789cde2611406f2b/e2e/wasm/tests/v2-fixtures.ts -OutFile $fixture
    }
    if ((Get-FileHash $fixture).Hash -ne '557D43B0AE55DA9723ED4A7885D4A3BD6A7BFA3D04E14E131B8303B8C09B985F') {throw 'Test fixture hash mismatch'}
}
