# Stores a signing secret for compile.ps1, encrypted with Windows DPAPI for the current Windows account.
# Files go to %USERPROFILE%\.focusguard-signing (or ChromeKeyDir from paths.ini), never into the repository.
#   powershell -ExecutionPolicy Bypass -File save-secret.ps1 -Amo               Mozilla add-ons JWT issuer + secret
#   powershell -ExecutionPolicy Bypass -File save-secret.ps1 -CodeSignPassword  password of the PFX in paths.ini SignPfx
param([switch]$Amo, [switch]$CodeSignPassword)
$ErrorActionPreference = 'Stop'
if ($Amo -eq $CodeSignPassword) { throw 'Choose exactly one of -Amo or -CodeSignPassword.' }
$keyDir = Join-Path $env:USERPROFILE '.focusguard-signing'
$ini = Join-Path $PSScriptRoot 'paths.ini'
if (Test-Path $ini) { foreach ($line in Get-Content $ini) { if ($line -match '^\s*ChromeKeyDir\s*=\s*(.+?)\s*$') { $keyDir = $Matches[1] } } }
New-Item -ItemType Directory -Force -Path $keyDir | Out-Null
function Read-Plain([string]$prompt) {
    $secure = Read-Host $prompt -AsSecureString
    [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure))
}
if ($Amo) {
    $issuer = Read-Host 'AMO JWT issuer (user:12345:67)'
    $secret = Read-Plain 'AMO JWT secret'
    $value = "$issuer`n$secret"; $file = Join-Path $keyDir 'amo-credentials.dpapi'
} else {
    $value = Read-Plain 'Code-signing PFX password'; $file = Join-Path $keyDir 'codesign-password.dpapi'
}
ConvertTo-SecureString $value -AsPlainText -Force | ConvertFrom-SecureString | Set-Content -Path $file -Encoding ASCII
Write-Host "Saved $file (readable only by this Windows account on this PC)." -ForegroundColor Green
