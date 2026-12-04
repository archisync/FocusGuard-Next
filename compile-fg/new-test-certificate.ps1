# Creates a SELF-SIGNED code-signing certificate in CurrentUser\My and prints its thumbprint for paths.ini.
# Use it only to try the signing pipeline: Windows and SmartScreen do NOT trust a self-signed certificate on
# other people's PCs. For public releases use a real certificate (see docs/wiki/Publishing.md).
param([string]$Publisher = 'FocusGuard Open Source Developer')
$ErrorActionPreference = 'Stop'
$cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=$Publisher" -KeyAlgorithm RSA -KeyLength 3072 `
    -HashAlgorithm SHA256 -CertStoreLocation Cert:\CurrentUser\My -NotAfter (Get-Date).AddYears(3)
Write-Host "Created test certificate CN=$Publisher" -ForegroundColor Yellow
Write-Host "Add this line to compile-fg\paths.ini:" -ForegroundColor Cyan
Write-Host "SignCertThumbprint=$($cert.Thumbprint)"
Write-Host 'Remove it later with: Remove-Item Cert:\CurrentUser\My\<thumbprint>' -ForegroundColor DarkGray
