# FocusGuard - local release build. Started by compile.bat (double-click).
#
# Finds the build tools (the shared "<projects root>\tools" folder first, then PATH and the usual install
# folders), bumps the version when the source changed, builds and tests both variants, and collects
#   compile-fg\<version>\  FocusGuard-<version>-Setup.msi              production installer
#                          FocusGuard-Test-<version>-Setup.msi         test installer (separate service and data)
#                          FocusGuard-Chromium-<version>.crx            signed Chromium companion (production ID)
#                          FocusGuard-Chromium-Test-<version>.crx       signed Chromium companion (test ID)
#                          FocusGuard-Firefox-<version>[-unsigned].xpi Firefox / LibreWolf companion
#                          FocusGuard-Firefox-Test-<version>[-unsigned].xpi
#                          SHA256SUMS.txt, README.txt, RELEASE-NOTES.md
#
# Version: CMakeLists.txt "project(FocusGuard VERSION 1.1.x)". The last number goes up by one whenever any
# file in the repository changed since the last successful build (a fingerprint is kept in build-state.json).
#
# Options:  -NoBump        never change the version       -Bump        always increase it
#           -SkipTests     skip CTest (not for releases)   -NoExtensions  installers only
#           -ProdOnly / -TestOnly  build one variant        -SignFirefox  require Mozilla signing
#           Mozilla.txt automatically enables Firefox signing for the selected variants.
#           -Redetect      forget the remembered tool paths in paths.ini and search again
param([switch]$NoBump, [switch]$Bump, [switch]$SkipTests, [switch]$ProdOnly, [switch]$TestOnly, [switch]$NoExtensions,
      [switch]$SignFirefox, [switch]$Redetect)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$configFile = Join-Path $PSScriptRoot 'paths.ini'
$stateFile = Join-Path $PSScriptRoot 'build-state.json'
$historyFile = Join-Path $PSScriptRoot 'build-history.log'
$utf8 = New-Object System.Text.UTF8Encoding($false)
if ($ProdOnly -and $TestOnly) { throw 'Choose either -ProdOnly or -TestOnly, not both.' }
if ($NoBump -and $Bump) { throw 'Choose either -NoBump or -Bump, not both.' }
$variants = @()
if (-not $TestOnly) { $variants += 'prod' }
if (-not $ProdOnly) { $variants += 'test' }
$releaseAssets = Join-Path $PSScriptRoot 'release-assets.py'
$amoFile = Join-Path $PSScriptRoot 'Mozilla.txt'
$useAmoFile = Test-Path -LiteralPath $amoFile -PathType Leaf
$signCompanions = -not $NoExtensions -and ($SignFirefox -or $useAmoFile)

trap {
    Write-Host ''
    Write-Host "BUILD FAILED: $($_.Exception.Message)" -ForegroundColor Red
    if (Get-Command Restore-Version -ErrorAction SilentlyContinue) { Restore-Version }
    if ($buildLock) { $buildLock.Dispose() }
    exit 1
}

function Write-Step([string]$text) { Write-Host ''; Write-Host "==> $text" -ForegroundColor Cyan }
function Write-Ok([string]$text) { Write-Host "    $text" -ForegroundColor Green }
function Write-Note([string]$text) { Write-Host "    $text" -ForegroundColor DarkGray }
function Write-Warn([string]$text) { Write-Host "    $text" -ForegroundColor Yellow }

# Runs a native tool and streams its output; only the exit code decides failure.
function Invoke-Tool([string]$what, [string]$exe, [string[]]$arguments) {
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { & $exe @arguments 2>&1 | ForEach-Object { Write-Host "$_" } }
    finally { $ErrorActionPreference = $previous }
    if ($LASTEXITCODE -ne 0) { throw "$what failed (exit code $LASTEXITCODE)" }
}
function Get-ToolOutput([string]$exe, [string[]]$arguments) {
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { $out = & $exe @arguments 2>&1 | Out-String } catch { $out = '' } finally { $ErrorActionPreference = $previous }
    return "$out".Trim()
}

# Keep the shared build directories and version update exclusive to this process.
$buildRoot = Join-Path $repo 'build'
New-Item -ItemType Directory -Force -Path $buildRoot | Out-Null
try {
    $buildLock = [IO.File]::Open((Join-Path $buildRoot 'compile.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
} catch [IO.IOException] { throw 'Another FocusGuard build is using the build directory.' }

# ------------------------------------------------------------------ remembered tool paths (paths.ini)
$paths = [ordered]@{}
if ((Test-Path $configFile) -and -not $Redetect) {
    foreach ($line in Get-Content $configFile) {
        if ($line -match '^\s*([A-Za-z0-9_]+)\s*=\s*(.*?)\s*$') { $paths[$Matches[1]] = $Matches[2] }
    }
}
function Save-Paths {
    $lines = @('# Tool locations found by compile.ps1. Edit a line to point at a different copy;',
               '# delete this file (or run compile.bat -Redetect) to search again. This file is not committed.',
               '# Optional: SignCertThumbprint=<SHA1 of a code-signing cert in CurrentUser\My>  or  SignPfx=<path to .pfx>',
               '#           (put the PFX password, DPAPI-protected, in <ChromeKeyDir>\codesign-password.dpapi; see README.md)',
               '#           TimestampUrl=http://timestamp.digicert.com   ChromeStoreId=<32-letter Web Store item ID>')
    foreach ($key in $paths.Keys) { $lines += "$key=$($paths[$key])" }
    [IO.File]::WriteAllLines($configFile, [string[]]$lines, $utf8)
}

# Shared toolchain for all projects: <projects root>\tools, searched first.
$sharedTools = Join-Path (Split-Path -Parent (Split-Path -Parent $repo)) 'tools'
$searchRoots = @($sharedTools, (Join-Path $env:USERPROFILE 'Desktop'), 'C:\tools', 'D:\tools') |
               Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique

function Find-File([string]$name, [scriptblock]$accept = { $true }) {
    foreach ($root in $searchRoots) {
        $hit = Get-ChildItem -Path $root -Filter $name -Recurse -Depth 6 -File -ErrorAction SilentlyContinue |
               Where-Object $accept | Sort-Object FullName -Descending | Select-Object -First 1
        if ($hit) { return $hit.FullName }
    }
    return $null
}
function Resolve-Tool([string]$key, [scriptblock]$finder, [string]$hint, [switch]$Optional) {
    if ($paths.Contains($key) -and $paths[$key] -and (Test-Path $paths[$key])) { Write-Note "$key = $($paths[$key])"; return $paths[$key] }
    $found = & $finder
    if (-not $found) {
        if ($Optional) { Write-Note "$key not found (optional): $hint"; return $null }
        throw "Could not find $key. $hint`nPut it in $sharedTools or add a line '$key=<path>' to $configFile"
    }
    $paths[$key] = $found
    Write-Ok "$key = $found"
    return $found
}

Write-Step 'Locating build tools'
Write-Note ('Searching: ' + ($searchRoots -join '; '))

$cmakeExe = Resolve-Tool 'CMake' {
    # The pip "cmake" package puts a launcher in bin\ that needs Python; use the real executable.
    $local = Find-File 'cmake.exe' { $_.FullName -match '\\data\\bin\\cmake\.exe$' -or ($_.FullName -match '\\bin\\cmake\.exe$' -and $_.Length -gt 1MB) }
    if ($local) { return $local }
    $cmd = Get-Command cmake.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
} 'CMake 3.25 or newer is required.'
$ctestExe = Join-Path (Split-Path -Parent $cmakeExe) 'ctest.exe'
if (-not (Test-Path $ctestExe)) { throw "ctest.exe was not found beside $cmakeExe" }

$ninjaExe = Resolve-Tool 'Ninja' {
    $local = Find-File 'ninja.exe' { $_.Length -gt 200KB }
    if ($local) { return $local }
    $cmd = Get-Command ninja.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
} 'Ninja is required.'

$llvmMingw = Resolve-Tool 'LlvmMingw' {
    $clang = Find-File 'x86_64-w64-mingw32-clang++.exe' { $_.FullName -match 'llvm-mingw' }
    if ($clang) { Split-Path -Parent (Split-Path -Parent $clang) }
} 'llvm-mingw (UCRT, x86_64) is required: https://github.com/mstorsjo/llvm-mingw/releases'

$wixExe = Resolve-Tool 'Wix' {
    $local = Find-File 'wix.exe' { $_.FullName -match 'wix' }
    if ($local) { return $local }
    $cmd = Get-Command wix.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
} 'WiX Toolset 4.0.6 is required (dotnet tool install --global wix --version 4.0.6).'

$nodeExe = Resolve-Tool 'Node24' {
    $local = Find-File 'node.exe' { $_.FullName -match 'node-v24' }
    if ($local) { return $local }
    $cmd = Get-Command node.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
} 'Node.js 24 is required for the companion tests and packaging.'
if ((Get-ToolOutput $nodeExe @('--version')) -notmatch '^v24\.') { throw "Node.js 24 is required; $nodeExe is $(Get-ToolOutput $nodeExe @('--version'))" }

$pythonExe = Resolve-Tool 'Python' {
    foreach ($name in @('python.exe', 'py.exe')) {
        $cmd = Get-Command $name -ErrorAction SilentlyContinue
        if ($cmd -and (Get-ToolOutput $cmd.Source @('--version')) -match 'Python 3\.(1[0-9]|[2-9][0-9])') { return $cmd.Source }
    }
} 'Python 3.10+ is required for the packaging tests and the Firefox packager.'

$webExt = Resolve-Tool 'WebExt' {
    Find-File 'web-ext.js' { $_.FullName -match '\\web-ext\\bin\\web-ext\.js$' }
} 'Mozilla web-ext (npm install web-ext) lints and signs the Firefox companion.' -Optional

$signTool = Resolve-Tool 'SignTool' {
    $kits = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
    if (Test-Path $kits) {
        Get-ChildItem $kits -Directory | Sort-Object Name -Descending | ForEach-Object { Join-Path $_.FullName 'x64\signtool.exe' } |
            Where-Object { Test-Path $_ } | Select-Object -First 1
    }
} 'Windows SDK signtool signs the programs and installers when a certificate is configured.' -Optional

if (-not ($paths.Contains('ChromeKeyDir') -and $paths['ChromeKeyDir'])) { $paths['ChromeKeyDir'] = Join-Path $env:USERPROFILE '.focusguard-signing' }
$keyDir = $paths['ChromeKeyDir']
if (-not $paths.Contains('TimestampUrl')) { $paths['TimestampUrl'] = 'http://timestamp.digicert.com' }
foreach ($optional in @('SignCertThumbprint', 'SignPfx', 'ChromeStoreId')) { if (-not $paths.Contains($optional)) { $paths[$optional] = '' } }
Save-Paths

if ($signCompanions) {
    if (-not $webExt) { throw 'Firefox signing needs web-ext (add WebExt=<path to web-ext.js> to paths.ini).' }
    if ($useAmoFile) {
        $lines = [IO.File]::ReadAllLines($amoFile)
        if ($lines.Count -lt 4) { throw 'Mozilla.txt needs the JWT issuer on line 2 and the JWT secret on line 4.' }
        $amoIssuer = $lines[1].Trim()
        $amoSecret = $lines[3].Trim()
        Remove-Variable lines
    } else {
        $storedAmo = Join-Path $keyDir 'amo-credentials.dpapi'
        if (-not (Test-Path -LiteralPath $storedAmo -PathType Leaf)) {
            throw '-SignFirefox needs Mozilla.txt or the credentials stored by save-secret.ps1 -Amo.'
        }
        $securePair = ([IO.File]::ReadAllText($storedAmo).Trim() | ConvertTo-SecureString)
        $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($securePair)
        try { $amoIssuer, $amoSecret = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer).Trim() -split '\r?\n', 2 }
        finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer) }
    }
    if ($amoIssuer -cnotmatch '^user:\d+:\d+$' -or $amoSecret -notmatch '^[a-f0-9]{64}$') {
        throw 'Check the Mozilla JWT issuer and secret. Mozilla.txt uses lines 2 and 4.'
    }
}

# ------------------------------------------------------------------ version
$cmakeLists = Join-Path $repo 'CMakeLists.txt'
$originalCmake = [IO.File]::ReadAllText($cmakeLists)
$versionPattern = 'project\(FocusGuard VERSION (\d+)\.(\d+)\.(\d+)'
if ($originalCmake -notmatch $versionPattern) { throw 'Could not read the version from CMakeLists.txt' }
$current = "$($Matches[1]).$($Matches[2]).$($Matches[3])"
$nextVersion = "$($Matches[1]).$($Matches[2]).$([int]$Matches[3] + 1)"
$script:bumped = $false

# Fingerprint of every committed or new (not ignored) file. The version number itself is ignored so a
# bump does not count as a change, and this folder's own outputs never trigger one.
function Get-SourceFingerprint {
    Push-Location $repo
    try {
        $previous = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
        $list = & git ls-files --cached --others --exclude-standard 2>$null
        $gitOk = $LASTEXITCODE -eq 0
        $ErrorActionPreference = $previous
    } finally { Pop-Location }
    if (-not $gitOk -or -not $list) {
        $list = Get-ChildItem $repo -Recurse -File | ForEach-Object { $_.FullName.Substring($repo.Length + 1).Replace('\', '/') } |
            Where-Object { $_ -notmatch '^(\.git|build[^/]*|\.tools|\.vs|compile-fg/\d)' }
    }
    $sha = [Security.Cryptography.SHA256]::Create()
    $lines = foreach ($name in ($list | Sort-Object -Unique)) {
        if ($name -match '^compile-fg/(build-state\.json|build-history\.log|paths\.ini|Mozilla\.txt)$') { continue }
        $full = Join-Path $repo $name
        if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { continue }
        $bytes = [IO.File]::ReadAllBytes($full)
        if ($name -eq 'CMakeLists.txt') { $bytes = $utf8.GetBytes(([Text.Encoding]::UTF8.GetString($bytes) -replace $versionPattern, 'project(FocusGuard VERSION x')) }
        "$name`t" + ([BitConverter]::ToString($sha.ComputeHash($bytes)) -replace '-', '')
    }
    return ([BitConverter]::ToString($sha.ComputeHash($utf8.GetBytes(($lines -join "`n")))) -replace '-', '').ToLowerInvariant()
}

function Restore-Version {
    if ($script:bumped) {
        [IO.File]::WriteAllText($cmakeLists, $originalCmake, $utf8)
        Write-Host "    Version restored to $current because the build failed." -ForegroundColor Yellow
        $script:bumped = $false
    }
}

Write-Step 'Choosing the version'
$fingerprint = Get-SourceFingerprint
$state = $null
if (Test-Path $stateFile) { try { $state = Get-Content $stateFile -Raw | ConvertFrom-Json } catch { $state = $null } }
$changed = -not $state -or $state.fingerprint -ne $fingerprint -or $state.version -ne $current
if ($NoBump) { $version = $current; Write-Note "Keeping $current (-NoBump)." }
elseif ($Bump -or $changed) {
    $version = $nextVersion
    [IO.File]::WriteAllText($cmakeLists, ($originalCmake -replace $versionPattern, "project(FocusGuard VERSION $version"), $utf8)
    $script:bumped = $true
    Write-Ok ("$current -> $version" + $(if ($Bump) { ' (-Bump)' } elseif (-not $state) { ' (first build with this compiler)' } else { ' (source changed since the last build)' }))
} else {
    $version = $current
    Write-Note "No source change since $current was built; rebuilding the same version."
}
$destination = Join-Path $PSScriptRoot $version
$stage = Join-Path $buildRoot 'compile-stage'
if ((Get-Item -LiteralPath $buildRoot).Attributes -band [IO.FileAttributes]::ReparsePoint) {
    throw 'The build directory must be inside the FocusGuard checkout.'
}
if (Test-Path -LiteralPath $stage) {
    if ((Get-Item -LiteralPath $stage).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'The compile-stage directory must be inside the FocusGuard build directory.'
    }
    Remove-Item -LiteralPath $stage -Recurse -Force
}
$releaseDir = Join-Path $stage 'release'
New-Item -ItemType Directory -Force -Path $releaseDir | Out-Null
if (Test-Path -LiteralPath $destination) {
    if ((Get-Item -LiteralPath $destination).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'The release directory must be inside compile-fg.'
    }
    # Preserve the other variant when rebuilding only part of a release.
    Get-ChildItem -LiteralPath $destination -Force | Copy-Item -Destination $releaseDir -Recurse -Force
}

# ------------------------------------------------------------------ code signing (optional)
$signArgs = $null
if ($signTool -and $paths['SignCertThumbprint']) {
    $signArgs = @('sign', '/fd', 'sha256', '/tr', $paths['TimestampUrl'], '/td', 'sha256', '/sha1', $paths['SignCertThumbprint'])
} elseif ($signTool -and $paths['SignPfx'] -and (Test-Path $paths['SignPfx'])) {
    $passwordFile = Join-Path $keyDir 'codesign-password.dpapi'
    if (-not (Test-Path $passwordFile)) { throw "SignPfx is set but $passwordFile is missing (see compile-fg\README.md)." }
    $secure = (Get-Content $passwordFile -Raw).Trim() | ConvertTo-SecureString
    $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure))
    $signArgs = @('sign', '/fd', 'sha256', '/tr', $paths['TimestampUrl'], '/td', 'sha256', '/f', $paths['SignPfx'], '/p', $plain)
}
function Invoke-Sign([string[]]$files) {
    if (-not $signArgs) { return }
    $previous = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try { $out = & $signTool @($signArgs + $files) 2>&1 | Out-String } finally { $ErrorActionPreference = $previous }
    if ($LASTEXITCODE -ne 0) { throw "signtool failed: $($out -replace [regex]::Escape("$($signArgs[-1])"), '***')" }
    Write-Ok ("Signed " + (($files | ForEach-Object { Split-Path -Leaf $_ }) -join ', '))
}
if ($signArgs) { Write-Note 'Authenticode signing is configured.' } else { Write-Note 'Authenticode signing is not configured; programs and MSIs are unsigned (see README.md).' }

# ------------------------------------------------------------------ build, test and package each variant
$env:PATH = (Join-Path $llvmMingw 'bin') + ';' + (Split-Path -Parent $ninjaExe) + ';' + $env:PATH
$built = @{}
foreach ($variant in $variants) {
    $isTest = $variant -eq 'test'
    $label = if ($isTest) { 'Test' } else { 'Production' }
    $buildDir = Join-Path $repo "build\compile-$variant"
    Write-Step "${label}: configuring $version"
    # CMake reads -D values as CMake strings, where a backslash starts an escape sequence.
    $llvmBin = (Join-Path $llvmMingw 'bin').Replace('\', '/')
    $configure = @('-S', $repo, '-B', $buildDir, '-G', 'Ninja', '-DCMAKE_BUILD_TYPE=Release', "-DCMAKE_MAKE_PROGRAM=$($ninjaExe.Replace('\', '/'))",
        "-DCMAKE_C_COMPILER=$llvmBin/x86_64-w64-mingw32-clang.exe",
        "-DCMAKE_CXX_COMPILER=$llvmBin/x86_64-w64-mingw32-clang++.exe",
        "-DCMAKE_RC_COMPILER=$llvmBin/x86_64-w64-mingw32-windres.exe",
        "-DFOCUSGUARD_TEST_BUILD=$(if ($isTest) { 'ON' } else { 'OFF' })", '-DBUILD_TESTING=ON',
        "-DFOCUSGUARD_VERSION=$version", "-DFOCUSGUARD_NODE24=$($nodeExe.Replace('\', '/'))", "-DPython3_EXECUTABLE=$($pythonExe.Replace('\', '/'))",
        "-DFOCUSGUARD_CHROME_STORE_ID=$($paths['ChromeStoreId'])")
    Invoke-Tool "$label configure" $cmakeExe $configure

    Write-Step "${label}: compiling"
    Invoke-Tool "$label compilation" $cmakeExe @('--build', $buildDir, '--parallel')

    if ($SkipTests) { Write-Warn 'Tests skipped (-SkipTests). Do not publish this build.' }
    else {
        Write-Step "${label}: running tests"
        Invoke-Tool "$label tests" $ctestExe @('--test-dir', $buildDir, '--output-on-failure', '--no-tests=error', '--timeout', '180')
    }

    if ($signArgs) {
        Write-Step "${label}: signing programs"
        Invoke-Sign (@('FocusGuard.exe', 'FocusGuardSvc.exe', 'FocusGuardWatchdog.exe', 'FocusGuardHelper.exe', 'FocusGuardProxy.exe',
            'FocusGuardBrowserHost.exe', 'FocusGuardCA.dll') | ForEach-Object { Join-Path $buildDir $_ })
        # The installed service verifies integrity.json, so recompute it for the signed files.
        $origin = (Get-Content (Join-Path $buildDir 'browser-native-host.json') -Raw | ConvertFrom-Json).allowed_origins[0]
        $chromeId = $origin -replace '^chrome-extension://', '' -replace '/$', ''
        Invoke-Tool 'integrity manifest' $cmakeExe @("-DFG_BIN=$($buildDir.Replace('\', '/'))", "-DFG_SOURCE=$($repo.Replace('\', '/'))", "-DFG_TEST=$(if ($isTest) { 'ON' } else { 'OFF' })",
            "-DFG_VERSION=$version", "-DFG_CHROME_ID=$chromeId", "-DFG_CHROME_STORE_ID=$($paths['ChromeStoreId'])",
            '-P', (Join-Path $repo 'cmake\PrepareAssets.cmake'))
        Invoke-Tool "$label packaged assets check" $pythonExe @((Join-Path $repo 'tests\assets_smoke.py'), $buildDir, $version, $chromeId, $paths['ChromeStoreId'])
    }

    Write-Step "${label}: building the MSI"
    $msiName = if ($isTest) { "FocusGuard-Test-$version-Setup.msi" } else { "FocusGuard-$version-Setup.msi" }
    $msi = Join-Path $buildDir $msiName
    Invoke-Tool "$label MSI" $wixExe @('build', (Join-Path $repo 'installer\FocusGuard.wxs'), '-arch', 'x64',
        '-d', "BinDir=$buildDir", '-d', "SourceDir=$repo", '-d', "Version=$version", '-d', "TestBuild=$(if ($isTest) { 'true' } else { 'false' })", '-o', $msi)
    Invoke-Tool "$label MSI check" $pythonExe @((Join-Path $repo 'tests\installer_smoke.py'), $msi, $version)
    Invoke-Sign @($msi)
    Copy-Item -LiteralPath $msi -Destination (Join-Path $releaseDir $msiName) -Force
    Write-Ok $msiName
    $built[$variant] = $buildDir
}

# ------------------------------------------------------------------ browser companions
$firefoxPackages = @()
if (-not $NoExtensions) {
    $packer = Join-Path $PSScriptRoot 'pack-extension.mjs'
    foreach ($variant in $variants) {
        $isTest = $variant -eq 'test'
        $suffix = if ($isTest) { '-Test' } else { '' }
        Write-Step ("Chromium companion" + $(if ($isTest) { ' (test)' } else { '' }))
        # A clean copy without the other variant's manifest.
        $chrome = Join-Path $stage "chrome-$variant"
        Copy-Item -LiteralPath (Join-Path $built[$variant] 'browser-extension') -Destination $chrome -Recurse -Force
        Remove-Item -LiteralPath (Join-Path $chrome 'manifest.test.json') -Force -ErrorAction SilentlyContinue
        $stamped = (Get-Content (Join-Path $chrome 'manifest.json') -Raw | ConvertFrom-Json).version
        if ($stamped -ne $version) { throw "Chromium companion version $stamped differs from $version" }
        $key = Join-Path $keyDir "chrome-$variant.pem"
        if (Test-Path $key) {
            $crx = Join-Path $releaseDir "FocusGuard-Chromium$suffix-$version.crx"
            Invoke-Tool 'CRX packaging' $nodeExe @($packer, 'crx', $chrome, $key, $crx)
            Invoke-Tool 'CRX verification' $nodeExe @($packer, 'verify', $crx)
        } else {
            Write-Warn "No CRX: signing key $key is missing. Restore it from your backup (the extension ID depends on it)."
        }
        Write-Step ("Firefox companion" + $(if ($isTest) { ' (test)' } else { '' }))
        $firefoxOut = Join-Path $stage "firefox-$variant"
        Invoke-Tool 'Firefox packaging' $pythonExe @((Join-Path $repo 'scripts\package-firefox.py'), '--variant', $variant, '--version', $version, '--output', $firefoxOut)
        $source = Join-Path $firefoxOut "firefox-$variant-source"
        if ($webExt) {
            Invoke-Tool 'Firefox lint' $nodeExe @($webExt, 'lint', '--source-dir', $source, '--self-hosted', '--no-config-discovery', '--no-input')
        }
        $unsigned = Join-Path $firefoxOut "FocusGuard-Firefox-$variant-$version-unsigned.xpi"
        $firefoxPackages += @{
            unsigned = $unsigned
            unsignedRelease = Join-Path $releaseDir "FocusGuard-Firefox$suffix-$version-unsigned.xpi"
            signed = Join-Path $releaseDir "FocusGuard-Firefox$suffix-$version.xpi"
            source = $source
        }
    }
}

if ($signCompanions) {
    Write-Step 'Mozilla signing (unlisted)'
    $previousIssuer, $previousSecret = $env:WEB_EXT_API_KEY, $env:WEB_EXT_API_SECRET
    try {
        $env:WEB_EXT_API_KEY = $amoIssuer
        $env:WEB_EXT_API_SECRET = $amoSecret
        foreach ($package in $firefoxPackages) {
            Invoke-Tool 'Firefox signing' $pythonExe @($releaseAssets, 'sign-firefox', $version,
                $package.unsigned, $package.signed, $package.source, $nodeExe, $webExt)
        }
    } finally {
        $env:WEB_EXT_API_KEY = $previousIssuer
        $env:WEB_EXT_API_SECRET = $previousSecret
        Remove-Variable amoIssuer, amoSecret
    }
}
foreach ($package in $firefoxPackages) {
    if (Test-Path -LiteralPath $package.signed -PathType Leaf) {
        if (-not $signCompanions) {
            Invoke-Tool 'Verify existing signed Firefox package' $pythonExe @($releaseAssets, 'verify-firefox',
                $version, $package.unsigned, $package.signed)
        }
        if (Test-Path -LiteralPath $package.unsignedRelease -PathType Leaf) {
            Remove-Item -LiteralPath $package.unsignedRelease
        }
    } else {
        Copy-Item -LiteralPath $package.unsigned -Destination $package.unsignedRelease -Force
    }
}

# ------------------------------------------------------------------ verify, write checksums and publish the completed release
$commit = ''
try { $commit = (& git -C $repo rev-parse --short HEAD 2>$null) } catch { }
$buildInfo = "built $(Get-Date -Format 'yyyy-MM-dd HH:mm'), source commit $commit$(if ($script:bumped -or $changed) { ' + local changes' })"
Invoke-Tool 'Release metadata' $pythonExe @($releaseAssets, 'write', $version, $releaseDir, $buildInfo)

Invoke-Tool 'Publish release packages' $pythonExe @($releaseAssets, 'publish', $version, $releaseDir, $destination)
$script:bumped = $false
$releaseDir = $destination

# Record the fingerprint only after success, so a failed build retries the same version next time.
[IO.File]::WriteAllText($stateFile, (@{version = $version; fingerprint = (Get-SourceFingerprint); built = (Get-Date -Format 's')} | ConvertTo-Json), $utf8)
Add-Content -Path $historyFile -Value ('{0}  v{1}  {2}  {3}{4}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm'), $version, ($variants -join '+'), $commit, $(if ($SkipTests) { '  (tests skipped)' } else { '' }))
$buildLock.Dispose()

Write-Host ''
Write-Host "FocusGuard $version built successfully:" -ForegroundColor Green
Get-ChildItem $releaseDir -File | Sort-Object Name | ForEach-Object { Write-Host ('    {0,-50} {1,8:N2} MB' -f $_.Name, ($_.Length / 1MB)) }
Write-Host "    Folder: $releaseDir"
exit 0
