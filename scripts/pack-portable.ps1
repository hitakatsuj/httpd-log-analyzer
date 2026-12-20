param(
    [string]$OutputZip = "portable.zip"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$exeSrc = Join-Path $root "src-tauri\target\release\httpd-log-analyzer.exe"
$geoCity = Join-Path $root "geoip\dbip-city-lite.mmdb"
$geoAsn = Join-Path $root "geoip\dbip-asn-lite.mmdb"
$geoReadme = Join-Path $root "geoip\README-LICENSE.txt"
$licenseFile = Join-Path $root "LICENSE"
$thirdPartyFile = Join-Path $root "THIRD-PARTY-LICENSES.txt"
$readmeFile = Join-Path $root "README.md"

foreach ($req in @($exeSrc, $geoCity, $geoAsn, $geoReadme, $licenseFile, $thirdPartyFile, $readmeFile)) {
    if (-not (Test-Path $req)) {
        throw "必須ファイルが見つかりません: $req"
    }
}

$portableDir = Join-Path $root "portable"
if (Test-Path $portableDir) {
    Remove-Item $portableDir -Recurse -Force
}

New-Item -ItemType Directory -Force -Path (Join-Path $portableDir "geoip") | Out-Null

Copy-Item $exeSrc (Join-Path $portableDir "httpd-log-analyzer.exe") -Force
Copy-Item $geoCity (Join-Path $portableDir "geoip\dbip-city-lite.mmdb") -Force
Copy-Item $geoAsn (Join-Path $portableDir "geoip\dbip-asn-lite.mmdb") -Force
Copy-Item $geoReadme (Join-Path $portableDir "geoip\README-LICENSE.txt") -Force
Copy-Item $licenseFile (Join-Path $portableDir "LICENSE") -Force
Copy-Item $thirdPartyFile (Join-Path $portableDir "THIRD-PARTY-LICENSES.txt") -Force
Copy-Item $readmeFile (Join-Path $portableDir "README.txt") -Force

# Guard: ensure data/ directory is NEVER present in portable/
$dataDir = Join-Path $portableDir "data"
if (Test-Path $dataDir) {
    Remove-Item $dataDir -Recurse -Force
}

$zipPath = Join-Path $root $OutputZip
if (Test-Path $zipPath) {
    Remove-Item $zipPath -Force
}

Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::CreateFromDirectory(
    $portableDir,
    $zipPath,
    [System.IO.Compression.CompressionLevel]::Optimal,
    $true
)

# Verify zip contents contain NO data/ or analytics.db files
$zip = [System.IO.Compression.ZipFile]::OpenRead($zipPath)
try {
    $bad = $zip.Entries | Where-Object {
        $_.FullName -match '(^|/)data(/|$)' -or $_.FullName -match '\.db(-wal|-shm)?$'
    }
    if ($bad) {
        throw "配布ZIPに data/ または DB ファイルが混入しています: $($bad.FullName -join ', ')"
    }
    Write-Output "=== PACKAGED ZIP ENTRIES ==="
    $zip.Entries | Select-Object FullName, Length | Format-Table -AutoSize
} finally {
    $zip.Dispose()
}
