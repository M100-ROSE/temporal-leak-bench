# PowerShell script to generate SBOM from Cargo.lock
$lockPath = Join-Path $PSScriptRoot "..\Cargo.lock"
$lock = Get-Content $lockPath -Raw
$packages = @()

# Split by [[package]] sections (Cargo.lock format)
$sections = $lock -split "\n(?=\[\[package\]\])"
foreach ($section in $sections) {
    if ($section -match '(?m)^name\s*=\s*"([^"]+)"') {
        $pkgName = $Matches[1]
    } else {
        continue
    }
    if ($section -match '(?m)^version\s*=\s*"([^"]+)"') {
        $pkgVersion = $Matches[1]
    } else {
        continue
    }
    $packages += [pscustomobject]@{name = $pkgName; version = $pkgVersion}
}

# Create SBOM structure
$sbom = [pscustomobject]@{
    schema = "cargo-lock-v1"
    packages = $packages
}

# Output to sbom.json (raiz do projeto)
$outPath = Join-Path $PSScriptRoot "..\sbom.json"
$sbom | ConvertTo-Json -Depth 3 | Set-Content $outPath
Write-Host "SBOM generated successfully. Output in sbom.json"