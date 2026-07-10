# DCENT_OS Toolbox — Windows native installer build script
# Supremacy S4.5 — LuxOS Commander parity
#
# Outputs:
#   dist/dcent.exe                 (--onefile mode, default)
#   dist/dcent/dcent.exe + folder  (--onedir mode, faster startup)
#
# Usage:
#   .\packaging\build-windows.ps1                  # onedir (default)
#   .\packaging\build-windows.ps1 -OneFile         # single-file exe
#   .\packaging\build-windows.ps1 -SkipInstall     # skip pip install -e .
#
# Requirements:
#   Python 3.9+ on PATH
#   Visual Studio Build Tools 2019+ (for sounddevice/numpy native wheels)

[CmdletBinding()]
param(
    [switch]$OneFile,
    [switch]$OneDir,
    [switch]$SkipInstall,
    [switch]$Clean
)

$ErrorActionPreference = "Stop"

# Resolve project root from this script's location.
$PackagingDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
$ProjectRoot = Split-Path -Parent $PackagingDir
Set-Location $ProjectRoot

Write-Host "==> DCENT_OS Toolbox — Windows packaging" -ForegroundColor Cyan
Write-Host "    project root: $ProjectRoot"
Write-Host "    packaging:    $PackagingDir"

# Mode selection (default: onedir for faster startup).
$Mode = "onedir"
if ($OneFile) { $Mode = "onefile" }
if ($OneDir)  { $Mode = "onedir" }
Write-Host "    mode:         $Mode" -ForegroundColor Yellow

# Clean previous build artifacts when asked.
if ($Clean) {
    Write-Host "==> Cleaning dist/, build/, *.spec backups" -ForegroundColor Yellow
    Remove-Item -Recurse -Force dist, build -ErrorAction SilentlyContinue
}

# Step 1: install dcent-toolbox + PyInstaller + full extras.
if (-not $SkipInstall) {
    Write-Host "==> Installing dcent-toolbox[all] + PyInstaller" -ForegroundColor Cyan
    python -m pip install --upgrade pip
    if ($LASTEXITCODE -ne 0) { throw "pip upgrade failed" }
    python -m pip install -e ".[all]"
    if ($LASTEXITCODE -ne 0) { throw 'pip install -e ".[all]" failed' }
    python -m pip install "pyinstaller>=6.0"
    if ($LASTEXITCODE -ne 0) { throw "pip install pyinstaller failed" }
}

# Step 2: smoke-test the CLI before packaging.
Write-Host "==> Smoke-testing dcent CLI" -ForegroundColor Cyan
python -m dcent_toolbox --version
if ($LASTEXITCODE -ne 0) { throw "dcent CLI smoke test failed" }

# Step 3: invoke PyInstaller via the spec.
Write-Host "==> Running PyInstaller (mode=$Mode)" -ForegroundColor Cyan
$env:DCENT_PYI_MODE = $Mode
python -m PyInstaller --noconfirm --clean packaging\pyinstaller.spec
if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed" }

# Step 4: verify the output binary.
if ($Mode -eq "onefile") {
    $OutExe = Join-Path $ProjectRoot "dist\dcent.exe"
} else {
    $OutExe = Join-Path $ProjectRoot "dist\dcent\dcent.exe"
}

if (-not (Test-Path $OutExe)) {
    throw "Build produced no output at $OutExe"
}

$Size = (Get-Item $OutExe).Length
Write-Host ""
Write-Host "==> Build succeeded" -ForegroundColor Green
Write-Host "    output: $OutExe"
Write-Host "    size:   $([Math]::Round($Size / 1MB, 1)) MB"

# Step 5: run a tiny smoke test on the produced binary.
Write-Host ""
Write-Host "==> Smoke-testing produced binary" -ForegroundColor Cyan
& $OutExe --version
if ($LASTEXITCODE -ne 0) {
    Write-Warning "Binary --version smoke test failed (exit=$LASTEXITCODE)"
} else {
    Write-Host "==> Smoke test PASSED" -ForegroundColor Green
}

Write-Host ""
Write-Host "Next steps:" -ForegroundColor Cyan
Write-Host "  - Sign the binary with `signtool sign` before public distribution."
Write-Host "  - Wrap into an MSI installer with WiX / Inno Setup for end-user install."
Write-Host "  - Operator: this script does NOT publish to GitHub releases."
