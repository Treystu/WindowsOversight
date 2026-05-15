#Requires -RunAsAdministrator
<#
.SYNOPSIS
Installs the Oversight Threat Monitor from source or pre-compiled binaries.

.DESCRIPTION
This script checks for prerequisites (Cargo for building from source), builds the release binaries,
creates the installation directory in Program Files, copies necessary files, and registers and starts
the OversightMonitor Windows service.
#>

$ErrorActionPreference = "Stop"

$ServiceName = "OversightMonitor"
$InstallDir = "C:\Program Files\Oversight"
$WorkspaceRoot = (Resolve-Path "..\").Path

Write-Host "Starting Oversight installation process..." -ForegroundColor Cyan

# 1. Check Prerequisites
Write-Host "Checking prerequisites..."
if (!(Get-Command "cargo" -ErrorAction SilentlyContinue)) {
    Write-Warning "Cargo (Rust toolchain) is not installed or not in PATH."
    Write-Warning "To build from source, please install Rust from https://rustup.rs/"
    Write-Warning "If you have pre-compiled binaries, please place them in the 'target\release' folder and re-run."
    
    $Choice = Read-Host "Do you want to continue anyway assuming binaries exist? (Y/N)"
    if ($Choice -notmatch "^[Yy]") {
        exit 1
    }
} else {
    # 2. Build Release Binaries
    Write-Host "Building Oversight release binaries..."
    Set-Location $WorkspaceRoot
    $BuildArgs = "build", "--release"
    & cargo @BuildArgs
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Failed to build Oversight. Please check the compilation errors."
        exit 1
    }
}

Set-Location $WorkspaceRoot

# 3. Create Installation Directory
if (!(Test-Path -Path $InstallDir)) {
    Write-Host "Creating installation directory: $InstallDir..."
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
}

# 4. Copy Files
Write-Host "Copying binaries and configuration..."
$ServiceExe = "target\release\oversight-service.exe"
$CliExe = "target\release\oversight-cli.exe"

if (!(Test-Path -Path $ServiceExe)) {
    Write-Error "Could not find $ServiceExe. Build may have failed or binaries are missing."
    exit 1
}

Copy-Item -Path $ServiceExe -Destination $InstallDir -Force
if (Test-Path -Path $CliExe) {
    Copy-Item -Path $CliExe -Destination $InstallDir -Force
}

# Copy the config folder
$ConfigDest = Join-Path $InstallDir "config"
if (!(Test-Path -Path $ConfigDest)) {
    New-Item -ItemType Directory -Force -Path $ConfigDest | Out-Null
}
Copy-Item -Path "config\*" -Destination $ConfigDest -Recurse -Force

# 5. Register and Start Windows Service
Write-Host "Registering Windows Service..."
$ServiceExeDest = Join-Path $InstallDir "oversight-service.exe"

# Delete if it exists to allow reinstall
if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
    Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
    sc.exe delete $ServiceName | Out-Null
    Start-Sleep -Seconds 2
}

# Use sc.exe to create the service
sc.exe create $ServiceName binPath= $ServiceExeDest DisplayName= "Oversight Threat Monitor" start= auto obj= LocalSystem | Out-Null
sc.exe description $ServiceName "Hyper-paranoid read-only threat hunting and monitoring service. ZERO-TEETH: does not block or modify." | Out-Null
sc.exe failure $ServiceName reset= 86400 actions= restart/60000/restart/120000// | Out-Null

Write-Host "Starting $ServiceName..."
Start-Service -Name $ServiceName

Write-Host "Oversight installed and started successfully!" -ForegroundColor Green
Write-Host "Logs and artifacts will be generated in C:\ThreatHunt_Artifacts (configurable in $ConfigDest\baseline.toml)." -ForegroundColor Cyan
