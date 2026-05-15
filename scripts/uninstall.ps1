#Requires -RunAsAdministrator
<#
.SYNOPSIS
Uninstalls the Oversight Threat Monitor from the system.

.DESCRIPTION
This script stops and removes the OversightMonitor Windows service, stops any orphaned ETW trace sessions,
removes the installation files from Program Files, and optionally deletes all generated logs and artifacts.
#>

$ErrorActionPreference = "Stop"

$ServiceName = "OversightMonitor"
$InstallDir = "C:\Program Files\Oversight"
$ArtifactDir = "C:\ThreatHunt_Artifacts"

Write-Host "Starting Oversight uninstallation process..." -ForegroundColor Cyan

# 1. Stop and Delete Windows Service
if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
    Write-Host "Stopping service $ServiceName..."
    Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2

    Write-Host "Removing service $ServiceName..."
    sc.exe delete $ServiceName | Out-Null
    Write-Host "Service $ServiceName removed successfully." -ForegroundColor Green
} else {
    Write-Host "Service $ServiceName is not installed. Skipping..." -ForegroundColor Yellow
}

# 2. Stop ETW Trace Sessions
$TraceSessions = @("OversightProcessTrace", "OversightNetworkTrace")
foreach ($Session in $TraceSessions) {
    # Check if the session exists
    $Status = logman query $Session -ets 2>&1
    if ($Status -match "Name:") {
        Write-Host "Stopping orphaned ETW session: $Session..."
        logman stop $Session -ets | Out-Null
        Write-Host "ETW session $Session stopped." -ForegroundColor Green
    }
}

# 3. Remove Installation Directory
if (Test-Path -Path $InstallDir) {
    Write-Host "Removing installation directory: $InstallDir..."
    Remove-Item -Path $InstallDir -Recurse -Force
    Write-Host "Installation directory removed." -ForegroundColor Green
} else {
    Write-Host "Installation directory not found: $InstallDir. Skipping..." -ForegroundColor Yellow
}

# 4. Optional: Remove Artifacts / Logs
if (Test-Path -Path $ArtifactDir) {
    $Choice = Read-Host "Do you want to delete all Oversight logs and artifacts in $ArtifactDir? (Y/N)"
    if ($Choice -match "^[Yy]") {
        Write-Host "Removing artifact directory: $ArtifactDir..."
        Remove-Item -Path $ArtifactDir -Recurse -Force
        Write-Host "Artifacts removed." -ForegroundColor Green
    } else {
        Write-Host "Retaining artifacts in $ArtifactDir." -ForegroundColor Cyan
    }
}

Write-Host "Oversight uninstallation completed successfully." -ForegroundColor Green
