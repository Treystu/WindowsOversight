#Requires -Version 5.1
<#
.SYNOPSIS
    Oversight Log Analyzer — Summarize forensic findings from the Oversight database.

.DESCRIPTION
    Queries the Oversight SQLite database and service logs to generate a
    human-readable summary of all security events, grouped by severity
    and category. No external dependencies required.

.PARAMETER ArtifactDir
    Path to the Oversight artifact directory. Default: C:\ThreatHunt_Artifacts

.PARAMETER Format
    Output format: Table (console), Markdown (file), or Both. Default: Table

.EXAMPLE
    .\scripts\Get-OversightStats.ps1
    .\scripts\Get-OversightStats.ps1 -ArtifactDir "D:\CustomPath"
    .\scripts\Get-OversightStats.ps1 -Format Markdown
#>
param(
    [string]$ArtifactDir = "C:\ThreatHunt_Artifacts",
    [ValidateSet("Table", "Markdown", "Both")]
    [string]$Format = "Table"
)

$ErrorActionPreference = "Continue"
$DbPath = Join-Path $ArtifactDir "oversight.db"
$LogDir = Join-Path $ArtifactDir "logs"

# --- Database Query (uses System.Data.SQLite if available, falls back to sqlite3.exe) ---
function Get-DbStats {
    param([string]$Database)
    if (!(Test-Path $Database)) {
        Write-Warning "Database not found: $Database"
        return $null
    }

    # Try sqlite3.exe first (ships with many dev environments)
    $sqlite = Get-Command sqlite3 -ErrorAction SilentlyContinue
    if (!$sqlite) {
        # Fallback: check common paths
        $candidates = @(
            "$env:ProgramFiles\SQLite\sqlite3.exe",
            "$env:LOCALAPPDATA\Programs\sqlite\sqlite3.exe"
        )
        foreach ($c in $candidates) {
            if (Test-Path $c) { $sqlite = Get-Item $c; break }
        }
    }

    if (!$sqlite) {
        Write-Warning "sqlite3.exe not found. Install SQLite CLI tools or use the Python analyzer."
        Write-Warning "Download: https://www.sqlite.org/download.html (sqlite-tools)"
        return $null
    }

    $queries = @{
        Total    = "SELECT COUNT(*) FROM events;"
        Critical = "SELECT COUNT(*) FROM events WHERE severity='CRITICAL';"
        High     = "SELECT COUNT(*) FROM events WHERE severity='HIGH';"
        Medium   = "SELECT COUNT(*) FROM events WHERE severity='MEDIUM';"
        Low      = "SELECT COUNT(*) FROM events WHERE severity='LOW';"
        Info     = "SELECT COUNT(*) FROM events WHERE severity='INFO';"
        Categories = "SELECT category, COUNT(*) as cnt FROM events GROUP BY category ORDER BY cnt DESC;"
        Recent   = "SELECT severity, category, title FROM events ORDER BY timestamp DESC LIMIT 10;"
    }

    $stats = @{}
    foreach ($key in @("Total","Critical","High","Medium","Low","Info")) {
        $result = & $sqlite.Source $Database $queries[$key] 2>$null
        $stats[$key] = [int]($result -replace '\s','')
    }
    $stats["CategoryBreakdown"] = & $sqlite.Source -separator "|" $Database $queries.Categories 2>$null
    $stats["RecentEvents"] = & $sqlite.Source -separator "|" $Database $queries.Recent 2>$null
    return $stats
}

# --- Service Log Parsing ---
function Get-LogStats {
    param([string]$LogDirectory)
    if (!(Test-Path $LogDirectory)) {
        Write-Warning "Log directory not found: $LogDirectory"
        return $null
    }

    $logFiles = Get-ChildItem -Path $LogDirectory -Filter "oversight-service.log*"
    $errorCount = 0; $warnCount = 0; $infoCount = 0; $totalLines = 0

    foreach ($file in $logFiles) {
        $lines = Get-Content $file.FullName -ErrorAction SilentlyContinue
        $totalLines += $lines.Count
        foreach ($line in $lines) {
            if ($line -match '^\S+\s+ERROR') { $errorCount++ }
            elseif ($line -match '^\S+\s+WARN') { $warnCount++ }
            elseif ($line -match '^\S+\s+INFO') { $infoCount++ }
        }
    }

    return @{
        Files = $logFiles.Count
        TotalLines = $totalLines
        Errors = $errorCount
        Warnings = $warnCount
        Info = $infoCount
    }
}

# --- Display ---
function Show-TableOutput {
    param($DbStats, $LogStats)

    Write-Host ""
    Write-Host "╔══════════════════════════════════════════════════════════╗" -ForegroundColor Cyan
    Write-Host "║        OVERSIGHT — Security Event Summary               ║" -ForegroundColor Cyan
    Write-Host "╚══════════════════════════════════════════════════════════╝" -ForegroundColor Cyan
    Write-Host ""

    if ($DbStats) {
        Write-Host "  Database Events" -ForegroundColor White
        Write-Host "  ──────────────────────────────────────" -ForegroundColor DarkGray
        $sevColors = @{ Critical="Red"; High="DarkYellow"; Medium="Yellow"; Low="Cyan"; Info="Gray" }
        foreach ($sev in @("Critical","High","Medium","Low","Info")) {
            $color = $sevColors[$sev]
            Write-Host ("    {0,-12} {1,8}" -f "  $sev", $DbStats[$sev]) -ForegroundColor $color
        }
        Write-Host ("    {0,-12} {1,8}" -f "  TOTAL", $DbStats["Total"]) -ForegroundColor White
        Write-Host ""

        if ($DbStats["CategoryBreakdown"]) {
            Write-Host "  Events by Category" -ForegroundColor White
            Write-Host "  ──────────────────────────────────────" -ForegroundColor DarkGray
            foreach ($row in $DbStats["CategoryBreakdown"]) {
                $parts = $row -split '\|'
                if ($parts.Count -ge 2) {
                    Write-Host ("    {0,-30} {1,8}" -f $parts[0], $parts[1]) -ForegroundColor Gray
                }
            }
            Write-Host ""
        }

        if ($DbStats["RecentEvents"]) {
            Write-Host "  10 Most Recent Events" -ForegroundColor White
            Write-Host "  ──────────────────────────────────────" -ForegroundColor DarkGray
            foreach ($row in $DbStats["RecentEvents"]) {
                $parts = $row -split '\|'
                if ($parts.Count -ge 3) {
                    $color = switch ($parts[0]) { "CRITICAL" {"Red"} "HIGH" {"DarkYellow"} default {"Gray"} }
                    Write-Host ("    [{0,-8}] {1}" -f $parts[0], $parts[2]) -ForegroundColor $color
                }
            }
            Write-Host ""
        }
    }

    if ($LogStats) {
        Write-Host "  Service Logs ($($LogStats.Files) files, $($LogStats.TotalLines) lines)" -ForegroundColor White
        Write-Host "  ──────────────────────────────────────" -ForegroundColor DarkGray
        Write-Host ("    Errors:   {0}" -f $LogStats.Errors) -ForegroundColor Red
        Write-Host ("    Warnings: {0}" -f $LogStats.Warnings) -ForegroundColor Yellow
        Write-Host ("    Info:     {0}" -f $LogStats.Info) -ForegroundColor Gray
        Write-Host ""
    }

    if (!$DbStats -and !$LogStats) {
        Write-Host "  No data found in $ArtifactDir" -ForegroundColor Yellow
        Write-Host "  Run 'oversight-cli.exe scan' or start the monitor service first." -ForegroundColor Yellow
    }
}

# --- Main ---
Write-Host "Analyzing Oversight data in: $ArtifactDir" -ForegroundColor DarkGray
$dbStats = Get-DbStats -Database $DbPath
$logStats = Get-LogStats -LogDirectory $LogDir

if ($Format -eq "Table" -or $Format -eq "Both") {
    Show-TableOutput -DbStats $dbStats -LogStats $logStats
}

if ($Format -eq "Markdown" -or $Format -eq "Both") {
    $mdPath = Join-Path $ArtifactDir "oversight_summary.md"
    # Generate markdown file (abbreviated — uses same data)
    $md = "# Oversight Summary`n`nGenerated: $(Get-Date -Format o)`n`n"
    $md += "## Event Counts`n`n| Severity | Count |`n|----------|-------|`n"
    foreach ($sev in @("Critical","High","Medium","Low","Info")) {
        $md += "| $sev | $($dbStats[$sev]) |`n"
    }
    $md += "| **Total** | **$($dbStats['Total'])** |`n"
    Set-Content -Path $mdPath -Value $md -Encoding UTF8
    Write-Host "Markdown report written to: $mdPath" -ForegroundColor Green
}
