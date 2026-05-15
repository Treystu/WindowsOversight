# WindowsOversight — Final Ship Plan

**GitHub**: `github.com/Treystu/WindowsOversight`  
**Codebase**: 31 Rust files, **4,013 LOC** + 160 LOC scripts + 109 LOC config  
**Total work**: **~580 LOC** net change across 7 phases

---

## Phase 1 — CRITICAL: Remove PII (0 code LOC, ~5 min)

Files containing your Windows SID, machine fingerprint, and forensic scan data.

### Action 1.1 — Delete 3 data files (0 LOC)
```powershell
Remove-Item overview_metrics.md, log_analysis.json, build_output.txt -Force
```

### Action 1.2 — Update `.gitignore` (+5 LOC)
**File**: `.gitignore` — append:
```gitignore
overview_metrics.md
log_analysis.json
build_output.txt
*.sqlite
*.sqlite-wal
```

---

## Phase 2 — Bug Fixes (+20 net LOC, 3 files)

### Action 2.1 — Delete dead variable in `privilege.rs:103` (−1 LOC)
```diff
 fn get_username_domain() -> (String, String) {
-    std::env::var("USERNAME").unwrap_or_else(|_| "unknown".to_string());
     let username = std::env::var("USERNAME").unwrap_or_else(|_| "unknown".to_string());
```

### Action 2.2 — Fix CSV parser in `scheduled_tasks.rs:187-190` (+14 LOC)
Replace naive `split(',')` with quote-aware parser:
```rust
fn parse_csv_line(line: &str) -> Vec<&str> {
    let mut fields = Vec::new();
    let mut start = 0;
    let mut in_quotes = false;
    let bytes = line.as_bytes();
    for i in 0..bytes.len() {
        match bytes[i] {
            b'"' => in_quotes = !in_quotes,
            b',' if !in_quotes => {
                fields.push(&line[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    fields.push(&line[start..]);
    fields
}
```

### Action 2.3 — Streaming file hash in `hashing.rs:7-13` (+7 LOC)
Replace `std::fs::read(path)` (loads entire file into RAM) with `BufReader` loop:
```rust
pub fn sha256_file(path: &Path) -> OversightResult<String> {
    let mut hasher = Sha256::new();
    let file = std::fs::File::open(path)?;
    let mut reader = std::io::BufReader::with_capacity(65536, file);
    let mut buffer = [0u8; 65536];
    loop {
        let n = std::io::Read::read(&mut reader, &mut buffer)?;
        if n == 0 { break; }
        hasher.update(&buffer[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}
```

### Action 2.4 — Remove dead `regex_lite_match` stub (−5 LOC)
- `scheduled_tasks.rs:164` — remove `|| regex_lite_match(...)` from condition
- `scheduled_tasks.rs:182-185` — delete the 4-line function

---

## Phase 3 — Safety & Code Quality (+6 LOC, 2 files)

### Action 3.1 — Add `// SAFETY:` to all 5 `unsafe` blocks (+5 LOC)

| File | Line | Comment |
|------|------|---------|
| `privilege.rs` | 39 | `// SAFETY: Read-only Win32 token query on current process handle` |
| `privilege.rs` | 61 | `// SAFETY: RegOpenKeyExW with KEY_READ on well-known system path` |
| `privilege.rs` | 125 | `// SAFETY: GetTokenInformation for integrity level, buffer pre-sized` |
| `privilege.rs` | 179 | `// SAFETY: GetTokenInformation for privileges + LookupPrivilegeNameW` |
| `cli/main.rs` | 192 | `// SAFETY: Read-only elevation check on current process token` |

### Action 3.2 — Remove unused `use std::ptr` in `cli/main.rs:184` (−1 LOC)

---

## Phase 4 — CI/CD (+55 LOC, 1 new + 1 modified)

### Action 4.1 — Create `.github/workflows/ci.yml` (+48 LOC)
```yaml
name: CI
on:
  push:
    branches: [main]
  pull_request:
    branches: [main]
env:
  CARGO_TERM_COLOR: always
  RUSTFLAGS: -Dwarnings
jobs:
  check:
    runs-on: windows-latest
    steps:
    - uses: actions/checkout@v4
    - uses: dtolnay/rust-toolchain@stable
      with:
        components: rustfmt, clippy
    - name: Format
      run: cargo fmt --all -- --check
    - name: Clippy
      run: cargo clippy --workspace --all-targets -- -D warnings
    - name: Build
      run: cargo build --workspace --release
    - name: Test
      run: cargo test --workspace
  audit:
    runs-on: ubuntu-latest
    steps:
    - uses: actions/checkout@v4
    - uses: rustsec/audit-check@v2
      with:
        token: ${{ secrets.GITHUB_TOKEN }}
```

### Action 4.2 — Update `release.yml` (+4 LOC)
- `actions/checkout@v3` → `@v4`
- `softprops/action-gh-release@v1` → `@v2`
- Add `cargo test --workspace` step before Build

---

## Phase 5 — Log Analysis Tools (+295 LOC, 2 new files + 1 move)

### Action 5.1 — Move `log_summarizer.py` to `scripts/` and modernize (+30 LOC net)

**Move**: `log_summarizer.py` → `scripts/log_summarizer.py`

**Changes to the Python script**:
1. Replace hardcoded paths with CLI arguments using `argparse`
2. Auto-detect `C:\ThreatHunt_Artifacts` as default, allow `--artifact-dir` override
3. Write output to the artifact dir instead of repo root
4. Add `--format` flag: `table` (console), `markdown`, `json`
5. Add console table output so users see results immediately without opening files

**Updated Python script header** (key changes, ~30 LOC added):
```python
#!/usr/bin/env python3
"""
Oversight Log Analyzer — Parse and summarize forensic data from the Oversight database.

Usage:
    python scripts/log_summarizer.py                           # Default artifact dir
    python scripts/log_summarizer.py --artifact-dir D:\Logs    # Custom dir
    python scripts/log_summarizer.py --format json             # JSON output
"""
import argparse
# ... existing imports ...

def get_args():
    parser = argparse.ArgumentParser(description="Oversight Log Analyzer")
    parser.add_argument("--artifact-dir", default=r"C:\ThreatHunt_Artifacts",
                        help="Path to the Oversight artifact directory")
    parser.add_argument("--format", choices=["table", "markdown", "json"],
                        default="table", help="Output format")
    return parser.parse_args()
```

### Action 5.2 — Create `scripts/Get-OversightStats.ps1` (+200 LOC) [NEW]

Native PowerShell equivalent for users without Python. Full implementation:

```powershell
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
```

### Action 5.3 — Delete root `log_summarizer.py` after move (+0 LOC)
```powershell
Move-Item log_summarizer.py scripts\log_summarizer.py -Force
```

---

## Phase 6 — Documentation (+190 LOC across 5 files)

### Action 6.1 — Rewrite `README.md` (62 → ~200 LOC, +138 net)

Full replacement with these sections:

1. **Header with badge** — CI badge from `github.com/Treystu/WindowsOversight`
2. **What is Oversight?** — Expanded elevator pitch
3. **Architecture diagram** — Mermaid graph of 8 crates
4. **What It Monitors** — Table of detection categories with MITRE technique IDs:

| Category | Examples | MITRE |
|----------|----------|-------|
| Registry persistence | Run keys, IFEO, AppInit_DLLs, Winlogon | T1547, T1546 |
| Services | Non-standard paths, new installs | T1543.003 |
| Scheduled tasks | Hidden tasks (Tarrask), LOLBin usage | T1053.005 |
| Process execution | ETW kernel events, LOLBin spawns | T1059, T1204 |
| Network connections | Baseline violations, unknown destinations | — |
| Certificates | Non-Microsoft root CAs | T1553.004 |
| PowerShell history | Mimikatz, AMSI bypass, encoded commands | T1059.001 |
| Event log analysis | Account changes, crashes, script blocks | T1136, T1529 |

5. **Quick Start** — 3 commands to get running
6. **CLI Usage** — All 4 subcommands with examples:
```
oversight-cli.exe monitor              # Real-time ETW monitoring
oversight-cli.exe scan --days 60       # Historical forensic sweep
oversight-cli.exe report --report-type daily  # Generate report
oversight-cli.exe status               # Check event database
```
7. **Analyzing Results** — How to use the log analysis scripts:
```powershell
# PowerShell (no dependencies)
.\scripts\Get-OversightStats.ps1

# Python (requires Python 3.6+)
python scripts\log_summarizer.py

# Custom artifact directory
.\scripts\Get-OversightStats.ps1 -ArtifactDir "D:\MyLogs"
```
8. **Configuration** — Baseline.toml explanation with note that profiles are examples
9. **Installation / Uninstallation** — Existing content, cleaned up
10. **Output Structure** — Directory tree of `C:\ThreatHunt_Artifacts\`
11. **License**

### Action 6.2 — Create `CHANGELOG.md` (+28 LOC) [NEW]

Standard Keep-a-Changelog format documenting v0.1.0 features.

### Action 6.3 — Create `CODE_OF_CONDUCT.md` (+70 LOC) [NEW]

Contributor Covenant v2.1.

### Action 6.4 — Update `SECURITY.md` (+4 LOC, −2 LOC)

Replace vague "email to maintainers" with:
```markdown
Instead, please [open a private security advisory](https://github.com/Treystu/WindowsOversight/security/advisories/new) on GitHub.
```

### Action 6.5 — Add workspace Cargo.toml metadata (+5 LOC)
```toml
repository = "https://github.com/Treystu/WindowsOversight"
description = "Hyper-paranoid, read-only threat hunting and monitoring system for Windows"
keywords = ["security", "windows", "etw", "threat-hunting"]
categories = ["os::windows-apis", "command-line-utilities"]
rust-version = "1.75"
```

### Action 6.6 — Add baseline.toml documentation header (+6 LOC)

Insert comment after line 5 noting profiles are examples to customize.

---

## Phase 7 — Unit Tests (+205 LOC, 6 files modified)

### Action 7.1 — Config tests in `config.rs` (+45 LOC)
- `test_load_valid_config` — parse shipped baseline.toml, assert 3 tools
- `test_find_tool_for_process` — case-insensitive process lookup
- `test_find_tool_missing` — unknown process returns None
- `test_artifact_dir_default` — verify default path

### Action 7.2 — Certificate tests in `certificates.rs` (+20 LOC)
- `test_known_microsoft_cert_matches` — Microsoft, DigiCert, Let's Encrypt
- `test_unknown_cert_not_matched` — random issuer rejected
- `test_case_insensitive` — "MICROSOFT" and "microsoft" both match

### Action 7.3 — Persistence risk tests in `persistence.rs` (+25 LOC)
- `test_assess_run_key_risk_temp` — `\temp\` → High
- `test_assess_run_key_risk_program_files` — standard path → Low
- `test_assess_run_key_risk_lolbin` — `powershell` → High
- `test_assess_run_key_risk_nonstandard` — unknown path → Medium

### Action 7.4 — Expand baseline tests in `engine.rs` (+40 LOC)
- `test_child_process_wildcard` — `*` allows all
- `test_network_wildcard_domain` — `*.ollama.ai` matches subdomain
- `test_network_violation` — foreign domain triggers alert
- `test_forbidden_file_violation` — SAM path flagged
- `test_port_binding_violation` — unauthorized port
- `test_system_process_recognition` — svchost.exe

### Action 7.5 — Core type tests in `types.rs` (+30 LOC)
- `test_security_event_builder` — chain all builder methods
- `test_severity_display` — Display trait output
- `test_severity_ordering` — Info < Low < Medium < High < Critical

### Action 7.6 — Hashing + CSV tests (+25 LOC)
- `test_sha256_known_value` — hash of `b"hello"` matches
- `test_sha256_empty` — empty input hash
- `test_parse_csv_quoted` — `"a,b",c` → 2 fields
- `test_assess_task_risk_encoded` — `-encodedcommand` → High

### Action 7.7 — Fix `.gitignore` invalid absolute path (+1 LOC, −1 LOC)
```diff
-C:/ThreatHunt_Artifacts/
+ThreatHunt_Artifacts/
```

---

## Execution Summary

| Phase | Description | New Files | Modified Files | Net LOC |
|-------|-------------|-----------|----------------|---------|
| 1 | Remove PII | 0 | 1 | +5 |
| 2 | Bug fixes | 0 | 3 | +15 |
| 3 | Safety & quality | 0 | 2 | +4 |
| 4 | CI/CD | 1 | 1 | +52 |
| 5 | Log analysis tools | 1 (+1 moved) | 1 | +230 |
| 6 | Documentation | 2 | 3 | +179 |
| 7 | Unit tests + polish | 0 | 7 | +206 |
| | **TOTAL** | **4 new** | **18 modified** | **+691** |

Plus 3 PII files **deleted** (~4,500 lines of personal data removed).

---

## Verification Checklist

```powershell
# After all changes, from workspace root:
cargo fmt --all -- --check               # Formatting clean
cargo clippy --workspace -- -D warnings  # Zero warnings
cargo test --workspace                   # All 20+ tests pass
cargo build --release --workspace        # Release build succeeds

# Verify no PII leaked:
git diff --cached --name-only | Select-String "overview_metrics|log_analysis|build_output"
# Should return nothing

# Verify scripts work:
.\scripts\Get-OversightStats.ps1 -Format Table
python scripts\log_summarizer.py --help
```
