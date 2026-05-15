# WindowsOversight

[![CI](https://github.com/Treystu/WindowsOversight/actions/workflows/ci.yml/badge.svg)](https://github.com/Treystu/WindowsOversight/actions/workflows/ci.yml)

## What is Oversight?

Oversight is a hyper-paranoid, read-only threat hunting and monitoring service for Windows. Built entirely in Rust for maximum efficiency and absolute safety, it leverages Event Tracing for Windows (ETW) and deep forensic scanning to provide unmatched visibility into kernel-level actions without resorting to invasive user-mode hooks or brittle API interceptions.

Oversight strictly adheres to a **ZERO-TEETH POLICY**. It is a pure observer. It does not block execution, terminate processes, delete registry keys, or quarantine files. By avoiding modifications to the OS state, Oversight is completely safe to deploy in high-availability production environments where false positives from traditional Endpoint Detection and Response (EDR) systems could cause costly downtime. Instead, it correlates anomalous events and flags them for human investigation.

## Architecture

Oversight utilizes a highly modular workspace structure comprising 8 dedicated crates:

```mermaid
graph TD
    A[oversight-cli] --> C[oversight-core]
    B[oversight-service] --> C
    B --> M[oversight-monitor]
    A --> M
    M --> C
    M --> O[oversight-baseline]
    A --> F[oversight-forensics]
    A --> R[oversight-recon]
    F --> C
    R --> C
    A --> P[oversight-report]
    P --> C
```

- **`oversight-core`**: Shared definitions, standard types, utility helpers, and hashing.
- **`oversight-baseline`**: Core configuration parsing and rule validation logic.
- **`oversight-monitor`**: Real-time engine consuming kernel events via low-level ETW sessions.
- **`oversight-recon`**: Environment reconnaissance engine capturing system state.
- **`oversight-forensics`**: Active sweep tool digging through Registry, XML tasks, and cert stores.
- **`oversight-report`**: SQLite back-end logic and markdown generation.
- **`oversight-service`**: Windows native service wrapper enabling permanent, background execution.
- **`oversight-cli`**: Unified user front-end providing an interactive operations console.

## What It Monitors

Oversight cross-references all detected activity against a known-good system baseline and catalogs suspicious observations by mapping them to MITRE ATT&CK techniques:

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

## Quick Start

Get Oversight up and running with just 3 commands (run from an elevated PowerShell prompt):

```powershell
# 1. Clone the repository
git clone https://github.com/Treystu/WindowsOversight.git

# 2. Navigate and run the automated install script
cd WindowsOversight
.\scripts\install.ps1
```

## CLI Usage

The unified `oversight-cli.exe` provides interactive commands for ad-hoc execution:

```powershell
# Start real-time ETW kernel monitoring (requires admin)
oversight-cli.exe monitor

# Run historical forensic sweep of the last 60 days
oversight-cli.exe scan --days 60

# Generate a concise daily briefing from accumulated logs
oversight-cli.exe report --report-type daily

# View current tracking metrics and event counts
oversight-cli.exe status
```

## Analyzing Results

Review data via console-friendly summaries or exportable reports using our included tools:

```powershell
# 1. Native PowerShell (zero external dependencies)
.\scripts\Get-OversightStats.ps1 -Format Table

# 2. Modern Python Script (requires Python 3.6+)
python scripts\log_summarizer.py --format table

# 3. Point to an alternate artifact directory
.\scripts\Get-OversightStats.ps1 -ArtifactDir "D:\MyLogs" -Format Markdown
```

## Configuration

Operational boundaries are dictated by `config/baseline.toml`. This configuration determines what is categorized as regular operations versus anomalies. 

> **Note**: The included rules and profiles are provided as highly robust *examples*. It is highly recommended that you review and customize these parameters to align with your organizational workflows before relying on them for critical alerts.

## Installation & Uninstallation

### Installation

1. **Method 1: Setup Script** (Recommended)
   Execute `.\scripts\install.ps1` from an elevated PowerShell console. The script compiles all workspace crates, provisions binaries to `C:\Program Files\Oversight`, installs configuration assets, and sets up the background `OversightMonitor` service.
2. **Method 2: Manual Execution**
   Run `cargo build --release`. Then register the service manually by running `target\release\oversight-service.exe install`.

### Clean Uninstallation

To fully remove the footprint and stop running ETW kernel traces:
Run `.\scripts\uninstall.ps1` in an elevated prompt. The script completely tears down the service, cleans system resources, deletes deployed application binaries, and asks if you wish to purge stored artifact logs.

## Output Structure

Oversight writes results into a centralized, localized workspace:

```text
C:\ThreatHunt_Artifacts\
├── logs\
│   └── oversight-service.log  # Service runtime logging
├── oversight.db               # Structured event telemetry (SQLite)
└── reports\                   # Daily and historical markdown briefings
```

## License

This project is licensed under the [Unlicense](LICENSE) - see the LICENSE file for details.
