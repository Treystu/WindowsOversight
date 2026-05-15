#!/usr/bin/env python3
"""
Oversight Log Analyzer — Parse and summarize forensic data from the Oversight database.

Usage:
    python scripts/log_summarizer.py                           # Default artifact dir
    python scripts/log_summarizer.py --artifact-dir D:\Logs    # Custom dir
    python scripts/log_summarizer.py --format json             # JSON output
"""
import os
import re
import sqlite3
import json
import argparse
from datetime import datetime
from collections import defaultdict

def get_args():
    parser = argparse.ArgumentParser(description="Oversight Log Analyzer")
    parser.add_argument("--artifact-dir", default=r"C:\ThreatHunt_Artifacts",
                        help="Path to the Oversight artifact directory")
    parser.add_argument("--format", choices=["table", "markdown", "json"],
                        default="table", help="Output format")
    return parser.parse_args()

def parse_service_logs(logs_dir):
    observations = defaultdict(lambda: {
        "count": 0,
        "first": None,
        "last": None,
        "level": "INFO",
        "source": "service_log"
    })
    
    if not os.path.exists(logs_dir):
        return observations

    log_pattern = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+Z)\s+(\w+)\s+([\w:]+):\s+(.+)$")
    
    for file_name in sorted(os.listdir(logs_dir)):
        if not file_name.startswith("oversight-service.log"):
            continue
        
        file_path = os.path.join(logs_dir, file_name)
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    
                    match = log_pattern.match(line)
                    if match:
                        timestamp, level, module, msg = match.groups()
                        clean_msg = msg
                        if "Failed to load config: Configuration error: Failed to read config" in msg:
                            clean_msg = "Failed to load config: Configuration error: Failed to read config <PATH>: The system cannot find the file specified."
                        
                        key = f"{level} | {module} | {clean_msg}"
                        obs = observations[key]
                        obs["count"] += 1
                        if not obs["first"] or timestamp < obs["first"]:
                            obs["first"] = timestamp
                        if not obs["last"] or timestamp > obs["last"]:
                            obs["last"] = timestamp
                        obs["level"] = level
                        obs["msg"] = clean_msg
                        obs["module"] = module
        except Exception:
            pass
    return observations

def parse_db_events(db_path):
    observations = defaultdict(lambda: {
        "count": 0,
        "first": None,
        "last": None,
        "severity": "UNKNOWN",
        "category": "UNKNOWN",
        "mitre_id": "",
        "source": "db_events",
        "examples": set()
    })
    
    if not os.path.exists(db_path):
        return observations

    try:
        conn = sqlite3.connect(db_path)
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT timestamp, severity, category, mitre_id, title, detail 
            FROM events
            ORDER BY timestamp ASC
        """)
        
        for row in cursor.fetchall():
            ts, sev, cat, mitre, title, detail = row
            key = f"{cat} | {title}"
            obs = observations[key]
            obs["count"] += 1
            if not obs["first"] or ts < obs["first"]:
                obs["first"] = ts
            if not obs["last"] or ts > obs["last"]:
                obs["last"] = ts
            obs["severity"] = sev
            obs["category"] = cat
            obs["mitre_id"] = mitre
            obs["title"] = title
            
            short_detail = detail.split('\n')[0][:100]
            obs["examples"].add(short_detail)
            
        conn.close()
    except Exception as e:
        print(f"Warning: Error querying DB: {e}")
        
    return observations

def print_table(svc_obs, db_obs):
    print("\n" + "=" * 60)
    print("              OVERSIGHT — SECURITY EVENT SUMMARY")
    print("=" * 60 + "\n")
    
    db_sev_counts = defaultdict(int)
    for v in db_obs.values():
        db_sev_counts[v["severity"]] += v["count"]
        
    print("  Database Events by Severity:")
    print("  " + "-" * 40)
    severities = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    total_events = 0
    for sev in severities:
        cnt = db_sev_counts.get(sev, 0)
        print(f"    {sev:<12} {cnt:8,}")
        total_events += cnt
    
    for sev, cnt in db_sev_counts.items():
        if sev not in severities:
            print(f"    {sev:<12} {cnt:8,}")
            total_events += cnt
            
    print(f"    TOTAL        {total_events:8,}\n")
    
    db_cat_counts = defaultdict(int)
    for v in db_obs.values():
        db_cat_counts[v["category"]] += v["count"]
        
    if db_cat_counts:
        print("  Events by Category:")
        print("  " + "-" * 40)
        for cat, cnt in sorted(db_cat_counts.items(), key=lambda x: x[1], reverse=True):
            print(f"    {cat:<30} {cnt:8,}")
        print()
        
    total_svc = sum(v["count"] for v in svc_obs.values())
    if total_svc > 0:
        svc_levels = defaultdict(int)
        for v in svc_obs.values():
            svc_levels[v["level"]] += v["count"]
        print(f"  Service Log Summary ({total_svc:,} entries):")
        print("  " + "-" * 40)
        for level, cnt in sorted(svc_levels.items(), key=lambda x: x[1], reverse=True):
            print(f"    {level:<12} {cnt:8,}")
        print()
        
    if total_events == 0 and total_svc == 0:
        print("  No data found. Run scans or start the monitor service first.\n")

def main():
    args = get_args()
    logs_dir = os.path.join(args.artifact_dir, "logs")
    db_path = os.path.join(args.artifact_dir, "oversight.db")
    
    print(f"Analyzing Oversight data in: {args.artifact_dir}")
    
    svc_obs = parse_service_logs(logs_dir)
    db_obs = parse_db_events(db_path)
    
    for key in db_obs:
        db_obs[key]["examples"] = list(db_obs[key]["examples"])[:3]
        
    if args.format == "table":
        print_table(svc_obs, db_obs)
        return
        
    if args.format == "json":
        output = {
            "service_logs": svc_obs,
            "db_events": db_obs
        }
        out_path = os.path.join(args.artifact_dir, "log_analysis.json")
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(output, f, indent=2)
        print(f"JSON report written to: {out_path}")
        return

    if args.format == "markdown":
        total_svc_entries = sum(v["count"] for v in svc_obs.values())
        total_db_entries = sum(v["count"] for v in db_obs.values())
        
        all_timestamps = []
        for v in svc_obs.values():
            if v["first"]: all_timestamps.append(v["first"])
            if v["last"]: all_timestamps.append(v["last"])
        for v in db_obs.values():
            if v["first"]: all_timestamps.append(v["first"])
            if v["last"]: all_timestamps.append(v["last"])
            
        overall_start = min(all_timestamps) if all_timestamps else "N/A"
        overall_end = max(all_timestamps) if all_timestamps else "N/A"
        
        db_cat_counts = defaultdict(int)
        db_sev_counts = defaultdict(int)
        for v in db_obs.values():
            db_cat_counts[v["category"]] += v["count"]
            db_sev_counts[v["severity"]] += v["count"]
            
        out_path = os.path.join(args.artifact_dir, "overview_metrics.md")
        with open(out_path, "w", encoding="utf-8") as f:
            f.write("# Complete Log Overview & Forensic Timeline Metrics\n\n")
            f.write(f"**Analysis Time:** {datetime.now().isoformat()}\n")
            f.write(f"**Total Time Range Evaluated:** {overall_start} TO {overall_end}\n\n")
            
            f.write("## 📊 Global Summary Metrics\n")
            f.write("| Metric | Count |\n")
            f.write("| :--- | :--- |\n")
            f.write(f"| **Total Events (Database + Service)** | {total_svc_entries + total_db_entries:,} |\n")
            f.write(f"| **Total Forensic Database Events** | {total_db_entries:,} |\n")
            f.write(f"| **Total Service Operational Entries** | {total_svc_entries:,} |\n")
            f.write(f"| **Distinct Forensic Observation Categories** | {len(db_obs):,} |\n")
            f.write(f"| **Distinct Operational Log Signatures** | {len(svc_obs):,} |\n\n")
            
            f.write("### 🛡️ Forensic Events by Severity\n")
            f.write("| Severity | Event Count |\n")
            f.write("| :--- | :--- |\n")
            for sev, cnt in sorted(db_sev_counts.items(), key=lambda x: x[1], reverse=True):
                f.write(f"| {sev} | {cnt:,} |\n")
            f.write("\n")
            
            f.write("### 📂 Forensic Events by Category\n")
            f.write("| Category | Event Count |\n")
            f.write("| :--- | :--- |\n")
            for cat, cnt in sorted(db_cat_counts.items(), key=lambda x: x[1], reverse=True):
                f.write(f"| {cat} | {cnt:,} |\n")
            f.write("\n")

            f.write("## 📋 Detailed Forensic Observations (Database)\n")
            f.write("| Category / Observation Title | MITRE | Sev | Count | First Occurred | Last Occurred |\n")
            f.write("| :--- | :--- | :--- | :--- | :--- | :--- |\n")
            
            sorted_db = sorted(db_obs.values(), key=lambda x: (x["severity"], -x["count"]))
            for item in sorted_db:
                f.write(f"| **{item['category']}**<br>{item['title']} | `{item['mitre_id'] or '-'}` | {item['severity']} | **{item['count']}** | `{item['first'][:23]}` | `{item['last'][:23]}` |\n")
            
            f.write("\n## ⚙️ Operational & Diagnostic Logs (Service Logs)\n")
            f.write("| Level | Module | Log Message Signature | Count | First Occurred | Last Occurred |\n")
            f.write("| :--- | :--- | :--- | :--- | :--- | :--- |\n")
            
            sorted_svc = sorted(svc_obs.values(), key=lambda x: (-x["count"]))
            for item in sorted_svc:
                f.write(f"| {item['level']} | `{item['module']}` | {item['msg']} | **{item['count']}** | `{item['first'][:23]}` | `{item['last'][:23]}` |\n")
                
        print(f"Markdown report written to: {out_path}")

if __name__ == "__main__":
    main()
