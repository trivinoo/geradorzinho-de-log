# 🛡️ SplunkHunter-Triage: Reference & Command Guide

This reference guide serves as a central knowledge repository for every command and search query used in our Splunk and Python threat-hunting workspace. 

*Aligned with Change Management principles of strategic knowledge retention and dissemination.*

---

## 💻 PowerShell Commands

Use these commands in your Windows PowerShell terminal to navigate your workspace and run your security automation scripts:

| Purpose | PowerShell Command |
| :--- | :--- |
| **Navigate to Workspace** | `cd "C:\Users\trivi\.gemini\antigravity\scratch\splunk_hunter_triage\"` |
| **Run Log Parser (Phase 1)** | `& "C:\Program Files\Splunk\bin\splunk.exe" cmd python log_parser.py` |
| **Run Log Generator (Inflation)** | `& "C:\Program Files\Splunk\bin\splunk.exe" cmd python log_generator.py` |
| **Run Threat Intel Enricher** | `& "C:\Program Files\Splunk\bin\splunk.exe" cmd python threat_intel_enricher.py` |

---

## 🔍 Splunk Search Queries

Use these SPL (Search Processing Language) queries inside your local Splunk Enterprise Search bar to investigate the logs:

| Purpose | SPL Query |
| :--- | :--- |
| **Search All Ingested Logs** | `index=main sourcetype=_json` |
| **Find Failed Login Attempts** | `index=main sourcetype=_json status_code=401` |
| **Identify Failed Logins by IP** | `index=main sourcetype=_json status_code=401 \| stats count by src_ip, user` |
| **List Services with Server Errors** | `index=main sourcetype=_json status_code>=500 \| table timestamp, service, message, status_code` |
| **Identify High Latency (>1s) Requests**| `index=main sourcetype=_json response_ms>1000 \| table timestamp, request_id, service, response_ms` |

---

## 📂 Active Workspace Files

These are the files currently active in your `splunk_hunter_triage` directory:

1.  **`sample_logs.json`**: The core log file containing structured security events.
2.  **`log_parser.py`**: Reads local JSON logs, filters security warnings, and outputs a console report.
3.  **`log_generator.py`**: Randomly generates new events and appends them to your logs.
4.  **`threat_intel_enricher.py`**: Performs live geo-IP lookups and evaluates IP threat scores.

---

## 📡 Splunk Directory Monitor Settings

To have Splunk watch your directory and ingest logs automatically:
*   **Path**: `C:\Users\trivi\.gemini\antigravity\scratch\splunk_hunter_triage\sample_logs.json`
*   **Mode**: Continuously Monitor
*   **Source Type**: `_json`
*   **Index**: `main`
