# SentinelAI Operational Workflow & Lifecycle Guide

## 1. End-to-End Threat Detection Lifecycle

```
[ Incoming Email / URL / DNS Event ]
                 |
                 v
     [ 1. Ingestion Layer ]
     - Gmail API Polling
     - Chrome ActiveTab Hook
     - Manual Dashboard Submission
     - Batch Bash Pipeline
                 |
                 v
     [ 2. Extraction & Parsing ]
     - MIME / RFC 822 Dissection
     - Embedded URL Harvesting
     - Header Key/Value Separation
                 |
                 v
     [ 3. Multi-Engine Security Auditing ]
     +-------------------+-------------------+-------------------+
     |                   |                   |                   |
     v                   v                   v                   v
[ ML Classifier ]   [ URL Inspector ]   [ Header Auditor ]   [ Website Analyzer ]
- TF-IDF N-grams    - Length / IP       - SPF / DKIM / DMARC - Typosquatting
- Phish / Spam / Ham- Keywords / TLD    - From vs Reply-To   - Deceptive Forms
     |                   |                   |                   |
     +-------------------+-------------------+-------------------+
                 |
                 v
     [ 4. Central Risk Scorer ]
     - Dynamic Normalized Weights
     - Explainable Reasoning Output
     - Composite Score: 0 - 100
                 |
                 v
     [ 5. Decision & Persistence ]
     - Score >= 60: High Risk (Create Alert)
     - Score 30-59: Suspicious (Flag for Review)
     - Score 0-29:  Low Risk (Clean)
     - Persist to SQLite Database
                 |
                 v
     [ 6. Presentation & Enforcement ]
     - React Cybersecurity Dashboard (Live Stats & Charts)
     - Chrome Extension Badge Warning / Slide-in Banner
     - Bash Log Stream Alerting
```

---

## 2. Linux Shell Automation Scripts

The `automation/` directory provides operational shell scripts designed for Linux/macOS environments:

| Script | Purpose | Execution Example |
| :--- | :--- | :--- |
| `setup.sh` | Environment checks, virtualenv, dependencies, DB tables | `bash automation/setup.sh` |
| `start.sh` | Launches backend (8000) & frontend (5173), verifies health | `bash automation/start.sh` |
| `stop.sh` | Cleanly stops all background services using saved PIDs | `bash automation/stop.sh` |
| `phish_scan.sh` | CLI URL evaluator with color-coded terminal alerts | `bash automation/phish_scan.sh https://example.com` |
| `preprocess_batch.sh`| Processes a directory of `.eml`/`.txt` files | `bash automation/preprocess_batch.sh ./tests/samples` |
| `monitor_logs.sh` | Real-time tailing with threat highlighting | `bash automation/monitor_logs.sh ./logs/sentinel.log` |
| `renew_gmail_watch.sh`| Cron-compatible OAuth token validator | `bash automation/renew_gmail_watch.sh` |

---

## 3. Maintenance and Data Retention

- **Database Vacuuming**:
  SQLite files can be defragmented using:
  ```bash
  sqlite3 database/sentinel.db "VACUUM;"
  ```
- **Log Rotation**:
  Log files in `logs/` can be trimmed via logrotate or standard shell utilities.
