# SentinelAI – Intelligent Email, URL and Web Threat Detection System

[![Python Version](https://img.shields.io/badge/python-3.9%20%7C%203.13-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.110+-009688.svg)](https://fastapi.tiangolo.com/)
[![React](https://img.shields.io/badge/React-18.2-61dafb.svg)](https://react.dev/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Tests Passing](https://img.shields.io/badge/tests-37%20passed-success.svg)](tests/)

SentinelAI is a defensive cybersecurity intelligence platform designed to detect email phishing, spam, malicious URLs, email spoofing, deceptive websites, network traffic anomalies, and configuration vulnerabilities. Built for academic research in **Linux & Shell Programming**, **Computer Networks**, **Cybersecurity**, and **Applied Machine Learning**.

---

## Architecture Overview

```
┌─────────────────────────────────────────────────────────────┐
│                       PRESENTATION                          │
│   ┌───────────────────────────┐    ┌────────────────────┐   │
│   │   React 18 + Vite (SPA)   │    │  Chrome Extension  │   │
│   │   - Dark Theme Dashboard  │    │  (Manifest V3)     │   │
│   │   - Recharts Visuals      │    │  - Threat Badges   │   │
│   └─────────────┬─────────────┘    └─────────┬──────────┘   │
└─────────────────┼────────────────────────────┼──────────────┘
                  │                            │
                  ▼                            ▼
┌─────────────────────────────────────────────────────────────┐
│                    FASTAPI REST BACKEND                     │
│  - Async Lifespan & Routing     - Pydantic v2 Validation    │
│  - SQLite / PostgreSQL Engine   - Structured JSON Logging   │
└──────────────────────────────┬──────────────────────────────┘
                               │
       ┌───────────────┬───────┴───────┬───────────────┐
       ▼               ▼               ▼               ▼
┌──────────────┐┌──────────────┐┌──────────────┐┌──────────────┐
│ Email Parser ││ URL Analyzer ││  ML Engine   ││ Header Audit │
│ - MIME RFC822││ - Lexical    ││ - TF-IDF     ││ - SPF/DKIM   │
│ - Attachments││ - Homoglyphs ││ - LogReg/RF  ││ - Return-Path│
└──────┬───────┘└──────┬───────┘└──────┬───────┘└──────┬───────┘
       │               │               │               │
       └───────────────┴───────┬───────┴───────────────┘
                               ▼
┌─────────────────────────────────────────────────────────────┐
│               CENTRAL RISK SCORING ENGINE                   │
│  - Dynamic Normalized Weights (0 - 100 Scale)               │
│  - Explainable Indicators (Completed vs Missing Checks)     │
└──────────────────────────────┬──────────────────────────────┘
                               ▼
┌─────────────────────────────────────────────────────────────┐
│                     PERSISTENCE LAYER                       │
│  SQLite ORM: emails, headers, url_scans, alerts, history    │
└─────────────────────────────────────────────────────────────┘
```

---

## Core Detection Capabilities

1. **Email Phishing Detection**: Multi-engine analysis classifying messages via TF-IDF n-grams and machine learning.
2. **Spam Email Filtering**: Identifies bulk commercial solicitation, sweepstakes scams, and spam language.
3. **Malicious URL Detection**: Extracts features including IP domains, URL shorteners, excessive depth, and suspicious keywords.
4. **Email Spoofing & Header Analysis**: Validates SPF records, DKIM digital signatures, DMARC alignment, and flags `From:` vs `Reply-To:` mismatches.
5. **Website Impersonation & Typosquatting**: Detects homoglyph substitution (`0` for `o`, `1` for `l`, `rn` for `m`) and brand mimicry.
6. **Credential Harvesting Protection**: Detects deceptive login forms submitting credentials to external domains.
7. **Passive Network Traffic Auditing**: Inspects packet captures (`tcpdump` & `tshark`) for anomalous DNS resolutions and high-risk ports.
8. **Authorized Target Vulnerability Assessment**: Evaluates HTTP security headers (HSTS, CSP, X-Frame-Options) and controlled SQL syntax probes on loopback targets.

---

## Technology Stack

| Component | Technologies |
| :--- | :--- |
| **Backend** | Python 3.13, FastAPI, Uvicorn, SQLAlchemy ORM, Pydantic v2 |
| **Frontend** | React 18, Vite, Recharts, Lucide Icons, Modern CSS Grid |
| **Machine Learning** | Scikit-learn, TF-IDF Vectorization, Logistic Regression, Joblib |
| **Database** | SQLite (Default), PostgreSQL-ready SQLAlchemy models |
| **Cybersecurity** | Python `email`, BeautifulSoup4, `tldextract`, Scapy |
| **Browser Extension**| Chrome Manifest V3, Service Workers, Content Scripts |
| **Linux Automation** | Bash scripts (`setup.sh`, `start.sh`, `capture.sh`, `phish_scan.sh`) |

---

## Prerequisites

- **Python**: 3.9 to 3.13
- **Node.js**: v18.0.0 or higher
- **npm**: v9.0.0 or higher
- **Google Chrome**: For loading the Manifest V3 browser extension
- **tcpdump / Wireshark**: Optional, for Linux network monitoring

---

## Quick Start

### 1. Automated Setup (Recommended)
Run the setup script to initialize the virtual environment, install dependencies, and build the database:
```bash
bash automation/setup.sh
```

### 2. Launch the Platform
Start both the FastAPI backend and React frontend development servers:
```bash
bash automation/start.sh
```

Once running:
- **Web Dashboard**: [http://localhost:5173](http://localhost:5173)
- **API Swagger Documentation**: [http://localhost:8000/docs](http://localhost:8000/docs)
- **Health Check**: [http://localhost:8000/api/health](http://localhost:8000/api/health)

### 3. Stop Services
```bash
bash automation/stop.sh
```

---

## CLI Tools & Automation Scripts

SentinelAI includes production-ready Linux shell scripts in `automation/`:

- **CLI URL Threat Scanner**:
  ```bash
  bash automation/phish_scan.sh http://paypa1-update.tk/login
  ```
- **Batch Email Scanner**:
  ```bash
  bash automation/preprocess_batch.sh ./tests/samples
  ```
- **Real-Time Log Stream Monitor**:
  ```bash
  bash automation/monitor_logs.sh ./logs/sentinel.log
  ```
- **Passive Network Packet Capture**:
  ```bash
  sudo bash network_monitor/capture.sh eth0 ./logs 30
  ```

---

## Chrome Extension Setup

1. Open Google Chrome and navigate to `chrome://extensions/`.
2. Toggle **Developer mode** on (top-right corner).
3. Click **Load unpacked** and select the `chrome_extension/` directory.
4. Pin the **SentinelAI** extension to your toolbar.
5. The extension will automatically audit visited websites against your local backend at `http://localhost:8000`.

---

## Gmail Integration Setup

SentinelAI connects to Gmail using official Google OAuth 2.0 with minimal `gmail.readonly` permissions:

1. Create a project in [Google Cloud Console](https://console.cloud.google.com/).
2. Enable the **Gmail API** under *APIs & Services*.
3. Configure the OAuth Consent Screen (External or Internal).
4. Create an **OAuth 2.0 Client ID** (Web application) with:
   - Authorized redirect URI: `http://localhost:8000/api/gmail/callback`
5. Copy your Client ID and Client Secret into `.env`:
   ```ini
   GMAIL_CLIENT_ID=your_client_id_here
   GMAIL_CLIENT_SECRET=your_client_secret_here
   ```
6. Visit the **Gmail Integration** tab in the dashboard and click **Connect with Google**.

---

## Testing

Run the full pytest suite (37 unit, integration, and API tests):
```bash
source venv/bin/activate
pytest tests/ -v
```

---

## Repository Structure

```
sentinal.ai/
├── automation/                  # Linux Bash operational scripts
│   ├── capture.sh               # Network packet capture script
│   ├── monitor_logs.sh          # Real-time log monitor
│   ├── phish_scan.sh            # CLI URL threat evaluator
│   ├── preprocess_batch.sh      # Batch email file processor
│   ├── renew_gmail_watch.sh     # Cron OAuth renewal
│   ├── setup.sh                 # Environment setup script
│   ├── start.sh                 # Multi-service launcher
│   └── stop.sh                  # Graceful shutdown script
├── backend/                     # FastAPI backend application
│   ├── app/
│   │   ├── api/                 # Modular REST API route handlers
│   │   ├── models/              # SQLAlchemy database ORM models
│   │   ├── schemas/             # Pydantic v2 validation schemas
│   │   ├── services/            # Risk scoring and alert services
│   │   ├── utils/               # Structured JSON logger
│   │   ├── config.py            # Pydantic Settings configuration
│   │   ├── database.py          # SQLAlchemy engine & session maker
│   │   └── main.py              # Application entry point & lifespan
│   └── requirements.txt         # Python dependencies
├── chrome_extension/            # Chrome Manifest V3 threat detector
│   ├── background.js            # Service worker
│   ├── content.js               # Passive DOM inspection
│   ├── popup.html / popup.js    # Extension UI
│   └── manifest.json            # V3 extension manifest
├── database/                    # SQLite database persistence
├── docs/                        # Complete technical documentation
│   ├── API_DOCUMENTATION.md     # Endpoint references
│   ├── ARCHITECTURE.md          # System design & diagrams
│   ├── DATABASE_SCHEMA.md       # Table definitions & ER model
│   ├── ML_PIPELINE.md           # NLP & model training guide
│   ├── PROJECT_WORKFLOW.md      # Operational lifecycle guide
│   ├── SECURITY_AND_PRIVACY.md  # Privacy protections & ethics
│   └── VIVA_PREPARATION.md      # 50+ Viva examination Q&A
├── email_security/              # Email parsing & header auditing
│   ├── attachment_analyzer.py   # Executable & double extension defense
│   ├── email_parser.py          # RFC 822 & MIME parser
│   ├── gmail_auth.py            # OAuth 2.0 token management
│   ├── gmail_fetcher.py         # Gmail API mailbox reader
│   └── header_analyzer.py       # SPF, DKIM, DMARC auditor
├── frontend/                    # React 18 + Vite cyber dashboard
│   ├── src/
│   │   ├── components/          # Reusable cards, badges, spinners
│   │   ├── pages/               # 10 responsive dashboard pages
│   │   ├── services/            # Axios API client
│   │   ├── styles/              # Dark cybersecurity CSS theme
│   │   └── App.jsx / main.jsx   # Router & application root
│   └── package.json             # NPM dependencies
├── ml_engine/                   # Machine learning classification
│   ├── datasets/                # Seed benchmark & dataset guides
│   ├── evaluation/              # Precision, recall, confusion matrix
│   ├── models/                  # Serialized trained model weights
│   ├── prediction/              # Inference predictor service
│   ├── preprocessing/           # Text cleaning and tokenization
│   └── training/                # Model training pipeline
├── network_monitor/             # Packet capture & Wireshark parser
│   ├── network_analyzer.py      # Aggregated network auditor
│   ├── packet_analyzer.py       # Scapy metadata extractor
│   └── tshark_parser.py         # Wireshark CLI parser
├── tests/                       # Complete pytest test suite
│   ├── conftest.py              # Pytest fixtures & in-memory DB
│   └── test_*.py                # 37 test cases
├── url_security/                # URL feature analysis & typosquatting
│   ├── redirect_analyzer.py     # Safe HTTP redirect tracing
│   ├── reputation_checker.py    # Google Safe Browsing integration
│   ├── typosquatting_detector.py# Homoglyph & brand mimicry engine
│   ├── url_analyzer.py          # Lexical URL feature analysis
│   └── url_extractor.py         # Text & HTML URL harvesting
├── BUILD_STATUS.md              # Phase tracking audit log
├── LICENSE                      # MIT Open Source License
└── README.md                    # Project overview & guide
```

---

## License

This project is licensed under the [MIT License](LICENSE).
