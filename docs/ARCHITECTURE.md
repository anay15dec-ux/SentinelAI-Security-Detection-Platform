# SentinelAI System Architecture Documentation

## 1. High-Level Architecture Overview

SentinelAI is a multi-tier cybersecurity intelligence platform designed for detecting email phishing, spam, deceptive domains, credential harvesting websites, network anomalies, and authorized configuration vulnerabilities.

```
+-------------------------------------------------------------------------+
|                              PRESENTATION                               |
|   +--------------------------+             +------------------------+   |
|   |  React 18 + Vite (SPA)   |             | Chrome MV3 Extension   |   |
|   |  - Cyber Dark Dashboard  |             | - Live URL Inspector   |   |
|   |  - Recharts Visuals      |             | - Passive DOM Scanner  |   |
|   +------------+-------------+             +------------+-----------+   |
+----------------|----------------------------------------|---------------+
                 |                                        |
                 | HTTP REST / JSON                       | HTTP POST
                 v                                        v
+-------------------------------------------------------------------------+
|                           API & BUSINESS LAYER                          |
|   +-----------------------------------------------------------------+   |
|   |                 FastAPI Application Server                      |   |
|   |  - Pydantic v2 Schema Validation                                |   |
|   |  - Async Lifecycle & CORS Middleware                            |   |
|   |  - Structured JSON Logging & Alert Pipeline                     |   |
|   +-------------------------------+---------------------------------+   |
|                                   |                                     |
|           +-----------------------+-----------------------+             |
|           |                       |                       |             |
|           v                       v                       v             |
|   +---------------+       +---------------+       +---------------+     |
|   | Email Engine  |       |  URL Engine   |       |   ML Engine   |     |
|   | - MIME Parser |       | - Feature Ext |       | - TF-IDF Pipe |     |
|   | - Header/Auth |       | - Homoglyphs  |       | - LogisticReg |     |
|   | - Attachments |       | - Subdomains  |       | - Eval Metrics|     |
|   +---------------+       +---------------+       +---------------+     |
|           |                       |                       |             |
|           +-----------------------+-----------------------+             |
|                                   |                                     |
|                                   v                                     |
|   +-----------------------------------------------------------------+   |
|   |               Central Explainable Risk Scorer                   |   |
|   |  - Multi-source Evidence Combination                            |   |
|   |  - Normalized Dynamic Weighting                                 |   |
|   |  - Explicit Tracking of Completed vs Unavailable Checks         |   |
|   +-------------------------------+---------------------------------+   |
+-----------------------------------|-------------------------------------+
                                    |
                                    v
+-------------------------------------------------------------------------+
|                           PERSISTENCE LAYER                             |
|   +-----------------------------------------------------------------+   |
|   |                     SQLAlchemy ORM 2.x                          |   |
|   |  - SQLite (Local Dev) / PostgreSQL Compatible                   |   |
|   |  - Tables: emails, headers, url_scans, predictions, alerts,     |   |
|   |            network_events, website_assessments, scan_history    |   |
|   +-----------------------------------------------------------------+   |
+-------------------------------------------------------------------------+
```

## 2. Core Subsystems

### 2.1 Threat Analysis & NLP Engine (`ml_engine/`)
- **Pipeline**: Raw text -> Lowercase & HTML Stripping -> Tokenization -> Stopword Pruning -> N-Gram TF-IDF Vectorization -> Trained Logistic Regression Classifier.
- **Evaluation**: Accuracy, Precision, Recall, F1-Score, Confusion Matrix.
- **Explainability**: Outputs class probabilities alongside textual evidence.

### 2.2 URL & Typosquatting Defense (`url_security/`)
- **Lexical Inspection**: Evaluates URL length, subdomain depth, path depth, special character ratios, and presence of IP addresses.
- **Brand Mimicry & Homoglyphs**: Uses bidirectional mapping (`0` -> `o`, `1` -> `l`, `rn` -> `m`) to detect visual spoofing of known brands.
- **Shortener & TLD Flagging**: Flags URL shortening services and high-risk free TLDs (`.tk`, `.ml`, `.ga`, `.cf`, `.gq`).

### 2.3 Email Authentication & Header Auditing (`email_security/`)
- **Authentication Analysis**: Extracts and audits SPF (`Pass`/`Fail`/`Softfail`), DKIM signature validity, and DMARC alignment.
- **Header Inconsistencies**: Detects mismatches between `From:`, `Reply-To:`, and envelope `Return-Path:` domains.
- **Attachment Defense**: Identifies dangerous executable formats, script extensions, and double-extension camouflage (`document.pdf.exe`).

### 2.4 Passive Network Metadata Auditing (`network_monitor/`)
- **Capture**: Minimal packet snap length (128 bytes) isolates protocol headers and DNS traffic without capturing payload or credentials.
- **Analysis**: Scapy-powered inspection identifies DNS query anomalies, suspicious TLD resolutions, and unencrypted management ports.

### 2.5 Authorized Vulnerability Assessment (`vulnerability_scanner/`)
- **Strict Scope Enforcement**: Validates that target host is strictly within loopback/authorized allowlist.
- **Passive Header Audit**: Detects missing HSTS, CSP, X-Frame-Options, and X-Content-Type-Options headers.
- **Controlled SQL Probes**: Injects safe diagnostic syntax probes without data exfiltration or table alteration.

## 3. Communication Patterns

- **RESTful Endpoints**: Predictable HTTP verbs (`GET`, `POST`) with standard HTTP status codes (`200`, `400`, `401`, `403`, `404`, `500`).
- **Pydantic Validation**: Strict input and response schema enforcement preventing type mismatches.
- **CORS Configuration**: Restricts access to authorized frontend origins and Chrome extension protocol handlers.
