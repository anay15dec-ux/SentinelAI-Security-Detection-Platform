# SentinelAI Security, Privacy & Ethical Architecture

SentinelAI is engineered for defensive cybersecurity threat detection. This document details the privacy protections, ethical boundaries, and credential handling rules enforced across all platform components.

---

## 1. Authentication & Credential Security

1. **No Password Ingestion**:
   - SentinelAI **NEVER** prompts for, reads, transmits, or stores user email passwords or portal credentials.
2. **Official Google OAuth 2.0**:
   - Integrates with Google APIs exclusively via standard OAuth 2.0.
   - Permissions are locked to the minimum required read-only scope:
     `https://www.googleapis.com/auth/gmail.readonly`
   - Stored tokens are written to local JSON files (`database/gmail_tokens.json`) with strict Unix file permissions (`chmod 600`).
3. **Log Sanitization**:
   - Structured loggers filter and strip API tokens, authorization codes, and client secrets. Secrets are never written to disk logs or console streams.

---

## 2. Browser Extension Privacy Protection

The Chrome Manifest V3 extension enforces strict content script safety:

1. **Password Value Isolation**:
   - While the content script detects the existence of password inputs (`input[type="password"]`) to identify credential harvesting forms, it **NEVER reads or collects the characters typed into those fields**.
2. **No Cookie or Session Exfiltration**:
   - The extension requests only `activeTab` and `storage` permissions. It does not request `cookies`, `webRequestBlocking`, or broad background browsing history.
3. **Local Processing**:
   - URLs are evaluated exclusively against your self-hosted local SentinelAI backend (`http://localhost:8000`). No browsing logs are transmitted to external third parties.

---

## 3. Network Monitoring Ethics & Boundaries

The network monitor module operates under defensive passive auditing guidelines:

1. **Metadata Only**:
   - Packet capture utilizes a snap length cap (`-s 128`), capturing only link-layer, IP, and transport-layer headers alongside DNS query names.
2. **No Payload Decryption**:
   - Third-party TLS traffic is never intercepted or decrypted. The system relies on unencrypted handshake and DNS metadata.
3. **Administrative Safeguards**:
   - Raw packet capture via `tcpdump` requires explicit local administrative rights (root/sudo) and authorized interface binding (`eth0`, `wlan0`).

---

## 4. Vulnerability Assessment Scope Control

The vulnerability scanning subsystem incorporates hardcoded authorization guardrails:

1. **Strict Host Allowlist**:
   - Targets are matched against an explicit allowlist:
     `localhost`, `127.0.0.1`, `::1`
   - All requests targeting unauthorized third-party public hosts are immediately rejected with HTTP 403 Forbidden.
2. **Non-Destructive Probing**:
   - SQL injection indicators use diagnostic syntax probes (e.g. `'`, `1 AND 1=1`) that evaluate error patterns.
   - The scanner **NEVER** attempts automated exploitation, authentication bypass, data extraction, or table modification (`DROP`, `DELETE`, `UPDATE`).
3. **Rate Limiting**:
   - All diagnostic requests include configurable pauses (default 200ms) and connection timeouts (5s) to prevent denial of service.
