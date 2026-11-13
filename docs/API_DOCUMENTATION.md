# SentinelAI REST API Documentation

Base URL: `http://localhost:8000/api`
Interactive Swagger Docs: `http://localhost:8000/docs`

---

## 1. System Health

### `GET /health`
Returns real-time service operational status and database connectivity.

**Response (200 OK):**
```json
{
  "status": "ok",
  "version": "1.0.0",
  "database": "connected",
  "timestamp": "2026-11-12T12:00:00Z"
}
```

---

## 2. Email Threat Scanner

### `POST /emails/scan`
Submits raw or structured email text, subject, and optional headers for comprehensive threat assessment.

**Request Body:**
```json
{
  "sender": "security@paypal-update.tk",
  "receiver": "user@example.com",
  "subject": "Urgent account verification",
  "body": "Your account has been locked. Verify immediately: http://paypa1-login.tk/verify",
  "raw_headers": "From: Security <security@paypal-update.tk>\nAuthentication-Results: spf=fail; dkim=fail"
}
```

**Response (200 OK):**
```json
{
  "id": 1,
  "message_id": "8b082fe2-1e90-48e0-bb15-38b8dc63459c",
  "sender": "security@paypal-update.tk",
  "subject": "Urgent account verification",
  "is_phishing": true,
  "is_spam": false,
  "risk_score": 65.5,
  "risk_level": "high",
  "reasons": [
    "ML model predicted phishing (confidence 85%)",
    "URL does not use HTTPS",
    "SPF check: fail"
  ],
  "scanned_at": "2026-11-12T12:01:00Z"
}
```

### `GET /emails/`
Lists scanned email history with pagination (`skip`, `limit`).

---

## 3. URL & Domain Scanner

### `POST /urls/scan`
Evaluates a single URL against lexical, shortening, homoglyph, and reputation indicators.

**Request Body:**
```json
{
  "url": "http://g00gle-secure.tk/login"
}
```

**Response (200 OK):**
```json
{
  "id": 1,
  "url": "http://g00gle-secure.tk/login",
  "domain": "g00gle-secure.tk",
  "is_https": false,
  "risk_score": 48.0,
  "risk_level": "suspicious",
  "reasons": [
    "URL does not use HTTPS",
    "Suspicious keywords found: login, secure",
    "Suspicious TLD: .tk"
  ],
  "reputation_status": "unknown",
  "scanned_at": "2026-11-12T12:02:00Z"
}
```

---

## 4. Email Header Analyzer

### `POST /headers/analyze`
Extracts SPF, DKIM, DMARC, Return-Path, and Received relay hops from RFC 822 header blocks.

**Request Body:**
```json
{
  "raw_headers": "From: billing@chase.com\nReply-To: evil@attacker.ru\nAuthentication-Results: mx.google.com; spf=fail; dkim=none"
}
```

**Response (200 OK):**
```json
{
  "headers": [
    {"name": "From", "value": "billing@chase.com"},
    {"name": "Reply-To", "value": "evil@attacker.ru"}
  ],
  "spf_result": "fail",
  "dkim_result": "none",
  "dmarc_result": "none",
  "anomalies": [
    "From domain (chase.com) differs from Reply-To domain (attacker.ru)."
  ],
  "risk_score": 55.0,
  "risk_level": "suspicious"
}
```

---

## 5. Gmail Mailbox Integration

### `GET /gmail/auth`
Generates Google OAuth 2.0 authorization URL.

### `GET /gmail/callback?code=...`
Exchanges authorization code for access and refresh tokens.

### `POST /gmail/fetch`
Fetches recent unread messages and scans them through the pipeline.

### `GET /gmail/status`
Returns connection status and authorized email profile.

---

## 6. Website Impersonation & Typosquatting

### `POST /websites/analyze`
Audits web domain for brand homoglyphs, typosquatting techniques, and authentication forms.

**Request Body:**
```json
{
  "url": "http://paypa1.com/login"
}
```

**Response (200 OK):**
```json
{
  "id": 1,
  "url": "http://paypa1.com/login",
  "domain": "paypa1.com",
  "risk_score": 70.0,
  "risk_level": "high",
  "has_login_form": true,
  "has_external_form_action": false,
  "typosquatting_score": 0.85,
  "reasons": [
    "Brand impersonation detected: Domain mimics well-known brand 'paypal' via homoglyph substitution",
    "URL path pattern suggests an authentication or credential entry interface",
    "Website does not enforce HTTPS encryption"
  ],
  "scanned_at": "2026-11-12T12:05:00Z"
}
```

---

## 7. Authorized Vulnerability Scanner

### `POST /vuln/scan`
Executes security header auditing and safe SQL syntax probes on authorized targets.

**Request Body:**
```json
{
  "target_url": "http://localhost:8000",
  "check_sql_injection": true
}
```

**Response (200 OK on authorized host):**
```json
{
  "target_url": "http://localhost:8000",
  "risk_level": "medium",
  "findings": [
    {
      "type": "missing_security_header",
      "severity": "medium",
      "description": "Missing Strict-Transport-Security (HSTS) header: Enforces secure HTTPS communication.",
      "evidence": "Header 'strict-transport-security' absent in HTTP response."
    }
  ],
  "scanned_at": "2026-11-12T12:06:00Z"
}
```

**Response (403 Forbidden on unauthorized target):**
```json
{
  "detail": "Host 'evil.com' is not in the allowed scan targets: ['localhost', '127.0.0.1']"
}
```

---

## 8. Dashboard Intelligence & Auditing

### `GET /dashboard/stats`
Returns aggregate platform statistics, risk distribution, and recent alert count.

### `GET /dashboard/alerts`
Retrieves chronological alert list with severity filters.

### `GET /dashboard/history`
Provides complete audit trail across all scan types.
