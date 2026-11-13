# SentinelAI Database Schema Documentation

SentinelAI utilizes SQLAlchemy ORM 2.x with SQLite as the default development database engine. The design is fully normalized and compatible with PostgreSQL for enterprise multi-user deployments.

## Entity Relationship Overview

```
+------------------+         1:N         +--------------------+
|      emails      | ------------------> |   email_headers    |
+------------------+                     +--------------------+
         |
         | 1:N
         v
+------------------+
|  ml_predictions  |
+------------------+

+------------------+      +------------------------+      +-----------------------+
|    url_scans     |      |  website_assessments   |      | vulnerability_findings|
+------------------+      +------------------------+      +-----------------------+

+------------------+      +------------------------+      +-----------------------+
|      alerts      |      |     network_events     |      |     scan_history      |
+------------------+      +------------------------+      +-----------------------+
```

---

## Table Definitions

### 1. `emails`
Primary record for analyzed email messages.
- `id` (INTEGER, Primary Key, Auto-increment)
- `message_id` (VARCHAR(255), Unique, Indexed): RFC 822 or Gmail message identifier
- `thread_id` (VARCHAR(255), Nullable): Gmail thread grouping ID
- `sender` (VARCHAR(255), Not Null): Sender address
- `receiver` (VARCHAR(255), Nullable): Recipient address
- `subject` (VARCHAR(500), Nullable): Email subject line
- `date` (DATETIME, Nullable): Message origination timestamp
- `body_text` (TEXT, Nullable): Extracted plain text MIME body
- `body_html` (TEXT, Nullable): Raw HTML MIME markup
- `raw_headers` (TEXT, Nullable): Unparsed RFC 822 headers
- `is_phishing` (BOOLEAN, Default False): Binary threat classification
- `is_spam` (BOOLEAN, Default False): Commercial spam flag
- `risk_score` (FLOAT, Default 0.0): Overall risk score (0.0 to 100.0)
- `scanned_at` (DATETIME): Timestamp when analysis was executed
- `created_at` (DATETIME): Record creation timestamp

### 2. `email_headers`
Individual parsed email headers for audit traceability.
- `id` (INTEGER, Primary Key)
- `email_id` (INTEGER, Foreign Key -> `emails.id`, OnDelete CASCADE)
- `header_name` (VARCHAR(255), Not Null): Header key (e.g. `Authentication-Results`)
- `header_value` (TEXT, Nullable): Header string value
- `is_suspicious` (BOOLEAN, Default False): Flag indicating anomaly
- `analysis_notes` (TEXT, Nullable): Diagnostic notes

### 3. `url_scans`
Detailed lexical and reputation inspection logs for URLs.
- `id` (INTEGER, Primary Key)
- `url` (TEXT, Not Null): Full evaluated URL string
- `domain` (VARCHAR(255), Nullable): Registrable domain
- `tld` (VARCHAR(63), Nullable): Top-level domain suffix
- `is_https` (BOOLEAN, Default False): Encryption protocol indicator
- `url_length` (INTEGER, Default 0): Total character length
- `num_subdomains` (INTEGER, Default 0): Subdomain hierarchy depth
- `has_ip_address` (BOOLEAN, Default False): Raw numeric IP indicator
- `is_shortened` (BOOLEAN, Default False): Known link shortener flag
- `is_punycode` (BOOLEAN, Default False): IDN homograph indicator
- `has_suspicious_keywords` (BOOLEAN, Default False): Credential/banking trigger words
- `reputation_status` (VARCHAR(50), Default 'unknown'): Google Safe Browsing / local reputation
- `risk_score` (FLOAT, Default 0.0): URL threat score (0 to 100)
- `risk_level` (VARCHAR(20), Default 'low'): Low, Suspicious, or High
- `reasons` (TEXT, Nullable): JSON array of detected trigger reasons
- `scanned_at` (DATETIME): Scan timestamp
- `source` (VARCHAR(50), Default 'manual'): `email_embedded`, `browser_extension`, or `manual`

### 4. `ml_predictions`
Model inference audit trail and prediction confidence.
- `id` (INTEGER, Primary Key)
- `email_id` (INTEGER, Foreign Key -> `emails.id`, Nullable)
- `model_name` (VARCHAR(100)): Name of active classifier (e.g. `EmailPredictor`)
- `prediction` (VARCHAR(50)): `legitimate`, `spam`, or `phishing`
- `confidence` (FLOAT, Default 0.0): Class probability confidence (0.0 to 1.0)
- `features` (TEXT, Nullable): JSON serialization of extracted NLP features
- `created_at` (DATETIME): Inference timestamp

### 5. `website_assessments`
Web domain impersonation and spoofing audit records.
- `id` (INTEGER, Primary Key)
- `url` (TEXT, Not Null): Evaluated website URL
- `domain` (VARCHAR(255), Nullable): Resolved domain
- `has_login_form` (BOOLEAN, Default False): Password input field present
- `has_external_form_action` (BOOLEAN, Default False): Form submits to external host
- `brand_similarity` (TEXT, Nullable): JSON serialization of typosquatting check
- `typosquatting_score` (FLOAT, Default 0.0): Ratio of character similarity to known brand
- `risk_score` (FLOAT, Default 0.0): Calculated risk score
- `risk_level` (VARCHAR(20), Default 'low')
- `reasons` (TEXT, Nullable): JSON array of explanatory findings
- `scanned_at` (DATETIME): Scan timestamp

### 6. `vulnerability_findings`
Security assessment results on authorized test hosts.
- `id` (INTEGER, Primary Key)
- `target_url` (TEXT, Not Null): Evaluated target URL
- `finding_type` (VARCHAR(100)): `missing_security_header`, `sql_syntax_error`, etc.
- `severity` (VARCHAR(20)): `low`, `medium`, `high`, `critical`
- `description` (TEXT, Nullable): Finding details and remediation advice
- `evidence` (TEXT, Nullable): Header string or observed database error
- `scanned_at` (DATETIME): Assessment timestamp

### 7. `network_events`
Passive network metadata and DNS audit records.
- `id` (INTEGER, Primary Key)
- `source_ip` (VARCHAR(45), Nullable): Originating IP address
- `dest_ip` (VARCHAR(45), Nullable): Destination IP address
- `source_port` (INTEGER, Nullable): Client port
- `dest_port` (INTEGER, Nullable): Destination service port
- `protocol` (VARCHAR(20), Nullable): TCP, UDP, DNS, TLS
- `packet_count` (INTEGER, Default 1): Packet frequency
- `dns_query` (VARCHAR(255), Nullable): Resolved hostname
- `is_suspicious` (BOOLEAN, Default False): Anomaly flag
- `details` (TEXT, Nullable): Diagnostic notes
- `captured_at` (DATETIME): Capture timestamp

### 8. `alerts`
High-priority security notifications displayed in the dashboard and Chrome extension.
- `id` (INTEGER, Primary Key)
- `alert_type` (VARCHAR(50), Not Null): `phishing`, `spoofing`, `malware_url`, `vuln`
- `severity` (VARCHAR(20), Not Null): `medium`, `high`, `critical`
- `title` (VARCHAR(255), Not Null): Short notification title
- `description` (TEXT, Nullable): Narrative explanation
- `source_module` (VARCHAR(50), Nullable): Subsystem that raised the alert
- `reference_id` (INTEGER, Nullable): Foreign key to the originating entity record
- `is_read` (BOOLEAN, Default False): User acknowledgement status
- `created_at` (DATETIME): Alert creation timestamp

### 9. `scan_history`
Central unified audit log recording every scan executed by the platform.
- `id` (INTEGER, Primary Key)
- `scan_type` (VARCHAR(50), Not Null): `email`, `url`, `header`, `website`, `vulnerability`
- `target` (TEXT, Nullable): Target URL, sender address, or hostname
- `status` (VARCHAR(20), Not Null): `completed`, `error`, `running`
- `result_summary` (TEXT, Nullable): JSON summary of outcomes
- `started_at` (DATETIME): Scan start time
- `completed_at` (DATETIME, Nullable): Scan completion time
