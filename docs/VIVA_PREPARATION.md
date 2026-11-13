# SentinelAI – Academic Viva Preparation Guide (50+ Comprehensive Q&A)

This document prepares students for academic viva examinations in **Linux & Shell Programming**, **Computer Networks**, **Cybersecurity**, and **Software Engineering**.

---

## Section 1: Linux, Shell Programming & Networking (Q1 - Q15)

### Q1: What is the purpose of `set -euo pipefail` in our Bash scripts?
**Answer:** It enforces robust error handling:
- `-e`: Exits immediately if any command exits with a non-zero status.
- `-u`: Treats unset variables as an error and exits immediately.
- `-o pipefail`: Ensures that pipeline commands (e.g., `cmd1 | cmd2`) return the exit code of the last failing command, rather than masking failures.

### Q2: What is a PID file and how is it used in `start.sh` and `stop.sh`?
**Answer:** A Process Identifier (PID) file stores the integer process ID of a background service (e.g., `echo $! > logs/backend.pid`). During shutdown, `stop.sh` reads this PID, verifies if the process is alive with `kill -0 $PID`, and issues `kill -TERM` followed by removing the file.

### Q3: What is the purpose of the shebang `#!/usr/bin/env bash`?
**Answer:** It tells the operating system kernel which interpreter to use when executing the script. Using `/usr/bin/env bash` is portable across different Linux distributions and Unix-like systems (like macOS) where bash may reside in `/bin/bash` or `/usr/local/bin/bash`.

### Q4: How does `tcpdump` capture packets, and why is `-s 128` used?
**Answer:** `tcpdump` binds to the network interface using raw Linux packet sockets (`AF_PACKET` with `SOCK_RAW`). The `-s 128` (snap length) parameter truncates each captured packet to 128 bytes, capturing only Ethernet, IP, TCP/UDP, and DNS headers while intentionally discarding payload contents to respect user privacy.

### Q5: What is a PCAP file?
**Answer:** PCAP (Packet Capture) is a standardized binary container format created by `libpcap`/`WinPcap` that stores captured network frames along with microsecond timestamps and metadata for later inspection with Wireshark or `tshark`.

### Q6: What is the difference between `tcpdump` and `tshark`?
**Answer:** `tcpdump` is a lightweight, low-overhead CLI tool ideal for high-speed packet capture and filtering on headless Linux servers. `tshark` is the terminal-based engine of Wireshark, featuring advanced protocol dissectors for deep inspection of complex protocols.

### Q7: Why does packet capture require root or sudo permissions on Linux?
**Answer:** Standard user processes are restricted to transport-layer sockets (`SOCK_STREAM` / `SOCK_DGRAM`). Opening raw sockets to inspect other network traffic requires the `CAP_NET_RAW` and `CAP_NET_ADMIN` Linux capabilities, which are normally restricted to the root user.

### Q8: How can packet capture permissions be granted to a non-root user?
**Answer:** By setting Linux file capabilities:
```bash
sudo setcap cap_net_raw,cap_net_admin=eip /usr/sbin/tcpdump
```
Or by adding the user to the `pcap` or `wireshark` group.

### Q9: How does cron work, and what is the syntax for scheduled background tasks?
**Answer:** `cron` is a time-based job scheduler daemon in Unix-like operating systems. It executes jobs configured in crontab files using a 5-field syntax:
`minute (0-59) hour (0-23) day_of_month (1-31) month (1-12) day_of_week (0-7) command`.

### Q10: How does DNS work, and why is DNS auditing useful in malware detection?
**Answer:** The Domain Name System translates human-readable hostnames to IP addresses. Malware and phishing operations frequently use disposable domain names, high-entropy dynamic DNS, or high-risk top-level domains (`.tk`, `.ml`). Auditing DNS queries reveals connections to malicious infrastructure without decrypting TLS traffic.

### Q11: What is DNS tunneling?
**Answer:** DNS tunneling is an exfiltration technique where an attacker encodes data inside DNS queries (e.g., `exfil-data-chunk.attacker.com`). It is detected by identifying unusually long labels (>63 characters) and high-volume TXT or A query bursts.

### Q12: What does the `trap` command do in shell scripts?
**Answer:** `trap` catches signals (like `SIGINT`, `SIGTERM`, or `EXIT`) and executes a cleanup function, ensuring temporary files or child processes are deleted even if the script is interrupted.

### Q13: What is the purpose of `tail -f` in `monitor_logs.sh`?
**Answer:** The `-f` (follow) flag keeps the file open and continuously prints newly appended log entries as they are written by the background application.

### Q14: How does Linux handle process signals like `SIGTERM` vs `SIGKILL`?
**Answer:** `SIGTERM` (signal 15) is a polite termination request that allows an application to run cleanup handlers, flush database buffers, and close sockets. `SIGKILL` (signal 9) cannot be caught or ignored by the process; the kernel terminates the process immediately.

### Q15: What is the difference between standard output (`stdout`) and standard error (`stderr`)?
**Answer:** `stdout` (file descriptor 1) carries normal output, while `stderr` (file descriptor 2) carries diagnostic error messages. In shell scripting, `2>&1` redirects stderr into stdout so both streams can be logged together.

---

## Section 2: Python & FastAPI Backend (Q16 - Q25)

### Q16: What is FastAPI and why is it preferred over Flask or Django for this project?
**Answer:** FastAPI is a modern, high-performance web framework based on Starlette and Pydantic. It provides native async/await support, automatic data validation, high throughput, and auto-generated OpenAPI/Swagger documentation at `/docs`.

### Q17: What is ASGI, and what role does Uvicorn play?
**Answer:** ASGI (Asynchronous Server Gateway Interface) is the standard interface between Python async web servers and applications. Uvicorn is an ASGI server powered by `uvloop` and `httptools` that handles incoming TCP connections and dispatches HTTP requests to FastAPI.

### Q18: What is Pydantic, and how does it prevent security flaws?
**Answer:** Pydantic enforces type hints at runtime. If an incoming JSON payload contains invalid types or missing required fields, Pydantic immediately rejects the request with a structured HTTP 422 Unprocessable Entity error, preventing type confusion attacks.

### Q19: What is Dependency Injection in FastAPI?
**Answer:** Dependency Injection allows route handlers to declare dependencies (such as database sessions via `db: Session = Depends(get_db)`). FastAPI manages opening, yielding, and closing the database connection automatically after the request completes.

### Q20: What is CORS and why is it configured?
**Answer:** Cross-Origin Resource Sharing is a browser security mechanism that restricts web pages from making HTTP requests to a domain different from the one that served the page. We configure CORS so the Vite frontend (`localhost:5173`) and the Chrome extension can communicate with the backend (`localhost:8000`).

### Q21: What is an ORM and why did we choose SQLAlchemy?
**Answer:** An Object-Relational Mapper translates Python classes into SQL database tables and rows. SQLAlchemy provides an abstraction layer so the platform can run on SQLite for local development and easily switch to PostgreSQL for production by changing a single connection string.

### Q22: What is the role of the Python `email` package and `policy.default`?
**Answer:** The `email` package parses complex MIME structures. Using `policy=policy.default` enforces modern RFC 5322 compliance, handling UTF-8 character encoding, quoted-printable text, and base64 attachments automatically.

### Q23: Why do we use structured JSON logging instead of plain text logging?
**Answer:** Structured JSON logs format each event as key-value pairs (timestamp, module, severity, event_type, scan_id). This allows automated monitoring scripts (`monitor_logs.sh`) and SIEM tools (Splunk, Elastic) to parse and index log fields reliably.

### Q24: What is the Lifespan event handler in FastAPI?
**Answer:** The `@asynccontextmanager` lifespan handler executes code before the application starts accepting requests (creating SQLite tables, verifying directories) and runs cleanup code during graceful shutdown.

### Q25: How does the backend prevent SQL injection in its own operations?
**Answer:** All database operations use SQLAlchemy ORM queries and parameterized SQL statements (`db.query(Email).filter(...)`). User inputs are bound as parameters rather than concatenated directly into SQL query strings.

---

## Section 3: Machine Learning & NLP (Q26 - Q33)

### Q26: What is TF-IDF?
**Answer:** Term Frequency - Inverse Document Frequency measures how important a word is to a document within a corpus. Term Frequency measures how often a word occurs in an email, while Inverse Document Frequency downweights common words that appear across all emails, highlighting distinctive threat terms like *verify*, *suspended*, or *lottery*.

### Q27: Why did we use N-Gram range (1, 2)?
**Answer:** Unigrams (single words) treat *account* and *suspended* separately. Bigrams (two-word sequences) capture phrases like *account suspended* or *verify identity*, which provide stronger indicators of phishing intent.

### Q28: How does Logistic Regression work for text classification?
**Answer:** It applies a linear combination of TF-IDF feature weights:
$$z = \mathbf{w}^T \mathbf{x} + b$$
and passes the result through the sigmoid or softmax function to output class probabilities between 0 and 1.

### Q29: What is the difference between Precision and Recall in phishing detection?
**Answer:**
- **Precision**: Out of all emails flagged as phishing, what fraction were truly phishing? (High precision means few false alarms).
- **Recall**: Out of all actual phishing emails received, what fraction did the model successfully detect? (High recall means few missed threats). In cybersecurity, high recall is critical.

### Q30: What is an F1-Score?
**Answer:** The harmonic mean of precision and recall:
$$F_1 = 2 \times \frac{\text{Precision} \times \text{Recall}}{\text{Precision} + \text{Recall}}$$
It provides a single balanced metric when classes are imbalanced.

### Q31: What is a Confusion Matrix?
**Answer:** A table that compares actual target labels against predicted labels, displaying True Positives, False Positives, True Negatives, and False Negatives.

### Q32: Why should we avoid fabricating ML test results?
**Answer:** In scientific engineering and cybersecurity, fabricating test data or claiming high accuracy without empirical testing obscures false negatives, which could lead to missed real-world attacks.

### Q33: How does the fallback heuristic work when the model is untrained?
**Answer:** If no trained model weights exist, the system inspects text for explicit phishing triggers (e.g. *verify your account*) and clearly labels the result as `untrained_heuristic` rather than claiming a false machine learning prediction.

---

## Section 4: Email Authentication & Security (Q34 - Q41)

### Q34: What is SPF (Sender Policy Framework)?
**Answer:** SPF is a DNS record published by domain owners listing authorized mail server IP addresses. Receiving mail servers check the sending server's IP against the domain's SPF record to prevent unauthorized servers from forging the sender address.

### Q35: What is DKIM (DomainKeys Identified Mail)?
**Answer:** DKIM adds a cryptographic digital signature to email headers. The sending server signs the message using a private key, and the receiving server verifies the signature using the sender's public key published in DNS, ensuring the message was not modified in transit.

### Q36: What is DMARC?
**Answer:** Domain-based Message Authentication, Reporting, and Conformance builds on SPF and DKIM. It requires domain alignment (the domain in the visible `From:` header must match the authenticated SPF and DKIM domains) and specifies policy actions (`none`, `quarantine`, `reject`) if checks fail.

### Q37: Does an SPF or DKIM failure prove a Man-in-the-Middle attack?
**Answer:** No. Authentication failures can result from benign configuration issues, such as email forwarding services, mailing lists, or misconfigured DNS records. Failures are treated as risk indicators, not definitive proof of an attack.

### Q38: Why is a mismatch between `From:` and `Reply-To:` suspicious?
**Answer:** In spear-phishing, an attacker may forge the visible `From:` address as `ceo@company.com` while setting the hidden `Reply-To:` to an external attacker-controlled mailbox (`attacker@external.com`), so any reply from the victim goes directly to the attacker.

### Q39: What is the envelope Return-Path?
**Answer:** The `Return-Path:` (or envelope sender) is the address where delivery failure bounce notifications are sent. A mismatch between the `From:` header and the `Return-Path:` often indicates third-party email campaign tools or address spoofing.

### Q40: What is double-extension camouflage in attachments?
**Answer:** An evasion technique where a dangerous file is named with two extensions (e.g. `invoice.pdf.exe`). On Windows systems with default file extension hiding enabled, the user only sees `invoice.pdf`, tricking them into executing malware.

### Q41: Why is HTTPS alone not proof that a website is safe?
**Answer:** HTTPS only guarantees that the connection between the browser and the web server is encrypted. Attackers can easily obtain free SSL/TLS certificates (e.g. from Let's Encrypt) for phishing and fraudulent websites.

---

## Section 5: Web Security & Vulnerability Scanning (Q42 - Q50+)

### Q42: What is Typosquatting?
**Answer:** Registering domain names that look similar to well-known brands, relying on typing mistakes or visual similarity (e.g. `g00gle.com` using the digit `0` instead of the letter `o`).

### Q43: What is a Homoglyph attack?
**Answer:** An attack using characters from different scripts or look-alike symbols (e.g., Cyrillic 'а' vs Latin 'a', or substituting `rn` for `m`) to visually impersonate trusted domain names.

### Q44: What is SQL Injection (SQLi)?
**Answer:** A vulnerability where untrusted user input is directly concatenated into a dynamic SQL query string, allowing an attacker to manipulate query structure, bypass authentication, or access unauthorized data.

### Q45: How does our authorized SQL injection checker work?
**Answer:** It applies non-destructive diagnostic syntax probes (e.g. single quotes `'`) to URL parameters and checks whether the response body displays database syntax error messages (e.g. MySQL `syntax error`). It never attempts data extraction or destructive commands.

### Q46: Why is target validation strictly enforced on the vulnerability scanner?
**Answer:** Performing vulnerability scans against third-party systems without prior written authorization is illegal under computer fraud statutes. Restricting scans to `localhost` and authorized allowlists ensures legal and ethical compliance.

### Q47: What is Content-Security-Policy (CSP)?
**Answer:** An HTTP response header that restricts the sources from which scripts, stylesheets, and images can be loaded, mitigating Cross-Site Scripting (XSS) and data injection attacks.

### Q48: What is Clickjacking and how does `X-Frame-Options` prevent it?
**Answer:** Clickjacking tricks users into clicking transparent buttons overlaid on legitimate pages. Setting `X-Frame-Options: DENY` or `SAMEORIGIN` prevents the website from being loaded inside an `<iframe>` on malicious sites.

### Q49: What is Chrome Manifest V3?
**Answer:** Google Chrome's current extension platform specification, which replaces persistent background pages with event-driven background service workers and enforces stronger security by disallowing remotely hosted code.

### Q50: How does the Chrome extension detect credential harvesting forms?
**Answer:** The content script inspects the DOM for `<form>` elements containing `<input type="password">` and checks whether the form's `action` URL points to an external, unrelated domain.

### Q51: How does the central risk scoring engine combine evidence without double counting?
**Answer:** It uses normalized weights across six independent components: ML prediction (30%), URL features (20%), reputation (15%), SPF/DKIM/DMARC (15%), header anomalies (10%), and website analysis (10%). The score is normalized only across completed checks, and missing modules are tracked in `checks_unavailable` rather than being treated as passed.
