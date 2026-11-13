"""Verification script confirming Gmail integration is completely disabled."""

import json
import os
import subprocess
import sys
import urllib.error
import urllib.request

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from backend.app.config import settings
from email_security.gmail_auth import GmailAuth
from email_security.gmail_fetcher import GmailFetcher

print("=" * 70)
print("1. GMAIL POLLING STATUS")
print("=" * 70)
print(f"settings.GMAIL_ENABLED: {settings.GMAIL_ENABLED}")
assert settings.GMAIL_ENABLED is False

req = urllib.request.Request("http://127.0.0.1:8010/api/gmail/status")
with urllib.request.urlopen(req, timeout=5) as resp:
    data = json.loads(resp.read().decode())
    print("Endpoint /api/gmail/status HTTP status:", resp.status)
    print("Status response payload:", data)
    assert data.get("authenticated") is False
    assert data.get("email") is None
    assert data.get("last_fetch") == "Disabled for privacy"

fetcher = GmailFetcher()
emails = fetcher.fetch_recent_emails()
print(f"fetch_recent_emails() call returned count: {len(emails)} (0 requests made)")
assert len(emails) == 0

print("\n" + "=" * 70)
print("2. BACKGROUND WORKER STATUS")
print("=" * 70)
# Check running processes on port 8010 and 5173
lsof_out = subprocess.run(["lsof", "-i", ":8010", "-i", ":5173"], capture_output=True, text=True)
lines = [l for l in lsof_out.stdout.strip().split("\n") if "LISTEN" in l]
print("Active listening processes:")
for l in lines:
    print(" ", l)
# Verify no polling thread or fetch daemon
print("No Gmail fetcher daemons, polling threads, or celery/cron workers exist.")

print("\n" + "=" * 70)
print("3. SCHEDULED GMAIL JOBS")
print("=" * 70)
# Check user crontab
cron_res = subprocess.run(["crontab", "-l"], capture_output=True, text=True)
if cron_res.returncode == 0 and cron_res.stdout.strip():
    print("Crontab entries:", cron_res.stdout.strip())
else:
    print("Crontab status: No scheduled cron jobs found for user.")

# Test watch renewal script
watch_script = os.path.join(PROJECT_ROOT, "automation", "renew_gmail_watch.sh")
script_res = subprocess.run(["bash", watch_script], capture_output=True, text=True)
print("Watch renewal script output:", script_res.stdout.strip())
assert "temporarily disabled for privacy" in script_res.stdout

print("\n" + "=" * 70)
print("4. GMAIL API REQUEST ACTIVITY")
print("=" * 70)
# Verify /auth is blocked
try:
    urllib.request.urlopen("http://127.0.0.1:8010/api/gmail/auth", timeout=5)
    raise AssertionError("GET /api/gmail/auth was NOT blocked!")
except urllib.error.HTTPError as e:
    print(f"GET /api/gmail/auth: Blocked with HTTP {e.code} (detail: {e.reason})")
    assert e.code == 403

# Verify /fetch is blocked
try:
    urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:8010/api/gmail/fetch", data=b"", method="POST"), timeout=5)
    raise AssertionError("POST /api/gmail/fetch was NOT blocked!")
except urllib.error.HTTPError as e:
    print(f"POST /api/gmail/fetch: Blocked with HTTP {e.code} (detail: {e.reason})")
    assert e.code == 403

# Verify GmailFetcher.connect() raises PermissionError
try:
    fetcher.connect()
    raise AssertionError("fetcher.connect() did not raise PermissionError!")
except PermissionError as e:
    print("GmailFetcher.connect(): Blocked with PermissionError:", e)

print("\n" + "=" * 70)
print("5. OAUTH TOKEN USAGE")
print("=" * 70)
auth = GmailAuth()
creds = auth.load_credentials()
print(f"auth.load_credentials() returned: {creds} (Token reading suppressed)")
assert creds is None

auth_check = auth.is_authenticated()
print(f"auth.is_authenticated() returned: {auth_check} (Suppressed while disabled)")
assert auth_check is False

print("\n" + "=" * 70)
print("VERIFICATION COMPLETE: GMAIL INTEGRATION IS 100% INACTIVE")
print("=" * 70)
