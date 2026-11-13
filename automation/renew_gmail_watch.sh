#!/usr/bin/env bash
# ==============================================================================
# SentinelAI – Gmail Watch / Token Refresh Automation Script
# Checks Gmail OAuth 2.0 token status, refreshes expired access tokens,
# and verifies mailbox API readiness. Designed for cron execution.
# ==============================================================================
# Suggested Crontab entry (execute every 6 hours):
# 0 */6 * * * /bin/bash /path/to/sentinel.ai/automation/renew_gmail_watch.sh >> /path/to/sentinel.ai/logs/gmail_cron.log 2>&1
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

LOG_FILE="${PROJECT_ROOT}/logs/gmail_watch.log"
TOKEN_FILE="${PROJECT_ROOT}/database/gmail_tokens.json"
VENV_PYTHON="${PROJECT_ROOT}/venv/bin/python"

mkdir -p "${PROJECT_ROOT}/logs"

log() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $1" | tee -a "$LOG_FILE"
}

log "[*] Executing scheduled Gmail OAuth watch renewal..."

# Check if Gmail integration is disabled for privacy
if ! "${VENV_PYTHON}" -c "from backend.app.config import settings; exit(0 if settings.GMAIL_ENABLED else 1)" 2>/dev/null; then
    log "[*] Gmail integration is temporarily disabled for privacy. Skipping watch renewal."
    exit 0
fi

if [ ! -f "$TOKEN_FILE" ]; then
    log "[-] No Gmail OAuth tokens stored at ${TOKEN_FILE}. Authenticate via dashboard first."
    exit 0
fi

if [ ! -x "$VENV_PYTHON" ]; then
    log "[!] ERROR: Virtual environment Python not found at ${VENV_PYTHON}."
    exit 1
fi

"${VENV_PYTHON}" -c "
import sys, os
sys.path.insert(0, '${PROJECT_ROOT}')
from email_security.gmail_auth import GmailAuth
from backend.app.config import settings

auth = GmailAuth()
creds = auth.load_credentials(
    client_id=settings.GMAIL_CLIENT_ID,
    client_secret=settings.GMAIL_CLIENT_SECRET
)

if creds:
    print('SUCCESS: OAuth tokens valid and refreshed successfully.')
else:
    print('WARNING: Stored tokens could not be validated or refreshed.')
" >> "$LOG_FILE" 2>&1

log "[+] Gmail watch renewal check finished."
exit 0
