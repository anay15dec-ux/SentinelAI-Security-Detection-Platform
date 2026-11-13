#!/usr/bin/env bash
# ==============================================================================
# SentinelAI – Batch Email Scanning Script
# Iterates over an input directory of .eml / .txt files and submits each to the
# SentinelAI detection API for automated threat evaluation.
# ==============================================================================

set -euo pipefail

INPUT_DIR="${1:-./tests/samples}"
API_URL="${2:-http://localhost:8010/api/emails/scan}"

if [ ! -d "$INPUT_DIR" ]; then
    echo "[!] ERROR: Input directory '$INPUT_DIR' does not exist." >&2
    echo "    Usage: $0 <input_directory> [api_url]" >&2
    exit 1
fi

echo "======================================================================"
echo "          SentinelAI – Batch Email Threat Scanner"
echo "======================================================================"
echo "[*] Scanning directory: ${INPUT_DIR}"
echo "[*] Target API:         ${API_URL}"

# Check API reachability
if ! curl -s "http://localhost:8000/api/health" | grep -q '"status":"ok"'; then
    echo "[!] WARNING: SentinelAI backend appears unreachable at http://localhost:8000." >&2
    echo "    Ensure the backend is started before running batch scan (bash automation/start.sh)." >&2
fi

TOTAL_SCANNED=0
PHISHING_FOUND=0
SPAM_FOUND=0
ERRORS=0

for file in "$INPUT_DIR"/*.{eml,txt}; do
    [ -e "$file" ] || continue
    TOTAL_SCANNED=$((TOTAL_SCANNED + 1))
    BASENAME=$(basename "$file")

    echo -n "[*] Scanning: ${BASENAME} ... "

    # Read first lines or whole content
    CONTENT=$(cat "$file")
    SUBJECT="Batch sample: ${BASENAME}"
    SENDER="sample@batch.audit"

    PAYLOAD=$(python3 -c "
import json, sys
data = {
    'sender': sys.argv[1],
    'receiver': 'audit@sentinel.ai',
    'subject': sys.argv[2],
    'body': sys.argv[3],
    'raw_headers': ''
}
print(json.dumps(data))
" "$SENDER" "$SUBJECT" "$CONTENT" 2>/dev/null || echo "")

    if [ -z "$PAYLOAD" ]; then
        echo "ERROR (Payload formatting failed)"
        ERRORS=$((ERRORS + 1))
        continue
    fi

    RESPONSE=$(curl -s -X POST "$API_URL" \
        -H "Content-Type: application/json" \
        -d "$PAYLOAD" 2>/dev/null || echo "{}")

    if echo "$RESPONSE" | grep -q '"is_phishing":true'; then
        echo "ALERT: PHISHING DETECTED!"
        PHISHING_FOUND=$((PHISHING_FOUND + 1))
    elif echo "$RESPONSE" | grep -q '"is_spam":true'; then
        echo "FLAGGED: SPAM"
        SPAM_FOUND=$((SPAM_FOUND + 1))
    elif echo "$RESPONSE" | grep -q '"risk_level"'; then
        echo "CLEAN"
    else
        echo "ERROR"
        ERRORS=$((ERRORS + 1))
    fi
done

echo "======================================================================"
echo "[+] Batch scanning summary:"
echo "    Total files processed: ${TOTAL_SCANNED}"
echo "    Phishing detected:     ${PHISHING_FOUND}"
echo "    Spam detected:         ${SPAM_FOUND}"
echo "    Errors:                ${ERRORS}"
echo "======================================================================"
exit 0
