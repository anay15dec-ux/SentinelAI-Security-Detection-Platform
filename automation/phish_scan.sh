#!/usr/bin/env bash
# ==============================================================================
# SentinelAI – CLI URL & Phishing Threat Scanner
# Evaluates individual URLs or a list file against lexical, homoglyph,
# and backend reputation detectors with color-coded terminal alerts.
# ==============================================================================

set -euo pipefail

TARGET="${1:-}"
API_URL="${API_URL:-http://localhost:8010/api/urls/scan}"

# ANSI Color Codes
GREEN="\033[0;32m"
YELLOW="\033[1;33m"
RED="\033[0;31m"
CYAN="\033[0;36m"
BOLD="\033[1m"
RESET="\033[0m"

if [ -z "$TARGET" ]; then
    echo "Usage:"
    echo "  $0 <url>                 Scan a single target URL"
    echo "  $0 <urls_file.txt>       Scan a file containing a list of URLs"
    exit 1
fi

echo -e "${BOLD}${CYAN}======================================================================${RESET}"
echo -e "${BOLD}${CYAN}          SentinelAI – URL & Domain Threat Scanner${RESET}"
echo -e "${BOLD}${CYAN}======================================================================${RESET}"

scan_single_url() {
    local URL="$1"
    echo -e "\n[*] Evaluating: ${BOLD}${URL}${RESET}"

    local PAYLOAD
    PAYLOAD=$(python3 -c "import json, sys; print(json.dumps({'url': sys.argv[1]}))" "$URL")

    local RESPONSE
    RESPONSE=$(curl -s -X POST "$API_URL" \
        -H "Content-Type: application/json" \
        -d "$PAYLOAD" 2>/dev/null || echo '{"error": "connection_failed"}')

    if echo "$RESPONSE" | grep -q '"risk_level"'; then
        python3 -c "
import json, sys

data = json.loads(sys.argv[1])
score = data.get('risk_score', 0)
level = data.get('risk_level', 'unknown').upper()
domain = data.get('domain', '')
reasons = data.get('reasons', [])

color = '\033[0;32m' if level == 'LOW' else ('\033[1;33m' if level == 'SUSPICIOUS' else '\033[0;31m')
reset = '\033[0m'

print(f'    Domain:      {domain}')
print(f'    Risk Score:  {color}{score}/100 [{level}]{reset}')
if reasons:
    print('    Reasons:')
    for r in reasons:
        print(f'      - {r}')
else:
    print('    Reasons:     No suspicious features identified.')
" "$RESPONSE"
    else
        echo -e "    ${RED}[!] Error: Could not reach SentinelAI backend at ${API_URL}${RESET}"
    fi
}

if [ -f "$TARGET" ]; then
    echo "[*] Reading URL targets from file: ${TARGET}"
    while IFS= read -r line || [ -n "$line" ]; do
        LINE=$(echo "$line" | tr -d '\r' | xargs)
        [ -z "$LINE" ] && continue
        [[ "$LINE" =~ ^# ]] && continue
        scan_single_url "$LINE"
    done < "$TARGET"
else
    scan_single_url "$TARGET"
fi

echo -e "\n${BOLD}${CYAN}======================================================================${RESET}"
exit 0
