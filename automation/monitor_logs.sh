#!/usr/bin/env bash
# ==============================================================================
# SentinelAI – Real-Time Log Monitor & Threat Alert Streamer
# Continuously tails SentinelAI logs, detects anomalies, high-risk scans,
# and system warnings with visual highlighting.
# ==============================================================================

set -euo pipefail

LOG_FILE="${1:-./logs/sentinel.log}"

# ANSI Colors
RED="\033[0;31m"
YELLOW="\033[1;33m"
GREEN="\033[0;32m"
CYAN="\033[0;36m"
BOLD="\033[1m"
RESET="\033[0m"

echo -e "${BOLD}${CYAN}======================================================================${RESET}"
echo -e "${BOLD}${CYAN}          SentinelAI – Real-Time Security Log Monitor${RESET}"
echo -e "${BOLD}${CYAN}======================================================================${RESET}"
echo "[*] Monitoring log file: ${LOG_FILE}"

mkdir -p "$(dirname "$LOG_FILE")"
touch "$LOG_FILE"

echo "[*] Tailing log stream (Press Ctrl+C to exit)..."
echo "----------------------------------------------------------------------"

# Tail log file and apply real-time pattern matching
tail -n 20 -f "$LOG_FILE" | while IFS= read -r line; do
    if echo "$line" | grep -qiE "high|critical|phishing|alert"; then
        echo -e "${RED}${BOLD}[ALERT] ${line}${RESET}"
    elif echo "$line" | grep -qiE "suspicious|warning|softfail"; then
        echo -e "${YELLOW}[WARN]  ${line}${RESET}"
    elif echo "$line" | grep -qiE "error|exception|fail"; then
        echo -e "${RED}[ERROR] ${line}${RESET}"
    else
        echo -e "${GREEN}[INFO]${RESET}  ${line}"
    fi
done
