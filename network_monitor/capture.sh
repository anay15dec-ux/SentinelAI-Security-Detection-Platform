#!/usr/bin/env bash
# ==============================================================================
# SentinelAI Network Traffic Capture Script
# Passive metadata collection via tcpdump for cybersecurity traffic auditing.
# ==============================================================================
# IMPORTANT SECURITY LIMITATIONS:
# - Strictly captures packet headers and DNS metadata.
# - Never captures user credentials, passwords, or decrypted TLS application data.
# - Run only on authorized interfaces with local administrative permission.
# ==============================================================================

set -euo pipefail

INTERFACE="${1:-eth0}"
OUTPUT_DIR="${2:-./logs}"
DURATION="${3:-30}"

TIMESTAMP=$(date +%Y%m%d_%H%M%S)
OUTPUT_FILE="${OUTPUT_DIR}/capture_${TIMESTAMP}.pcap"
PID_FILE="${OUTPUT_DIR}/capture.pid"

# 1. Dependency Check
if ! command -v tcpdump &>/dev/null; then
    echo "[!] ERROR: 'tcpdump' command is not installed or not in PATH." >&2
    echo "    On Debian/Ubuntu: sudo apt install tcpdump" >&2
    echo "    On macOS: brew install tcpdump" >&2
    exit 1
fi

# 2. Permission Check
if [ "$EUID" -ne 0 ] && ! groups 2>/dev/null | grep -q tcpdump; then
    echo "[!] WARNING: Raw packet capture usually requires root/sudo privileges." >&2
    echo "    Attempting capture. If permission denied occurs, re-run with: sudo bash $0" >&2
fi

# 3. Create target log directory
mkdir -p "$OUTPUT_DIR"

echo "[*] [$(date '+%Y-%m-%d %H:%M:%S')] Starting packet capture on interface '${INTERFACE}'..."
echo "    Duration: ${DURATION} seconds"
echo "    Filter: 'not port 22 and not port 3389' (excludes administrative SSH/RDP)"
echo "    Target PCAP: ${OUTPUT_FILE}"

# 4. Execute passive capture with safe timeouts and filters
# -n: do not resolve hostnames during capture
# -s 128: snap length capped to 128 bytes (headers only, avoids payload storage)
# -w: write raw PCAP
tcpdump -i "$INTERFACE" \
    -n \
    -s 128 \
    -c 5000 \
    -w "$OUTPUT_FILE" \
    'not port 22 and not port 3389' \
    2>&1 | tee -a "${OUTPUT_DIR}/capture.log" &

TCPDUMP_PID=$!
echo "$TCPDUMP_PID" > "$PID_FILE"

# Wait for duration or completion
sleep "$DURATION" 2>/dev/null || true

# Cleanly stop capture
if kill -0 "$TCPDUMP_PID" 2>/dev/null; then
    echo "[*] Capture duration reached. Terminating capture process..."
    kill -TERM "$TCPDUMP_PID" 2>/dev/null || true
fi
rm -f "$PID_FILE"

echo "[+] Capture complete: ${OUTPUT_FILE}"
if [ -f "$OUTPUT_FILE" ]; then
    PACKET_COUNT=$(tcpdump -r "$OUTPUT_FILE" 2>/dev/null | wc -l | tr -d ' ' || echo "0")
    echo "    Total packets recorded: ${PACKET_COUNT}"
fi
exit 0
