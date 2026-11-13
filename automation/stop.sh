#!/usr/bin/env bash
# ==============================================================================
# SentinelAI – Platform Shutdown Script
# Gracefully stops backend, frontend, and active capture processes using saved PIDs.
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

BACKEND_PID_FILE="${PROJECT_ROOT}/logs/backend.pid"
FRONTEND_PID_FILE="${PROJECT_ROOT}/logs/frontend.pid"
CAPTURE_PID_FILE="${PROJECT_ROOT}/logs/capture.pid"

echo "[*] Stopping SentinelAI processes..."

# 1. Stop Backend
if [ -f "${BACKEND_PID_FILE}" ]; then
    PID=$(cat "${BACKEND_PID_FILE}")
    if kill -0 "${PID}" 2>/dev/null; then
        echo "    [*] Terminating backend process (PID: ${PID})..."
        kill -TERM "${PID}" 2>/dev/null || true
        sleep 1
        kill -9 "${PID}" 2>/dev/null || true
    fi
    rm -f "${BACKEND_PID_FILE}"
    echo "    [+] Backend stopped."
else
    echo "    [-] Backend PID file not found."
fi

# 2. Stop Frontend
if [ -f "${FRONTEND_PID_FILE}" ]; then
    PID=$(cat "${FRONTEND_PID_FILE}")
    if kill -0 "${PID}" 2>/dev/null; then
        echo "    [*] Terminating frontend process (PID: ${PID})..."
        kill -TERM "${PID}" 2>/dev/null || true
        sleep 1
        kill -9 "${PID}" 2>/dev/null || true
    fi
    rm -f "${FRONTEND_PID_FILE}"
    echo "    [+] Frontend stopped."
else
    echo "    [-] Frontend PID file not found."
fi

# 3. Stop Network Capture if running
if [ -f "${CAPTURE_PID_FILE}" ]; then
    PID=$(cat "${CAPTURE_PID_FILE}")
    if kill -0 "${PID}" 2>/dev/null; then
        echo "    [*] Terminating network capture process (PID: ${PID})..."
        kill -TERM "${PID}" 2>/dev/null || true
    fi
    rm -f "${CAPTURE_PID_FILE}"
    echo "    [+] Capture process stopped."
fi

echo "[+] All SentinelAI services stopped."
exit 0
