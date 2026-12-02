#!/usr/bin/env bash
# ==============================================================================
# SentinelAI – Platform Startup Script
# Spawns FastAPI backend and Vite frontend development server, manages PID files,
# checks service health, and outputs URLs.
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

BACKEND_PID_FILE="${PROJECT_ROOT}/logs/backend.pid"
FRONTEND_PID_FILE="${PROJECT_ROOT}/logs/frontend.pid"
VENV_PYTHON="${PROJECT_ROOT}/venv/bin/python"

mkdir -p "${PROJECT_ROOT}/logs"

echo "======================================================================"
echo "          Starting SentinelAI Security Detection Platform"
echo "======================================================================"

BACKEND_HOST="${APP_HOST:-127.0.0.1}"
BACKEND_PORT="${APP_PORT:-8010}"
FRONTEND_PORT="${FRONTEND_PORT:-5173}"

# 1. Check if backend is already running
if [ -f "${BACKEND_PID_FILE}" ]; then
    OLD_PID=$(cat "${BACKEND_PID_FILE}")
    if kill -0 "${OLD_PID}" 2>/dev/null; then
        echo "[!] Backend is already running (PID: ${OLD_PID})."
    else
        rm -f "${BACKEND_PID_FILE}"
    fi
fi

# 2. Check if frontend is already running
if [ -f "${FRONTEND_PID_FILE}" ]; then
    OLD_PID=$(cat "${FRONTEND_PID_FILE}")
    if kill -0 "${OLD_PID}" 2>/dev/null; then
        echo "[!] Frontend is already running (PID: ${OLD_PID})."
    else
        rm -f "${FRONTEND_PID_FILE}"
    fi
fi

# 3. Start Backend if not running
if [ ! -f "${BACKEND_PID_FILE}" ]; then
    echo "[*] Launching FastAPI backend server on http://localhost:${BACKEND_PORT}..."
    cd "${PROJECT_ROOT}"
    nohup "${VENV_PYTHON}" -m uvicorn backend.app.main:app \
        --host "${BACKEND_HOST}" \
        --port "${BACKEND_PORT}" \
        --log-level info \
        >> "${PROJECT_ROOT}/logs/backend.log" 2>&1 &

    BACKEND_PID=$!
    echo "${BACKEND_PID}" > "${BACKEND_PID_FILE}"
    echo "    [+] Backend started with PID ${BACKEND_PID}."
fi

# 4. Start Frontend if not running
if [ ! -f "${FRONTEND_PID_FILE}" ]; then
    echo "[*] Launching React Vite frontend dev server on http://localhost:${FRONTEND_PORT}..."
    cd "${PROJECT_ROOT}/frontend"
    nohup npm run dev -- --host 0.0.0.0 --port "${FRONTEND_PORT}" >> "${PROJECT_ROOT}/logs/frontend.log" 2>&1 &
    FRONTEND_PID=$!
    echo "${FRONTEND_PID}" > "${FRONTEND_PID_FILE}"
    echo "    [+] Frontend started with PID ${FRONTEND_PID}."
fi

# 5. Wait for Backend Health Check
echo "[*] Waiting for backend service readiness on port ${BACKEND_PORT}..."
MAX_RETRIES=15
COUNT=0
HEALTHY=0

while [ "$COUNT" -lt "$MAX_RETRIES" ]; do
    if curl -s "http://localhost:${BACKEND_PORT}/api/health" | grep -q '"status":"ok"'; then
        HEALTHY=1
        break
    fi
    sleep 1
    COUNT=$((COUNT + 1))
done

echo "======================================================================"
if [ "$HEALTHY" -eq 1 ]; then
    echo "[+] SentinelAI services are LIVE and healthy!"
    echo "    * Frontend Dashboard: http://localhost:${FRONTEND_PORT}"
    echo "    * Backend REST API:   http://localhost:${BACKEND_PORT}"
    echo "    * Swagger API Docs:   http://localhost:${BACKEND_PORT}/docs"
    echo "    * Logs directory:     ${PROJECT_ROOT}/logs"
    echo "----------------------------------------------------------------------"
    echo "To stop all services, run: bash automation/stop.sh"
else
    echo "[-] WARNING: Health check timed out. Check ${PROJECT_ROOT}/logs/backend.log for errors."
fi
echo "======================================================================"
exit 0
