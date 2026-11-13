#!/usr/bin/env bash
# ==============================================================================
# SentinelAI – Automated Platform Setup Script
# Verifies environment, initializes virtual environment, installs backend
# and frontend dependencies, creates storage directories, and initializes database.
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

echo "======================================================================"
echo "          SentinelAI – Platform Automated Setup"
echo "======================================================================"
echo "[*] Project root: ${PROJECT_ROOT}"

# 1. Verify Prerequisites
echo "[*] Step 1/6: Verifying core host utilities..."

command -v python3 >/dev/null 2>&1 || {
    echo "[!] ERROR: python3 is required but not installed." >&2
    exit 1
}

command -v node >/dev/null 2>&1 || {
    echo "[!] ERROR: node (Node.js) is required for frontend build." >&2
    exit 1
}

command -v npm >/dev/null 2>&1 || {
    echo "[!] ERROR: npm is required but not installed." >&2
    exit 1
}

echo "    [+] Python: $(python3 --version)"
echo "    [+] Node:   $(node -v)"
echo "    [+] npm:    $(npm -v)"

# Optional network monitoring utilities check
if command -v tcpdump >/dev/null 2>&1; then
    echo "    [+] tcpdump: Available"
else
    echo "    [-] tcpdump: Not installed (optional for packet capture)"
fi

if command -v tshark >/dev/null 2>&1; then
    echo "    [+] tshark:  Available"
else
    echo "    [-] tshark:  Not installed (optional for Wireshark CLI parsing)"
fi

# 2. Prepare Storage and Log Directories
echo "[*] Step 2/6: Creating platform storage directories..."
mkdir -p "${PROJECT_ROOT}/database"
mkdir -p "${PROJECT_ROOT}/logs"
mkdir -p "${PROJECT_ROOT}/ml_engine/models"
mkdir -p "${PROJECT_ROOT}/ml_engine/datasets"
echo "    [+] Storage directories verified."

# 3. Environment Configuration File
echo "[*] Step 3/6: Checking environment configuration..."
if [ ! -f "${PROJECT_ROOT}/.env" ] && [ -f "${PROJECT_ROOT}/backend/.env.example" ]; then
    cp "${PROJECT_ROOT}/backend/.env.example" "${PROJECT_ROOT}/.env"
    echo "    [+] Created .env from backend/.env.example template."
else
    echo "    [+] .env configuration exists."
fi

# 4. Python Virtual Environment and Backend Dependencies
echo "[*] Step 4/6: Setting up Python virtual environment..."
VENV_PATH="${PROJECT_ROOT}/venv"

if [ ! -d "${VENV_PATH}" ]; then
    echo "    [*] Creating virtual environment at ${VENV_PATH}..."
    python3 -m venv "${VENV_PATH}"
fi

VENV_PYTHON="${VENV_PATH}/bin/python"
VENV_PIP="${VENV_PATH}/bin/pip"

echo "    [*] Installing / verifying backend dependencies..."
"${VENV_PIP}" install --quiet --upgrade pip
"${VENV_PIP}" install --quiet -r "${PROJECT_ROOT}/backend/requirements.txt"
echo "    [+] Backend Python packages installed."

# 5. Frontend Dependencies
echo "[*] Step 5/6: Installing React frontend dependencies..."
cd "${PROJECT_ROOT}/frontend"
npm install --silent
echo "    [+] Node modules installed."
cd "${PROJECT_ROOT}"

# 6. Database Table Initialization & Pre-trained Seed Model
echo "[*] Step 6/6: Initializing SQLite database and verifying models..."
"${VENV_PYTHON}" -c "
import sys
sys.path.insert(0, '${PROJECT_ROOT}')
from backend.app.database import create_tables
create_tables()
print('    [+] Database tables verified in SQLite.')
"

# Train starter seed model if missing
MODEL_PATH="${PROJECT_ROOT}/ml_engine/models/email_classifier.joblib"
if [ ! -f "${MODEL_PATH}" ] && [ -f "${PROJECT_ROOT}/ml_engine/datasets/seed_benchmark.csv" ]; then
    echo "    [*] Training starter ML classifier from seed benchmark..."
    "${VENV_PYTHON}" "${PROJECT_ROOT}/ml_engine/training/train_model.py" \
        --dataset "${PROJECT_ROOT}/ml_engine/datasets/seed_benchmark.csv" >/dev/null
    echo "    [+] Starter ML model ready."
fi

echo "======================================================================"
echo "[+] Setup completed successfully!"
echo "    To launch SentinelAI, execute: bash automation/start.sh"
echo "======================================================================"
exit 0
