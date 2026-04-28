#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="${1:-$PWD}"

echo "[1/5] Updating apt packages"
sudo apt-get update

echo "[2/5] Installing system dependencies"
sudo apt-get install -y \
  python3 \
  python3-pip \
  python3-venv \
  curl \
  ca-certificates \
  git \
  unzip \
  libnss3 \
  libnspr4 \
  libatk1.0-0 \
  libatk-bridge2.0-0 \
  libcups2 \
  libdbus-1-3 \
  libdrm2 \
  libxkbcommon0 \
  libxcomposite1 \
  libxdamage1 \
  libxfixes3 \
  libxrandr2 \
  libgbm1 \
  libasound2t64 \
  libatspi2.0-0 \
  libxshmfence1 \
  libgtk-3-0

echo "[3/5] Creating virtual environment"
python3 -m venv "$PROJECT_DIR/.venv"

echo "[4/5] Installing Python dependencies"
"$PROJECT_DIR/.venv/bin/python" -m pip install --upgrade pip
"$PROJECT_DIR/.venv/bin/python" -m pip install -r "$PROJECT_DIR/requirements.txt"

echo "[5/5] Installing Playwright Chromium"
"$PROJECT_DIR/.venv/bin/python" -m playwright install chromium

echo "Ubuntu setup completed."
