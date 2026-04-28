#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SITES_FILE="${1:-$PROJECT_DIR/sites.txt}"
OUT_DIR="${2:-$PROJECT_DIR/reports}"
TIMEOUT="${3:-30}"

if [[ ! -x "$PROJECT_DIR/.venv/bin/python" ]]; then
  echo "Virtualenv not found. Run ./install_ubuntu.sh first."
  exit 1
fi

cd "$PROJECT_DIR"
"$PROJECT_DIR/.venv/bin/python" audit.py \
  --sites "$SITES_FILE" \
  --out "$OUT_DIR" \
  --timeout "$TIMEOUT" \
  --mobile \
  --desktop
