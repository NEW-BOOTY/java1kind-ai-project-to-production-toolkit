#!/usr/bin/env bash
# Copyright © Devin B. Royal. All Rights Reserved.
# AI Project-to-Production Toolkit — Start Script
set -euo pipefail
PRODUCT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DATA_DIR="${HOME}/.java1kind/apt"
if [ ! -d "$DATA_DIR/venv" ]; then echo "Run ./install.sh first." && exit 1; fi
export FLASK_APP="$PRODUCT_DIR/src/app.py"
export DATABASE_URL="sqlite:///$DATA_DIR/data/app.db"
export SECRET_KEY="${SECRET_KEY:-$("$DATA_DIR/venv/bin/python3" -c 'import secrets; print(secrets.token_hex(32))')}"
export DATA_DIR="$DATA_DIR"
export PORT="5014"
"$DATA_DIR/venv/bin/python" "$PRODUCT_DIR/src/app.py" &
echo $! > "$DATA_DIR/app.pid"
sleep 2
echo "AI Project-to-Production Toolkit running at http://127.0.0.1:5014"
# Copyright © Devin B. Royal. All Rights Reserved.
