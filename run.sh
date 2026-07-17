#!/usr/bin/env bash
# FinShield AI — run.sh
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR"

# ── Activate virtualenv ──────────────────────────────────────────────────────
if [ -d "venv" ]; then
    source venv/bin/activate
else
    echo " Creating virtual environment..."
    python3 -m venv venv
    source venv/bin/activate
fi

# ── Install / update dependencies ────────────────────────────────────────────
pip install -q -r requirements.txt

# ── Set up .env if it doesn't exist ──────────────────────────────────────────
if [ ! -f ".env" ]; then
    if [ -f ".env.example" ]; then
        cp .env.example .env
        echo ""
        echo "╔══════════════════════════════════════════════════════════════╗"
        echo "║  FIRST-TIME SETUP REQUIRED                                  ║"
        echo "║                                                              ║"
        echo "║  A .env  file has been created from .env.example.           ║"
        echo "║  Please edit it and fill in your real IMAP credentials:     ║"
        echo "║                                                              ║"
        echo "║    nano .env   (or open in your editor)                     ║"
        echo "║                                                              ║"
        echo "║  For Gmail, use an App Password:                            ║"
        echo "║  Google Account → Security → App Passwords                  ║"
        echo "╚══════════════════════════════════════════════════════════════╝"
        echo ""
    fi
fi

# ── Start Ollama if not running ───────────────────────────────────────────────
if ! curl -s http://localhost:11434/ > /dev/null 2>&1; then
    echo "  Starting Ollama in background..."
    OLLAMA_HOST=127.0.0.1:11434 ollama serve > /dev/null 2>&1 &
    sleep 3
fi

# ── Launch Flask ──────────────────────────────────────────────────────────────
echo ""
echo "  FinShield AI starting on http://localhost:8080"
echo ""
python app.py
