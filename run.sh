#!/usr/bin/env bash
set -e

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
cd "$DIR"

# Locate virtual environment
if [ -x "$DIR/.venv/bin/python3" ]; then
    PYTHON_BIN="$DIR/.venv/bin/python3"
elif [ -x "$DIR/venv/bin/python3" ]; then
    PYTHON_BIN="$DIR/venv/bin/python3"
elif [ -x "$HOME/Documents/Code/bot_env/bin/python3" ]; then
    PYTHON_BIN="$HOME/Documents/Code/bot_env/bin/python3"
elif [ -x "$HOME/bot_env/bin/python3" ]; then
    PYTHON_BIN="$HOME/bot_env/bin/python3"
else
    PYTHON_BIN="python3"
fi

echo "🛡️ Starting CyberSec Telegram Bot using $PYTHON_BIN..."
exec "$PYTHON_BIN" bot.py
