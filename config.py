"""
config.py — Secure configuration loader for FinShield AI.
Settings are loaded from environment variables / .env file.
NEVER hardcode credentials in this file.
"""
import os
from dotenv import load_dotenv

# Load .env from project root if it exists
load_dotenv(dotenv_path=os.path.join(os.path.dirname(__file__), ".env"))


class Config:
    # ── macOS Mail (.emlx) Settings ───────────────────────────────────────────
    # Root of the macOS Mail local store. Adjust V10 -> V9/V8 if needed.
    MAIL_DIR: str = os.path.expanduser(os.getenv("MAIL_DIR", "~/Library/Mail/V10"))

    # ── Folder Watcher (kept for manual .eml upload via dashboard) ──────────
    WATCH_FOLDER: str = os.path.expanduser(os.getenv("WATCH_FOLDER", "~/Downloads"))

    # ── Polling ────────────────────────────────────────────────────────────────
    POLL_INTERVAL_SECONDS: int = int(os.getenv("POLL_INTERVAL_SECONDS", "30"))

    # ── Ollama ─────────────────────────────────────────────────────────────────
    OLLAMA_API_URL: str = os.getenv("OLLAMA_API_URL", "http://localhost:11434/api/generate")
    OLLAMA_MODEL: str   = os.getenv("OLLAMA_MODEL", "gemma3:4b")

    # ── App ────────────────────────────────────────────────────────────────────
    MAX_INBOX_CACHE: int = int(os.getenv("MAX_INBOX_CACHE", "100"))
    FLASK_PORT: int      = int(os.getenv("FLASK_PORT", "5000"))
    FLASK_DEBUG: bool    = os.getenv("FLASK_DEBUG", "false").lower() == "true"

    @classmethod
    def update(cls, **kwargs):
        """Safely update config values at runtime (does not persist to .env)."""
        allowed = {
            "WATCH_FOLDER", "MAIL_DIR", "POLL_INTERVAL_SECONDS",
            "OLLAMA_MODEL", "MAX_INBOX_CACHE",
        }
        for key, value in kwargs.items():
            if key in allowed:
                setattr(cls, key, value)
