"""
mail_fetcher.py — macOS Mail (.emlx) watcher for FinShield AI.

Reads emails directly from the macOS Mail local store (~/Library/Mail/V10/)
without any IMAP connection. No network credentials required.

Two modes:
  - Flask module  : imported by app.py — background thread polls for new
                    .emlx files and queues them for AI analysis.
  - Standalone    : run directly (`python mail_fetcher.py`) to print the
                    latest unread email to the terminal, refreshing every 30s.

Security principles:
  - No network credentials needed — reads local files only
  - Email content lives in memory only during analysis (nothing stored)
  - Thread-safe result queue for Flask SSE streaming
"""

import email
import glob
import logging
import os
import queue
import re
import threading
import time
import uuid
from datetime import datetime
from email import policy

from bs4 import BeautifulSoup

from config import Config

logger = logging.getLogger(__name__)

# ── Shared state ──────────────────────────────────────────────────────────────
_email_queue: queue.Queue = queue.Queue(maxsize=500)

# In-memory inbox cache: uid -> analyzed result dict
_inbox_cache: dict = {}
_inbox_lock = threading.Lock()

# Paths already queued — avoid re-processing on the next poll
_seen_paths: set = set()
_seen_lock = threading.Lock()

# Monitor state
_monitor_thread: threading.Thread | None = None
_stop_event = threading.Event()
_monitor_status = {
    "running": False,
    "connected": False,   # always True while running (API compat with old IMAP version)
    "last_poll": None,
    "last_error": None,
    "emails_scanned": 0,
    "watch_folder": "",   # repurposed: shows MAIL_DIR path on the dashboard
}


# ── Public API (used by app.py) ───────────────────────────────────────────────

def get_status() -> dict:
    return dict(_monitor_status)


def get_inbox() -> list:
    """Return a snapshot of the inbox cache, newest first."""
    with _inbox_lock:
        items = list(_inbox_cache.values())
    items.sort(key=lambda x: x.get("received_at", ""), reverse=True)
    return items[: Config.MAX_INBOX_CACHE]


def add_result(result: dict):
    """Add a completed analysis result to the in-memory inbox cache."""
    uid = result.get("uid", str(uuid.uuid4()))
    with _inbox_lock:
        _inbox_cache[uid] = result
        if len(_inbox_cache) > Config.MAX_INBOX_CACHE:
            oldest = sorted(
                _inbox_cache.keys(),
                key=lambda k: _inbox_cache[k].get("received_at", "")
            )[0]
            del _inbox_cache[oldest]


def start_monitor():
    """Start the background .emlx watcher thread."""
    global _monitor_thread

    if _monitor_thread and _monitor_thread.is_alive():
        logger.info("emlx watcher already running.")
        return

    # ── Baseline snapshot ──────────────────────────────────────────────────────────
    # Mark every .emlx file that already exists on disk as "seen" so we
    # only pick up emails that ARRIVE after this moment.
    existing = glob.glob(
        os.path.join(Config.MAIL_DIR, "**/*.emlx"), recursive=True
    )
    with _seen_lock:
        _seen_paths.update(existing)
    logger.info(f"Baseline snapshot: {len(existing)} existing .emlx files marked as seen.")
    # ────────────────────────────────────────────────────────────────────────

    _stop_event.clear()
    _monitor_thread = threading.Thread(
        target=_watch_loop, name="emlx-watcher", daemon=True
    )
    _monitor_thread.start()
    _monitor_status["running"] = True
    _monitor_status["connected"] = True
    _monitor_status["watch_folder"] = Config.MAIL_DIR
    logger.info(f"emlx watcher started — scanning: {Config.MAIL_DIR}")


def stop_monitor():
    """Signal the background thread to stop."""
    _stop_event.set()
    _monitor_status["running"] = False
    _monitor_status["connected"] = False
    logger.info("emlx watcher stop requested.")


def get_email_queue() -> queue.Queue:
    return _email_queue


# ── Parsing helpers ───────────────────────────────────────────────────────────

def strip_emlx_header(raw_data: bytes) -> bytes:
    """
    .emlx files begin with a single ASCII line containing the byte-length of
    the RFC-2822 message that follows.  Example first line:  b'4321\\n'
    We parse that number and return exactly those bytes for the email parser.
    """
    try:
        first_newline = raw_data.index(b"\n")
        length_str = raw_data[:first_newline].strip()
        email_length = int(length_str)
        email_start = first_newline + 1
        return raw_data[email_start: email_start + email_length]
    except (ValueError, IndexError):
        # Fallback: skip only first line if we can't parse the length
        first_newline = raw_data.find(b"\n")
        return raw_data[first_newline + 1:] if first_newline != -1 else raw_data


def is_skip_folder(file_path: str) -> bool:
    """Return True for Sent / Drafts / Trash / Junk folders."""
    norm = file_path.lower()
    skip_keywords = [
        "/sent messages/", "/sent/",
        "/drafts/",
        "/trash/", "/deleted messages/",
        "/junk/", "/spam/",
    ]
    return any(kw in norm for kw in skip_keywords)


def clean_and_compact(html_content: str) -> str:
    """Convert HTML email body to compact plain text."""
    soup = BeautifulSoup(html_content, "html.parser")
    for tag in soup(["script", "style", "head", "title", "meta", "[document]"]):
        tag.decompose()
    raw = soup.get_text(separator="\n")
    compact = re.sub(r"\n{2,}", "\n", raw)
    return "\n".join(
        line.strip() for line in compact.splitlines() if line.strip()
    )


def extract_body(msg) -> str:
    """
    Walk the MIME tree and return the best available body text.
    Priority: text/plain  >  text/html (converted to plain text).
    Handles charset decoding safely.
    """
    plain_body = None
    html_body = None

    def _decode_part(part) -> str:
        try:
            return part.get_content()
        except Exception:
            pass
        try:
            raw = part.get_payload(decode=True)
            charset = part.get_content_charset() or "utf-8"
            return raw.decode(charset, errors="replace") if raw else ""
        except Exception:
            return ""

    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_maintype() == "multipart":
                continue
            if part.get_content_disposition() in ("attachment", "inline"):
                if part.get_filename():
                    continue
            ctype = part.get_content_type()
            if ctype == "text/plain" and plain_body is None:
                plain_body = _decode_part(part)
            elif ctype == "text/html" and html_body is None:
                html_body = clean_and_compact(_decode_part(part))
    else:
        content = _decode_part(msg)
        if msg.get_content_type() == "text/html":
            html_body = clean_and_compact(content)
        else:
            plain_body = content

    return plain_body or html_body or ""


# ── Flask background watch loop ───────────────────────────────────────────────

def _watch_loop():
    """
    Background thread — wakes every POLL_INTERVAL_SECONDS (default: 30s).

    Each cycle:
      1. Scan MAIL_DIR for .emlx files not in _seen_paths.
      2. If a new file exists  → parse + queue it for AI analysis (1 email per cycle).
      3. If no new file found  → log and go back to sleep.
    """
    mail_dir = Config.MAIL_DIR
    interval = Config.POLL_INTERVAL_SECONDS
    logger.info(f"emlx watch loop started — checking every {interval}s | dir: {mail_dir}")

    while not _stop_event.is_set():
        try:
            all_files = glob.glob(
                os.path.join(mail_dir, "**/*.emlx"), recursive=True
            )

            if not all_files:
                logger.warning(f"No .emlx files found under: {mail_dir}")
            else:
                # Filter out Sent / Drafts / Trash / Junk
                candidates = [f for f in all_files if not is_skip_folder(f)]
                # Newest file first
                candidates.sort(key=os.path.getmtime, reverse=True)

                # Collect ALL new files not yet seen (oldest-first so they're
                # analyzed in arrival order)
                with _seen_lock:
                    new_files = [f for f in reversed(candidates) if f not in _seen_paths]

                if new_files:
                    logger.info(
                        f"[{datetime.now().strftime('%H:%M:%S')}] "
                        f"{len(new_files)} new email(s) found — processing one by one."
                    )
                    for new_file in new_files:
                        logger.info(f"  → Analyzing: {os.path.basename(new_file)}")
                        _process_emlx(new_file)
                else:
                    logger.info(f"[{datetime.now().strftime('%H:%M:%S')}] No new emails. Next check in {interval}s.")

            _monitor_status["last_poll"] = datetime.now().isoformat()

        except Exception as e:
            logger.error(f"Watch loop error: {e}")
            _monitor_status["last_error"] = str(e)

        # Sleep in 0.5s steps so stop_event is responsive
        interval = Config.POLL_INTERVAL_SECONDS  # re-read in case updated at runtime
        for _ in range(interval * 2):
            if _stop_event.is_set():
                break
            time.sleep(0.5)

    _monitor_status["running"] = False
    _monitor_status["connected"] = False
    logger.info("emlx watch loop exited.")


def _process_emlx(file_path: str):
    """Parse one .emlx file and push it onto the analysis queue."""
    try:
        with open(file_path, "rb") as fh:
            raw_data = fh.read()

        email_bytes = strip_emlx_header(raw_data)
        msg = email.message_from_bytes(email_bytes, policy=policy.default)

        body = extract_body(msg)
        if not body.strip():
            logger.debug(f"Skipping (no readable body): {file_path}")
            with _seen_lock:
                _seen_paths.add(file_path)
            return

        received_at = msg.get("Date", datetime.now().isoformat())
        internal_uid = str(uuid.uuid4())

        _email_queue.put_nowait({
            "uid": internal_uid,
            "raw": email_bytes,
            "received_at": received_at,
            "filename": os.path.basename(file_path),
        })

        _monitor_status["emails_scanned"] += 1
        _monitor_status["last_poll"] = datetime.now().isoformat()
        _monitor_status["last_error"] = None

        with _seen_lock:
            _seen_paths.add(file_path)

        logger.info(
            f"Queued emlx for analysis: {os.path.basename(file_path)} "
            f"| from={msg.get('from', '?')} | subject={msg.get('subject', '?')}"
        )

    except Exception as e:
        logger.error(f"Failed to process {file_path}: {e}")
        _monitor_status["last_error"] = str(e)


# ── Standalone mode — print latest unread email to terminal ───────────────────

def _standalone_monitor():
    """
    Run as a standalone script: prints the latest 1 unread email to the
    terminal and refreshes every 30 seconds.  Press Ctrl+C to stop.
    """
    mail_dir = os.path.expanduser("~/Library/Mail/V10/")

    while True:
        os.system("clear")
        print("─── FinShield: Latest Unread Email ──────────────────────")
        print(f"Refreshing every 30s  |  Last check: {time.strftime('%H:%M:%S')}\n")

        all_files = glob.glob(os.path.join(mail_dir, "**/*.emlx"), recursive=True)

        if not all_files:
            print(f"[ERROR] No .emlx files found under: {mail_dir}")
        else:
            candidates = [f for f in all_files if not is_skip_folder(f)]
            candidates.sort(key=os.path.getmtime, reverse=True)

            found = False
            for file_path in candidates:
                try:
                    with open(file_path, "rb") as fh:
                        raw_data = fh.read()

                    email_bytes = strip_emlx_header(raw_data)
                    msg = email.message_from_bytes(email_bytes, policy=policy.default)
                    body = extract_body(msg)

                    if not body.strip():
                        continue

                    print(f"FROM:    {msg.get('from', '(Unknown)')}")
                    print(f"DATE:    {msg.get('date', '(Unknown)')}")
                    print(f"SUBJECT: {msg.get('subject', '(No Subject)')}")
                    print("─" * 40)
                    print(body[:1500])
                    print("─" * 40)
                    found = True
                    break

                except Exception:
                    continue

            if not found:
                print("No readable emails found in inbox folders.")

        try:
            time.sleep(30)
        except KeyboardInterrupt:
            print("\nMonitoring stopped.")
            break


if __name__ == "__main__":
    _standalone_monitor()