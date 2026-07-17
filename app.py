"""
app.py — FinShield AI: Offline Email Phishing Monitor
Flask application with:
  - Local folder watching (drop .eml files into watch_emails/)
  - Server-Sent Events for real-time dashboard updates
  - In-memory only — no email content written to disk
"""

import json
import logging
import os
import threading
import time
import uuid
from datetime import datetime

from flask import Flask, Response, jsonify, render_template, request, stream_with_context
from werkzeug.utils import secure_filename

import analyzer
import mail_fetcher
from config import Config

# ── Setup ─────────────────────────────────────────────────────────────────────
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger(__name__)

app = Flask(__name__)

# ── SSE subscribers ───────────────────────────────────────────────────────────
import queue as _queue_module

_sse_clients: list = []
_sse_lock = threading.Lock()


def _broadcast_sse(event_type: str, data: dict):
    """Push an event to all connected SSE clients."""
    payload = f"event: {event_type}\ndata: {json.dumps(data)}\n\n"
    dead = []
    with _sse_lock:
        for q in _sse_clients:
            try:
                q.put_nowait(payload)
            except Exception:
                dead.append(q)
        for q in dead:
            _sse_clients.remove(q)


# ── Background scan worker ────────────────────────────────────────────────────
def _scan_worker():
    """
    Continuously drains the mail_fetcher queue.
    Calls analyzer.analyze_raw() on each raw email (fully in-memory).
    Pushes results to the inbox cache and SSE clients.
    """
    eq = mail_fetcher.get_email_queue()
    while True:
        try:
            item = eq.get(timeout=2)
            uid = item["uid"]
            raw = item["raw"]
            received_at = item.get("received_at", datetime.now().isoformat())
            filename = item.get("filename", "")

            try:
                analyzer.ensure_ollama_running()
                result = analyzer.analyze_raw(raw)
            except Exception as e:
                logger.error(f"Analysis failed for {filename or uid}: {e}")
                result = {
                    "status": "Error",
                    "sender": "Unknown",
                    "subject": "Unknown",
                    "domain_trusted": False,
                    "threat_reasons": [f"Internal analysis error: {e}"],
                    "clarification": None,
                }

            result["uid"] = uid
            result["received_at"] = received_at
            result["scanned_at"] = datetime.now().isoformat()
            if filename:
                result["filename"] = filename

            mail_fetcher.add_result(result)
            _broadcast_sse("email_scanned", result)
            eq.task_done()

        except _queue_module.Empty:
            continue
        except Exception as e:
            logger.error(f"Scan worker error: {e}")


# Start the scan worker thread immediately
_scan_thread = threading.Thread(target=_scan_worker, name="scan-worker", daemon=True)
_scan_thread.start()

# Auto-start folder watcher on launch
logger.info(f"Auto-starting emlx watcher — {Config.MAIL_DIR}")
mail_fetcher.start_monitor()


# ── Routes ────────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/status")
def api_status():
    """Monitor health check."""
    status = mail_fetcher.get_status()
    status["watch_folder"]  = os.path.abspath(Config.WATCH_FOLDER)
    status["poll_interval"] = Config.POLL_INTERVAL_SECONDS
    status["ollama_model"]  = Config.OLLAMA_MODEL
    return jsonify(status)


@app.route("/api/inbox")
def api_inbox():
    """Return the current in-memory inbox snapshot."""
    return jsonify(mail_fetcher.get_inbox())


@app.route("/api/monitor/start", methods=["POST"])
def api_monitor_start():
    mail_fetcher.start_monitor()
    return jsonify({"ok": True, "message": "Folder watcher started.", "watch_folder": os.path.abspath(Config.WATCH_FOLDER)})


@app.route("/api/monitor/stop", methods=["POST"])
def api_monitor_stop():
    mail_fetcher.stop_monitor()
    return jsonify({"ok": True, "message": "Folder watcher stopped."})


@app.route("/api/settings", methods=["GET", "POST"])
def api_settings():
    """
    GET  — return current settings
    POST — update config at runtime
    """
    if request.method == "GET":
        return jsonify({
            "mail_dir":      Config.MAIL_DIR,
            "poll_interval": Config.POLL_INTERVAL_SECONDS,
            "ollama_model":  Config.OLLAMA_MODEL,
        })

    data = request.get_json(force=True, silent=True) or {}
    was_running = mail_fetcher.get_status()["running"]

    if was_running:
        mail_fetcher.stop_monitor()
        time.sleep(1)

    Config.update(
        MAIL_DIR=data.get("mail_dir", Config.MAIL_DIR),
        POLL_INTERVAL_SECONDS=int(data.get("poll_interval", Config.POLL_INTERVAL_SECONDS)),
        OLLAMA_MODEL=data.get("ollama_model", Config.OLLAMA_MODEL),
    )
    analyzer.OLLAMA_MODEL = Config.OLLAMA_MODEL
    analyzer.OLLAMA_API_URL = Config.OLLAMA_API_URL

    if was_running:
        mail_fetcher.start_monitor()

    return jsonify({"ok": True, "message": "Settings updated."})


@app.route("/api/stream")
def api_stream():
    """Server-Sent Events stream — push new scan results to the browser in real time."""
    client_queue = _queue_module.Queue(maxsize=100)
    with _sse_lock:
        _sse_clients.append(client_queue)

    def generate():
        yield "event: connected\ndata: {}\n\n"
        try:
            while True:
                try:
                    msg = client_queue.get(timeout=25)
                    yield msg
                except _queue_module.Empty:
                    yield ": heartbeat\n\n"
        except GeneratorExit:
            pass
        finally:
            with _sse_lock:
                try:
                    _sse_clients.remove(client_queue)
                except ValueError:
                    pass

    return Response(
        stream_with_context(generate()),
        mimetype="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )


# ── Manual .eml upload (kept for convenience) ─────────────────────────────────
@app.route("/api/analyze", methods=["POST"])
def analyze_email():
    if "file" not in request.files:
        return jsonify({"error": "No file uploaded"}), 400

    file = request.files["file"]
    if file.filename == "":
        return jsonify({"error": "No selected file"}), 400

    if not file.filename.endswith(".eml"):
        return jsonify({"error": "Only .eml files are supported"}), 400

    # Read into memory — never write to disk
    raw_bytes = file.read()

    try:
        analyzer.ensure_ollama_running()
        result = analyzer.analyze_raw(raw_bytes)
        result["uid"] = str(uuid.uuid4())
        result["received_at"] = datetime.now().isoformat()
        result["scanned_at"] = datetime.now().isoformat()
        result["source"] = "manual_upload"
        mail_fetcher.add_result(result)
        _broadcast_sse("email_scanned", result)
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500



if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8080)