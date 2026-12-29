"""Mailwatch. Single-user, loopback-only Flask application."""
import atexit
import json
import logging
import os
from pathlib import Path
import secrets
import threading
import webbrowser

from flask import Flask, abort, jsonify, redirect, render_template, request, Response, url_for
from werkzeug.exceptions import HTTPException

from detector.analyze import LIMIT, scan_email, scan_url
from detector.gmail import Account
from detector.model import Models
from detector.storage import Store
from detector.watch import Monitor


def home_dir():
    base = Path(os.getenv("LOCALAPPDATA") or Path.home())
    return Path(os.getenv("MAILWATCH_HOME") or base / ".mailwatch").expanduser().resolve()


def create_app(directory=None, *, start=True, models=None):
    app = Flask(__name__)
    app.config.update(MAX_CONTENT_LENGTH=LIMIT+65536, MAX_FORM_MEMORY_SIZE=LIMIT+65536,
                      MAX_FORM_PARTS=8, TRUSTED_HOSTS=["127.0.0.1", "localhost", "[::1]"])
    directory = directory or home_dir()
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    store = Store(directory, os.environ.get("MAILWATCH_POSTGRES"))
    models = models or Models(directory)
    account = Account(directory)
    monitor = Monitor(store, models, account, directory)
    app.extensions.update(store=store, monitor=monitor, models=models, account=account)
    token = secrets.token_urlsafe(32)
    train_lock = threading.Lock()
    training = {"message": "", "busy": False}

    def train():
        nonlocal models
        try:
            from train import train_public
            train_public(directory, lambda message: training.update(message=message))
            trained = Models(directory)
            models = monitor.models = app.extensions["models"] = trained
            training.update(message="Training complete. New scans use the public-data models.")
        except Exception as error:
            training.update(message=f"Training failed ({type(error).__name__}). Check internet access, storage and memory. Existing models are still running.")
        finally:
            training.update(busy=False)
            train_lock.release()
    if start:
        atexit.register(monitor.close)

    @app.before_request
    def local():
        if request.headers.get("Sec-Fetch-Site") == "cross-site" and request.endpoint not in ("callback", "index", "static"):
            abort(403)
        if request.method != "GET" or request.path.startswith("/api/") or request.path in ("/history", "/statistics"):
            if request.headers.get("X-Mailwatch") != token:
                abort(403)
        if start:
            monitor.start()

    @app.after_request
    def protect(response):
        response.headers.update({
            "Content-Security-Policy": "default-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
            "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store", "X-Frame-Options": "DENY",
        })
        return response

    @app.errorhandler(HTTPException)
    def problem(exc):
        return jsonify(error="Use an email under 8 MiB." if exc.code == 413 else exc.name), exc.code

    @app.errorhandler(ValueError)
    def invalid(exc):
        return jsonify(error="Check the input format or URL."), 400

    @app.get("/")
    @app.get("/dashboard")
    @app.get("/admin")
    @app.get("/ml-dashboard")
    def index():
        return render_template("index.html", token=token)

    @app.get("/api/health")
    def health():
        return jsonify(status="ok", monitor=monitor.status()["active"])

    @app.get("/api/overview")
    def overview():
        return jsonify(stats=store.stats(), recent=store.recent(count=8),
                       monitor=monitor.status(), models=models.info, training=training.copy())

    @app.post("/api/ml/train")
    def train_models():
        if models.info["source"] == "Local labeled CSVs":
            return jsonify(error="Use train.py to replace custom models."), 409
        if not train_lock.acquire(blocking=False):
            return jsonify(error="Training is already running."), 409
        training.update(busy=True, message="Starting training")
        threading.Thread(target=train, name="public-training", daemon=True).start()
        return jsonify(training.copy()), 202

    @app.get("/api/ml/status")
    def model_status():
        return jsonify(models.info)

    @app.get("/statistics")
    def stats():
        return jsonify(store.stats())

    @app.get("/history")
    def history():
        return jsonify(store.recent(max(0, request.args.get("before", 0, type=int)),
                                    request.args.get("view", "all")))

    @app.post("/scan")
    def scan():
        current = models
        data = request.get_json() if request.is_json else request.form
        if not hasattr(data, "get"):
            abort(400)
        external = data.get("external") is True or data.get("external") == "true"
        kind, value, source = data.get("type"), data.get("value"), "Manual"
        if "file" in request.files:
            file = request.files["file"]
            if not (file.filename or "").lower().endswith(".eml"):
                return jsonify(error="Choose an .eml file."), 400
            raw = file.read(LIMIT+1)
            if len(raw) > LIMIT:
                abort(413)
            source = "Upload"
        elif not isinstance(value, str) or not value.strip():
            return jsonify(error="Enter a URL or message first."), 400
        elif kind == "email":
            raw = value.encode("utf-8")
        elif kind != "url":
            abort(400)
        if kind == "url" and source == "Manual":
            report = scan_url(value, current, external)
        else:
            if not raw.strip():
                return jsonify(error="This message is empty."), 400
            try:
                report = scan_email(raw, current, external, pasted=source == "Manual")
            except (ValueError, UnicodeError, RecursionError, LookupError, TypeError, AttributeError):
                return jsonify(error="Unable to parse this email. Try pasting the message text."), 422
        report["model_source"] = current.info["source"]
        return jsonify(store.get(store.add(report, source)))

    @app.get("/api/report/<int:ident>")
    def report_by_id(ident):
        item = store.get(ident)
        if not item:
            abort(404)
        if request.args.get("download") == "1":
            return Response(json.dumps(item, indent=2), mimetype="application/json",
                            headers={"Content-Disposition": f'attachment; filename="mailwatch-{ident}.json"'})
        return jsonify(item)

    @app.post("/api/report/<int:ident>/review")
    def change_review(ident):
        data = request.get_json()
        store.review(ident, data.get("status") if isinstance(data, dict) else None)
        return report_by_id(ident)

    @app.post("/api/monitor/<action>")
    def control(action):
        if action in ("pause", "resume"):
            monitor.pause(action == "pause")
        elif action == "check":
            monitor.wake.set()
        elif action == "disconnect":
            account.disconnect()
            monitor.states.pop("Gmail", None)
        else:
            abort(404)
        return jsonify(monitor.status())

    @app.post("/api/gmail/connect")
    def connect():
        try:
            config = None
            if "client" in request.files:
                config = json.loads(request.files["client"].read(32768))
            target = account.begin(url_for("callback", _external=True), config)
            return jsonify(url=target)
        except (ValueError, KeyError, TypeError, OSError):
            return jsonify(error="Choose a Google OAuth client JSON for a Desktop app."), 400

    @app.get("/oauth/callback")
    def callback():
        try:
            account.finish(request.args.get("state", ""), request.args.get("code", ""))
            monitor.states.pop("Gmail", None)
            monitor.pause(False)
        except Exception:
            return redirect("/?gmail=failed")
        return redirect("/?gmail=connected")

    return app


def main():
    logging.getLogger("werkzeug").disabled = True
    if os.getenv("ASK_IMAP") == "1":
        from getpass import getpass
        os.environ["IMAP_HOST"] = input("IMAP server [imap.gmail.com] ").strip() or "imap.gmail.com"
        os.environ["IMAP_USER"] = input("Email address: ").strip()
        os.environ["IMAP_PASSWORD"] = getpass("App password (hidden, for this session only): ")
    app = create_app()
    port = int(os.getenv("PORT", "5000"))
    bind = "0.0.0.0" if os.getenv("MAILWATCH_CONTAINER") == "1" else "127.0.0.1"
    address = f"http://127.0.0.1:{port}"
    print(f"Mailwatch | {address} | Keep this process running for automatic scans.", flush=True)
    monitor = app.extensions["monitor"]
    monitor.start()
    if os.getenv("OPEN_BROWSER") == "1":
        threading.Timer(1, webbrowser.open, args=(address,)).start()
    try:
        try:
            from waitress import serve
        except ImportError:
            app.run(host=bind, port=port, use_reloader=False, debug=False)
        else:
            serve(app, host=bind, port=port, threads=6)
    finally:
        monitor.close()


if __name__ == "__main__":
    main()
