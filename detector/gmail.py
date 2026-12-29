"""Google desktop OAuth and read-only Gmail history sync, one local user."""
import base64
import hashlib
import json
import os
import re
import secrets
import threading
import time

from google.oauth2.credentials import Credentials
from google.auth.transport.requests import AuthorizedSession
from google_auth_oauthlib.flow import Flow

from .analyze import LIMIT

SCOPES = ["https://www.googleapis.com/auth/gmail.readonly"]
BASE = "https://gmail.googleapis.com/gmail/v1/users/me/"


def fingerprint(*keys):
    return hashlib.sha256(json.dumps(keys).encode()).hexdigest()


def private_write(path, data):
    temp = path.with_suffix(".tmp")
    with os.fdopen(os.open(temp, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600), "w") as fh:
        fh.write(data)
    temp.replace(path)


class Account:
    def __init__(self, directory):
        self.path = directory / "gmail-token.json"
        self.client = directory / "credentials.json"
        self.pending = None
        self.lock = threading.RLock()
        self.session = None

    def begin(self, redirect, config=None):
        if not config:
            if not self.client.is_file():
                raise ValueError("Choose the Google Desktop OAuth client JSON file first.")
            config = json.loads(self.client.read_text(encoding="utf8"))
        installed = config.get("installed") if isinstance(config, dict) else None
        if not isinstance(installed, dict) or not installed.get("client_secret") or not re.fullmatch(
                r"[\w.-]+\.apps\.googleusercontent\.com", str(installed.get("client_id", ""))):
            raise ValueError("Choose a Desktop app OAuth client JSON from Google Cloud.")
        # Never use endpoints supplied in an uploaded file.
        client = {"installed": dict(client_id=installed["client_id"], client_secret=installed["client_secret"],
                                     auth_uri="https://accounts.google.com/o/oauth2/v2/auth",
                                     token_uri="https://oauth2.googleapis.com/token")}
        flow = Flow.from_client_config(client, scopes=SCOPES, redirect_uri=redirect,
                                       autogenerate_code_verifier=True)
        url, state = flow.authorization_url(access_type="offline", prompt="consent")
        with self.lock:
            self.pending = (state, time.monotonic(), flow)
        return url

    def finish(self, state, code):
        with self.lock:
            if not self.pending or not secrets.compare_digest(self.pending[0], state):
                raise ValueError("Invalid sign-in state")
            _, started, flow = self.pending
            self.pending = None
            if not code or time.monotonic() - started > 600:
                raise ValueError("Google sign-in cancelled or expired")
            flow.fetch_token(code=code, timeout=15)
            credentials = flow.credentials
            if not credentials.refresh_token:
                raise ValueError("Google did not issue an offline grant")
            private_write(self.path, credentials.to_json())
            self.session = None

    def disconnect(self):
        with self.lock:
            self.pending = None
            self.session = None
            self.path.unlink(missing_ok=True)

    def get(self, endpoint, **params):
        with self.lock:
            if not self.path.exists():
                raise InterruptedError
            if self.session is None:
                credentials = Credentials.from_authorized_user_file(str(self.path), SCOPES)
                self.session = AuthorizedSession(credentials)
            session = self.session
        response = session.get(BASE + endpoint, params=params, timeout=18, allow_redirects=False)
        if response.status_code == 404:
            return None
        response.raise_for_status()
        return response.json()


class ExpiredHistory(Exception):
    pass


def pages(get, endpoint, **params):
    while True:
        page = get(endpoint, **params)
        if page is None:
            raise ExpiredHistory("History expired")
        yield page
        if not page.get("nextPageToken"):
            return
        params["pageToken"] = page["nextPageToken"]


def sync_gmail(get, store, ingest, running=lambda: True):
    started = int(time.time())
    profile = get("profile")
    key = fingerprint("gmail", profile["emailAddress"].lower())
    checkpoint = store.read(key)
    target = profile["historyId"]
    if not checkpoint:
        store.write(key, [target, started])
        return
    cursor, previous = checkpoint
    if cursor == target:
        store.write(key, [target, started])
        return

    def handle(ident, since=None):
        if not running():
            raise InterruptedError
        if not re.fullmatch("[A-Za-z0-9_-]+", ident):
            raise ValueError("Unexpected Gmail message identifier")
        event = fingerprint(key, ident)
        if store.seen(event):
            return
        path = "messages/" + ident
        meta = get(path, format="metadata", fields="labelIds,sizeEstimate,internalDate,id")
        if meta is None or {"SENT", "DRAFT", "CHAT", "TRASH"}.intersection(meta.get("labelIds", [])):
            return
        if since is not None and int(meta.get("internalDate", since*1000)) < since*1000:
            return
        if int(meta.get("sizeEstimate", 0)) > LIMIT:
            ingest("Gmail", event, None)
            return
        message = get(path, format="raw", fields="raw")
        if message is not None:
            raw = message["raw"]
            try:
                payload = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
            except ValueError:
                payload = b""
            ingest("Gmail", event, payload)

    try:
        for page in pages(get, "history", startHistoryId=cursor, historyTypes="messageAdded", maxResults=100):
            for record in page.get("history", []):
                for change in record.get("messagesAdded", []):
                    handle(change["message"]["id"])
            target = page["historyId"]
    except ExpiredHistory:
        # Snapshot the new cursor before the recovery search to avoid losing arrivals.
        target = profile["historyId"]
        for page in pages(get, "messages", q=f"after:{previous-1}", includeSpamTrash="true", maxResults=100):
            for item in page.get("messages", []):
                handle(item["id"], previous)
    if running():
        store.write(key, [target, started])
