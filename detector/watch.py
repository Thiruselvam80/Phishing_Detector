"""Automatic, read-only mail sources. A failed poll never skips its pending events."""
import imaplib
import os
import re
import ssl
import threading
import time
from pathlib import Path

from .analyze import LIMIT, incomplete_mail, scan_email
from .gmail import fingerprint, sync_gmail
from .storage import now


def sync_imap(server, key, store, ingest, running=lambda: True):
    if server.select("INBOX", readonly=True)[0] != "OK":
        raise RuntimeError("INBOX cannot be opened")
    validity = int(server.response("UIDVALIDITY")[1][0])
    upper = int(server.response("UIDNEXT")[1][0])
    cursor = store.read(key)
    if cursor is None:
        store.write(key, [validity, upper])
        return
    # After a mailbox rebuild UIDs are incomparable. Rescan the current inbox.
    start = cursor[1] if cursor[0] == validity else 1
    if start >= upper:
        return
    status, data = server.uid("search", None, "UID", f"{start}:{upper-1}")
    if status != "OK":
        raise RuntimeError("Search failed")
    for uid in sorted(map(int, data[0].split())):
        if not running():
            raise InterruptedError
        if not start <= uid < upper:
            continue
        event = fingerprint(key, validity, uid)
        if not store.seen(event):
            status, result = server.uid("fetch", str(uid), f"(BODY.PEEK[]<0.{LIMIT+1}>)")
            if status != "OK":
                raise RuntimeError("Fetch failed")
            chunks = [part[1] for part in result if isinstance(part, tuple)]
            if chunks:
                ingest("IMAP", event, chunks[0])
            elif any(result):
                raise RuntimeError("Missing message bytes")
        store.write(key, [validity, uid+1])
    store.write(key, [validity, upper])


class Monitor:
    def __init__(self, store, models, account, directory):
        self.store, self.models, self.account = store, models, account
        self.folder = directory / "inbox"
        self.folder.mkdir(exist_ok=True, mode=0o700)
        self.interval = max(5, min(600, int(os.getenv("POLL_SECONDS", "15"))))
        self.paused = bool(store.read("paused"))
        self.wake = threading.Event()
        self.stop = threading.Event()
        self.thread = None
        self.lock = threading.Lock()
        self.states = {}
        self.host = os.getenv("IMAP_HOST", "")
        self.user = os.getenv("IMAP_USER", "")
        self.password = os.getenv("IMAP_PASSWORD", "")

    def sources(self):
        sources = {"Folder": self.files}
        if self.account.path.is_file():
            sources["Gmail"] = self.gmail
        if self.host and self.user and self.password:
            sources["IMAP"] = self.imap
        return sources

    def status(self):
        return dict(paused=self.paused, interval=self.interval, client=self.account.client.exists(),
                    folder=str(self.folder), active=bool(self.thread and self.thread.is_alive()),
                    sources={name: self.states.get(name, {"state": "Waiting"}) for name in self.sources()})

    def pause(self, value):
        self.store.write("paused", value)
        self.paused = value
        self.wake.set()

    def running(self):
        return not self.paused and not self.stop.is_set()

    def ingest(self, source, event, payload):
        if not self.running() or (source == "Gmail" and not self.account.path.exists()):
            raise InterruptedError
        if self.store.seen(event):
            return
        models = self.models
        if payload is None or len(payload) > LIMIT:
            report = incomplete_mail("Message exceeds 8 MiB. Inspect manually.")
        else:
            try:
                report = scan_email(payload, models, gmail=source == "Gmail")
            except Exception:
                # One malformed message must not block the entire queue.
                report = incomplete_mail("Message could not be analyzed. Inspect manually.")
        report["model_source"] = models.info["source"]
        ident = self.store.add(report, source, event)
        if ident and (report["score"] >= 60 or report.get("incomplete")):
            print(f"[{now()}] {source} alert #{ident} | {report['risk']} | {report['score']}/100", flush=True)

    def files(self):
        for path in self.folder.iterdir():
            if path.suffix.lower() != ".eml" or path.is_symlink() or not path.is_file():
                continue
            st = path.stat()
            if time.time() - st.st_mtime < 2:
                continue
            event = fingerprint("file", path.name, st.st_size, st.st_mtime_ns)
            if not self.store.seen(event):
                with path.open("rb") as fh:
                    self.ingest("Folder", event, fh.read(LIMIT+1))

    def gmail(self):
        sync_gmail(self.account.get, self.store, self.ingest,
                   lambda: self.running() and self.account.path.exists())

    def imap(self):
        with imaplib.IMAP4_SSL(self.host, int(os.getenv("IMAP_PORT", "993")),
                              ssl_context=ssl.create_default_context(), timeout=18) as server:
            server.login(self.user, self.password)
            sync_imap(server, fingerprint("imap", self.host, self.user), self.store,
                      self.ingest, self.running)

    def poll(self):
        for name, action in self.sources().items():
            if not self.running():
                return
            try:
                action()
                self.states[name] = dict(state="Monitoring", checked=now())
            except InterruptedError:
                continue
            except Exception as err:
                self.states[name] = dict(state="Retrying", error=type(err).__name__,
                                         checked=self.states.get(name, {}).get("checked"))
                print(f"{name} sync failed ({type(err).__name__}). Retrying.", flush=True)

    def loop(self):
        while not self.stop.is_set():
            self.wake.clear()
            self.poll()
            self.wake.wait(self.interval)

    def start(self):
        with self.lock:
            if not self.thread or not self.thread.is_alive():
                self.thread = threading.Thread(target=self.loop, name="mail-monitor", daemon=True)
                self.thread.start()

    def close(self):
        self.stop.set()
        self.wake.set()
        if self.thread:
            self.thread.join(timeout=2)
