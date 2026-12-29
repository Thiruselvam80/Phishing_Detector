"""Run against a throwaway instance on a CI loopback interface."""
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import requests
from playwright.sync_api import sync_playwright, expect

URL = "http://127.0.0.1:5176/"
with tempfile.TemporaryDirectory() as root:
    process = subprocess.Popen([sys.executable, "app.py"], env={
        **os.environ, "MAILWATCH_HOME":root, "PORT":"5176", "POLL_SECONDS":"5",
        "IMAP_HOST":"", "OPEN_BROWSER":"0", "MAILWATCH_POSTGRES":""})
    try:
        for _ in range(60):
            try:
                if requests.get(URL, timeout=2).ok:
                    break
            except requests.ConnectionError:
                pass
            time.sleep(1)
        else:
            raise RuntimeError("Server failed to start")
        with sync_playwright() as pw:
            browser = pw.chromium.launch()
            page = browser.new_page(viewport={"width":1380, "height":950})
            errors = []
            page.on("pageerror", lambda err: errors.append(str(err)))
            page.goto(URL)
            expect(page.locator("#badge")).to_have_text("Folder only")
            page.locator("#example").click()
            page.locator("#submit").click()
            expect(page.locator("#dialog")).to_be_visible()
            expect(page.locator("#body")).to_contain_text("Random Forest")
            with page.expect_download() as info:
                page.locator("#save").click()
            assert json.loads(Path(info.value.path()).read_text())["score"] >= 60
            page.locator("#closeDialog").click()
            page.locator("#connect").click()
            expect(page.locator("#dialog")).to_contain_text("Read-only")
            page.locator("#closeDialog").click()
            file = Path(root, "inbox", "test.eml")
            file.write_text("Subject: New automatic message\n\nUrgent! Enter your password immediately.")
            expect(page.locator("#rows")).to_contain_text("New automatic message", timeout=20000)
            page.get_by_role("link", name="Scan history").click()
            expect(page.locator("#rows .record")).to_have_count(2)
            page.get_by_role("link", name="Models").click()
            expect(page.locator("#modelInfo")).to_contain_text("Random Forest")
            page.set_viewport_size({"width":375, "height":820})
            page.get_by_role("link", name="Overview").click()
            assert page.locator("body").evaluate("el => el.scrollWidth <= window.innerWidth")
            assert not errors, errors
            browser.close()
    finally:
        process.terminate()
        process.wait(timeout=10)
