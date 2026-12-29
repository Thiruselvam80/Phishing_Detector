"""Bounded, offline MIME/HTML inspection. Never execute files or visit links."""
import re
import os
import unicodedata
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from pathlib import PurePath

from . import intel
from .model import LINKS, normalize, features

LIMIT = 8 * 1024 * 1024
MAX_LINKS = 30
ACTIVE = {"exe", "dll", "cmd", "vbs", "vbe", "bat", "msi", "lnk", "js", "jse",
          "ps1", "scr", "hta", "jar", "iso", "img", "com", "reg", "wsf"}
CAUTION = {"docm", "xlsm", "pptm", "html", "htm", "svg", "zip", "rar", "7z", "gz", "eml"}
INVISIBLE = re.compile("[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")


def short(s):
    return " ".join(INVISIBLE.sub("", str(s)).split())[:120]


def domain(s):
    address = parseaddr(str(s))[1]
    return short(address.rsplit("@", 1)[1].lower()) if "@" in address else ""


class Extractor(HTMLParser):
    def __init__(self):
        super().__init__()
        self.text = []
        self.links = []
        self.anchor = None
        self.mismatch = self.hidden = self.form = False

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        style = re.sub(r"\s", "", attrs.get("style") or "").lower()
        self.hidden |= "font-size:0" in style
        self.form |= tag == "form"
        if tag == "a":
            link = (attrs.get("href") or "").strip()
            if link.startswith("//"):
                link = "https:" + link
            self.anchor = link, len(self.text)
            if link.lower().startswith(("http:", "https:", "www.")):
                self.links.append(link)

    def handle_data(self, data):
        self.text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self.anchor:
            href, idx = self.anchor
            label = "".join(self.text[idx:]).strip()
            if re.match(r"(?i)^(?:https?://|www\.|[a-z0-9.-]+\.[a-z]{2,}(?:/|$))", label):
                try:
                    self.mismatch |= normalize(label)[1].removeprefix("www.") != normalize(href)[1].removeprefix("www.")
                except ValueError:
                    self.mismatch = True
            self.anchor = None


def link_reports(urls, models, external=False):
    valid, rows = [], []
    incomplete = False
    for raw in dict.fromkeys(urls):
        if len(rows) == MAX_LINKS:
            incomplete = True
            break
        try:
            url, host = normalize(raw)
            row = features(url)
        except ValueError:
            incomplete = True
            continue
        valid.append((url, host))
        rows.append(row)
    reports = []
    for i, ((url, host), row, (ml, why)) in enumerate(zip(valid, rows, models.score_urls(rows))):
        flags = []
        if row[7]:
            flags.append("User information obscures the destination")
        if row[6]:
            flags.append("IP address in place of a domain")
        if row[8] >= 3:
            flags.append("Several account or sign-in terms")
        if row[13]:
            flags.append("Internationalized domain")
        if row[2] >= 3:
            flags.append("Deeply nested host")
        if row[9] >= 3:
            flags.append("Heavy URL encoding")
        if row[5]:
            flags.append("Unencrypted HTTP")
        score = round(.8 * ml) + min(20, len(flags) * 6)
        if row[7] or row[8] >= 3 or (row[6] and row[8]):
            score = max(score, 70)
        if row[6] or row[13] or row[9] >= 3:
            score = max(score, 35)
        reputation = intel.lookup(url, host) if external and i < 3 else {}
        if "Malicious" in reputation.values():
            score = 100
        elif "Suspicious" in reputation.values():
            score = max(65, score)
        reports.append(dict(host=host, score=score, ml=ml, explanation=why,
                            indicators=flags, reputation=reputation))
    return sorted(reports, key=lambda link: -link["score"]), incomplete


def result(kind, title, score, evidence, **extra):
    score = min(100, int(score))
    risk = "Critical" if score >= 80 else "High" if score >= 60 else "Medium" if score >= 30 else "Low"
    advice = ("Do not open links or attachments. Verify the request using a known contact."
              if score >= 60 else "Check the sender and destination independently before acting."
              if score >= 30 else "Few signals detected. Treat unexpected requests cautiously.")
    return dict(type=kind, title=short(title), score=score, risk=risk, details=evidence,
                advice=advice, **extra)


def incomplete_mail(reason):
    return result("email", "Manual review needed", 35, [reason], incomplete=True)


def scan_url(raw, models, external=False):
    url, host = normalize(raw)
    links, _ = link_reports([url], models, external)
    return result("url", host, links[0]["score"], links[0]["indicators"], links=links)


def auth_results(msg, gmail):
    headers = msg.get_all("Authentication-Results", [])
    first = str(headers[0])[:12000] if headers else ""
    origin = first.partition(";")[0].strip().lower()
    source = "Gmail header" if gmail and origin == "mx.google.com" else "Unverified header"
    if not first:
        source = "No header"
    auth = {}
    for name in ("spf", "dkim", "dmarc"):
        values = re.findall(r"(?i)\b" + name + r"\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror|policy)\b", first)
        auth[name.upper()] = ", ".join(dict.fromkeys(v.lower() for v in values)) or "unknown"
    return auth, source


def scan_email(raw, models, external=False, gmail=False, pasted=False):
    if len(raw) > LIMIT:
        return incomplete_mail("Message exceeds 8 MiB. Content was not scanned.")
    if not raw.strip():
        raise ValueError("The email is empty.")
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    if pasted and not any(msg.get(k) for k in ("From", "Subject", "To", "MIME-Version", "Content-Type", "Reply-To")):
        # Plain text such as 'Reminder: ...' can otherwise be swallowed as a header.
        msg = BytesParser(policy=policy.default).parsebytes(b"\n" + raw)
    sender, reply = domain(msg.get("From", "")), domain(msg.get("Reply-To", ""))
    auth, source = auth_results(msg, gmail)
    evidence, files, texts, urls = [], [], [], []
    points = 0
    incomplete = mismatch = hidden = form = False
    risky_file = caution_file = False
    for i, part in enumerate(msg.walk()):
        if i >= 100:
            incomplete = True
            break
        filename = part.get_filename()
        mime = part.get_content_type()
        if filename or part.get_content_disposition() == "attachment" or mime == "message/rfc822" or (
                not part.is_multipart() and mime not in ("text/plain", "text/html")):
            name = str(filename or "unnamed")
            ext = PurePath(name.strip(" .").lower()).suffix.lstrip(".")
            payload = part.get_payload(decode=True) or b""
            active = (ext in ACTIVE or bool(INVISIBLE.search(name)) or payload.startswith(b"MZ")
                      or mime in ("application/x-msdownload", "application/x-dosexec", "application/x-sh"))
            caution = ext in CAUTION or payload.startswith(b"PK\x03\x04") and ext not in ("docx", "xlsx", "pptx")
            risky_file |= active
            caution_file |= caution
            files.append(dict(extension=short(ext)[:12] or "unknown", mime=short(mime),
                              size=len(payload), flag="Active content" if active else
                              "Inspect manually" if caution else "Metadata only"))
            continue
        if part.is_multipart():
            continue
        try:
            body = part.get_content()
        except (LookupError, UnicodeError, KeyError, ValueError):
            body = (part.get_payload(decode=True) or b"").decode("utf8", "replace")
            incomplete = True
        if len(body) > 250000:
            incomplete = True
            body = body[:250000]
        if mime == "text/html" or re.search(r"(?i)<(?:a\s|html\b|body\b|form\b)", body):
            parser = Extractor()
            parser.feed(body)
            parser.close()
            mismatch |= parser.mismatch
            hidden |= parser.hidden
            form |= parser.form
            body = " ".join(parser.text)
            urls.extend(parser.links)
        texts.append(body)
        urls.extend(x.rstrip(".,;:!)]}") for x in LINKS.findall(body))
    subject = str(msg.get("Subject", ""))
    if len(subject) > 4096:
        incomplete = True
    subject = subject[:4096]
    urls.extend(x.rstrip(".,;:!)]}") for x in LINKS.findall(subject))
    content = unicodedata.normalize("NFKC", subject + "\n" + "\n".join(texts))
    content = " ".join(INVISIBLE.sub("", content).lower().split())
    if not content and not files:
        return incomplete_mail("No readable message body or subject.")
    links, partial = link_reports(urls, models, external)
    incomplete |= partial
    ml, terms = models.score_text(content)
    if ml is not None:
        points = max(0, round((ml - 42) * 1.12))
    ask = re.search(r"\b(enter|confirm|send|share|reply|provide|verify|submit|forward|type|validate|update|entering)\b.{0,52}\b(password|pin|passcode|otp|verification code|recovery phrase|seed phrase|card (?:number|details)|credentials|bank details|login details)\b", content)
    warning = re.search(r"(?:never|do not|don't|will not) (?:ask|share|send|provide|give|enter)", content)
    urgent = re.search(r"\b(urgent|immediately|act now|final (?:notice|warning)|within \d+ hours|expires today|right away)\b", content)
    lure = re.search(r"\b(verify your (?:account|identity)|account (?:will be |has been |is )?(?:blocked|locked|suspended|restricted|closed)|avoid (?:suspension|deactivation)|unusual activity|lose access|claim your (?:prize|reward))\b", content)
    money = re.search(r"\b(gift cards?|wire transfer|transfer funds|new (?:bank account|beneficiary)|pay (?:a |the )?(?:registration |customs |small )?fee)\b", content)
    action = re.search(r"\b(click (?:here|the link)|sign in|log in|scan the qr|enable macros)\b", content)
    for condition, weight, note in (
        (ask and not warning, 65, "Request for credentials or sensitive financial details"),
        (urgent, 12, "Time pressure or immediate action requested"),
        (lure, 24, "Account threat or prize claim"),
        (action, 10, "Prompt to sign in, click or enable content"),
        (money, 38, "Unusual payment or transfer request"),
        (reply and sender and sender != reply, 30, "Reply-To and sender domains differ"),
        (len(msg.get_all("From", [])) > 1, 40, "Multiple From headers"),
        (mismatch, 65, "Displayed link and actual destination differ"),
        (form, 30, "Embedded HTML form"),
        (hidden, 12, "Hidden text formatting"),
        (risky_file, 85, "Executable, disguised or active attachment"),
        (caution_file, 30, "Archive, macro-capable or interactive attachment"),
    ):
        if condition:
            points += weight
            evidence.append(note)
    for key, value in auth.items():
        if "fail" in value:
            points += 32 if key == "DMARC" else 15
            evidence.append(f"{key} failure reported in authentication header")
    if links:
        worst = links[0]["score"]
        if worst >= 30:
            evidence.append("Elevated link risk at " + links[0]["host"])
        points = max(worst, points + round(worst * .45))
    if incomplete:
        evidence.append("Some parts or links could not be fully inspected")
        points = max(points, 35)
    title = "Email message" if os.getenv("MASK_SUBJECTS") == "1" else (subject or "Email without subject")
    return result("email", title, points, evidence, sender=sender, auth=auth, auth_source=source,
                  attachments=files, links=links, ml=ml, terms=terms, incomplete=incomplete)
