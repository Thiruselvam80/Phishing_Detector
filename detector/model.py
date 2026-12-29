"""Consistent training and inference features for links and messages."""
import ipaddress
import inspect
import math
import re
from collections import Counter
from pathlib import Path
from urllib.parse import unquote, urlsplit, urlunsplit

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, precision_recall_fscore_support
from sklearn.model_selection import train_test_split

ROOT = Path(__file__).resolve().parents[1]
FEATURES = ("Length", "Host length", "Host depth", "Hyphens", "Digits", "Plain HTTP",
            "IP address", "User info", "Sensitive terms", "Encoding", "Path depth",
            "Entropy", "Digit ratio", "Punycode", "Nonstandard port", "Query length")
TERMS = re.compile(r"login|log[-_]?in|signin|verify|secure|update|password|confirm|account|wallet|recover|support|billing|auth|unlock|suspend|otp|reward|prize|bank")
LINKS = re.compile(r"""(?i)\b(?:https?://|www\.)[^\s<>"']{1,4096}""")


def normalize(raw):
    raw = raw.strip()
    if not raw or len(raw) > 4096 or "\\" in raw or re.search(r"[\s\x00-\x1f\x7f]", raw):
        raise ValueError("Enter a valid HTTP or HTTPS URL.")
    if "://" not in raw:
        raw = "https://" + raw
    try:
        parsed = urlsplit(raw)
        host = (parsed.hostname or "").rstrip(".").encode("idna").decode().lower()
        port = parsed.port
        if parsed.scheme not in ("http", "https") or not host or port == 0:
            raise ValueError
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if len(host) > 253 or "." not in host or any(
                not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x)
                for x in host.split(".")
            ):
                raise ValueError
        return urlunsplit(parsed), host
    except (ValueError, UnicodeError):
        raise ValueError("Enter a valid HTTP or HTTPS URL with a complete host.") from None


def features(raw):
    url, host = normalize(raw)
    parts = urlsplit(url)
    try:
        ipaddress.ip_address(host)
        ip = 1
    except ValueError:
        ip = 0
    length = len(url)
    entropy = -sum(n/length * math.log2(n/length) for n in Counter(url).values())
    digits = sum(c.isdigit() for c in url)
    return [length, len(host), max(0, host.count(".") - 1), host.count("-"), digits,
            int(parts.scheme == "http"), ip, int("@" in parts.netloc),
            len(TERMS.findall(unquote(url).lower())), url.count("%"),
            len([p for p in parts.path.split("/") if p]), entropy, digits/length,
            int("xn--" in host), int(parts.port not in (None, 80, 443)), len(parts.query)]


def clean_text(text):
    return re.sub(r"\s+", " ", LINKS.sub(" URLTOKEN ", text[:30000])).strip().lower()


def starter():
    rows = {0: [], 1: []}
    for line in (ROOT / "training" / "messages.tsv").read_text(encoding="utf8").splitlines():
        y, text = line.split("\t", 1)
        rows[int(y)].append(text)
    emails = [(clean_text(t), y) for y, texts in rows.items() for t in texts]
    urls = []
    for i, brand in enumerate(("forest", "north", "paper", "valley", "lake", "town",
                                "plaza", "park", "garden", "desk", "riverside", "hill")):
        domain = brand + ".example"
        for host, path in [(domain, ""), ("www."+domain, "/about"),
                           ("docs."+domain, "/guides/start"), (domain, "/login"),
                           ("news."+domain, f"/article/{100+i}?page=2"),
                           ("my-"+domain, "/account/settings"), (domain, "/help/password"),
                           ("store."+domain, "/items/sale"), (domain, "/blog/2024/01/03"),
                           ("payments."+domain, "/billing/invoice?id=2241")]:
            urls.append((f"https://{host}{path}", 0))
        urls.extend([(f"http://{domain}/news", 0), (f"https://{domain}/search?q=a%20b", 0)])
        for suffix in ("org", "net", "co.in", "io", "com"):
            urls.append((f"https://{brand}.{suffix}/login", 0))
            urls.append((f"https://{brand}.{suffix}/", 0))
            urls.append((f"https://{brand}.{suffix}/account/verify/password", 1))
        for host, path in [(f"secure-{brand}-login.example", "/verify"),
                           (f"{brand}.example.login.secure.test", "/account"),
                           (f"verify-{brand}{i+27}.example", "/password/reset"),
                           (f"{brand}.example@other.test", "/login"),
                           (f"192.0.2.{i+1}", "/update"),
                           (f"account-{brand}-update.test", "/"),
                           (f"{brand}-auth-{i+11}.test", "/confirm"),
                           (f"{brand}.service.check.portal.test", "/signin"),
                           (domain, "/wallet/recover/verify"),
                           (f"xn--{brand}-ab.test", "/signin/update"),
                           (f"{brand}-support-login.example", "/%76erify?session=a%2Fb"),
                           (domain, "/%6c%6f%67%69%6e/verify")]:
            urls.append((f"{'http' if i % 3 == 0 else 'https'}://{host}{path}", 1))
    return urls, emails


def metrics(y, predictions):
    p, r, f, _ = precision_recall_fscore_support(y, predictions, average="binary", zero_division=0)
    return dict(precision=round(float(p), 4), recall=round(float(r), 4), f1=round(float(f), 4),
                confusion=confusion_matrix(y, predictions, labels=[0, 1]).tolist(), test=len(y))


def forest():
    return RandomForestClassifier(n_estimators=96, max_depth=14, min_samples_leaf=2,
                                  random_state=43, class_weight="balanced", n_jobs=1)


def vectorizer():
    return TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True, max_features=40000,
                           strip_accents="unicode", token_pattern=r"(?u)\b[a-zA-Z]{2,}\b")


def logistic():
    penalty = {"alpha": .25} if "alpha" in inspect.signature(LogisticRegression).parameters else {"C": 4}
    return LogisticRegression(max_iter=400, class_weight="balanced", random_state=43, **penalty)


def fit(urls, emails, source, evaluate=False, compare=False):
    X, y = zip(*[(features(url), label) for url, label in urls])
    texts, labels = zip(*emails)
    info = {"source": source, "urls": len(urls), "emails": len(emails),
            "sklearn": sklearn.__version__, "evaluation": {}}
    if evaluate:
        a, b, c, d = train_test_split(X, y, test_size=.2, stratify=y, random_state=43)
        info["evaluation"]["Random Forest"] = metrics(d, forest().fit(a, c).predict(b))
        if compare:
            from xgboost import XGBClassifier
            challenger = XGBClassifier(n_estimators=100, max_depth=6, random_state=43, n_jobs=2)
            challenger.fit(np.asarray(a), np.asarray(c))
            info["evaluation"]["XGBoost"] = metrics(d, challenger.predict(np.asarray(b)))
        a, b, c, d = train_test_split(texts, labels, test_size=.2, stratify=labels, random_state=43)
        tf = vectorizer()
        classifier = logistic().fit(tf.fit_transform(a), c)
        info["evaluation"]["Email NLP"] = metrics(d, classifier.predict(tf.transform(b)))
    url_model = forest().fit(X, y)
    tf = vectorizer()
    email_model = logistic().fit(tf.fit_transform(texts), labels)
    info["importance"] = sorted(zip(FEATURES, url_model.feature_importances_.tolist()),
                                key=lambda pair: -pair[1])[:5]
    return url_model, tf, email_model, info


class Models:
    def __init__(self, directory):
        file = directory / ("classifiers-" + sklearn.__version__ + ".joblib")
        # Private training output only. Never accept uploaded model objects.
        if file.exists():
            bundle = joblib.load(file)
        else:
            bundle = fit(*starter(), source="Starter · synthetic examples")
        self.rf, self.tf, self.mail, self.info = bundle
        self.vocab = self.tf.get_feature_names_out()

    def score_urls(self, rows):
        if not rows:
            return []
        # Mean change in positive class share along each tree path, aggregated by feature.
        X = np.asarray(rows, dtype=np.float32)
        values = self.rf.predict_proba(X)[:, 1]
        deltas = np.zeros_like(X, dtype=float)
        for tree in self.rf.estimators_:
            t = tree.tree_
            counts = t.value[:, 0, :]
            shares = counts[:, 1] / counts.sum(axis=1)
            for j, row in enumerate(X):
                node = 0
                while t.feature[node] >= 0:
                    feature = t.feature[node]
                    child = t.children_left[node] if row[feature] <= t.threshold[node] else t.children_right[node]
                    deltas[j, feature] += (shares[child] - shares[node]) / len(self.rf.estimators_)
                    node = child
        return [(round(float(v) * 100), [
            f"{FEATURES[k]} {delta[k]*100:+.1f} pts"
            for k in np.argsort(-np.abs(delta))[:3] if abs(delta[k]) >= .01
        ]) for v, delta in zip(values, deltas)]

    def score_text(self, text):
        row = self.tf.transform([clean_text(text)])
        if not row.nnz:
            return None, []
        weights = row.data * self.mail.coef_[0, row.indices]
        terms = [str(self.vocab[row.indices[k]]) for k in np.argsort(-weights)[:4] if weights[k] > .05]
        return round(float(self.mail.predict_proba(row)[0, 1]) * 100), terms
