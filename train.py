"""Train, evaluate, and atomically install trusted local classifiers."""
import argparse
import csv
import hashlib
import io
import json
import os
import tempfile
import zipfile
from pathlib import Path

import joblib
import requests
import sklearn

from detector.model import clean_text, fit, normalize, starter

UCI = "https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip"
CEAS = "https://huggingface.co/datasets/kudzaiprichard/aura-phishing-email-corpus/resolve/main/CEAS_08.csv"
CEAS_SHA = "22375e7d5f5a8229dbe987914ee9b3705656c590038662a7df6054629b376074"


def fetch(url, limit, sha=None):
    out = io.BytesIO()
    with requests.get(url, stream=True, timeout=(10, 90)) as res:
        res.raise_for_status()
        for chunk in res.iter_content(1024*128):
            out.write(chunk)
            if out.tell() > limit:
                raise ValueError("Unexpected dataset size")
    if sha and hashlib.sha256(out.getbuffer()).hexdigest() != sha:
        raise ValueError("Dataset checksum changed. Review source before updating the digest.")
    out.seek(0)
    return out


def deduplicate(rows):
    data = {}
    for content, label in rows:
        if content:
            if content not in data:
                data[content] = label
            elif data[content] != label:
                data[content] = None
    return [(x, y) for x, y in data.items() if y is not None]


def url_rows(reader, invert=False):
    for row in reader:
        try:
            url = normalize(row.get("URL") or row.get("url") or "")[0]
        except ValueError:
            continue
        if row["label"] in ("0", "1"):
            yield url, int(row["label"]) ^ int(invert)


def email_rows(reader):
    for row in reader:
        if row["label"] in ("0", "1"):
            yield clean_text((row.get("subject") or "") + " " + (row.get("body") or "")), int(row["label"])


def public_data():
    print("Downloading UCI PhiUSIIL and CEAS 2008. Sample URLs will never be opened.", flush=True)
    with zipfile.ZipFile(fetch(UCI, 30_000_000)) as archive:
        member = next(m for m in archive.infolist() if m.filename.endswith("PhiUSIIL_Phishing_URL_Dataset.csv"))
        if member.file_size > 100_000_000:
            raise ValueError("Unexpected UCI CSV size")
        with archive.open(member) as source:
            urls = deduplicate(url_rows(csv.DictReader(io.TextIOWrapper(source, encoding="utf-8-sig", errors="replace")), invert=True))
    try:
        file = fetch(CEAS, 90_000_000, CEAS_SHA)
    except requests.RequestException:
        file = fetch("https://zenodo.org/records/8339691/files/CEAS_08.csv?download=1", 90_000_000, CEAS_SHA)
    with io.TextIOWrapper(file, encoding="utf-8-sig", errors="replace", newline="") as source:
        emails = deduplicate(email_rows(csv.DictReader(source)))
    if len(urls) < 100000 or len(emails) < 10000:
        raise ValueError("Unexpected dataset schema or incomplete response")
    return urls, emails


def install(directory, bundle):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    target = directory / ("classifiers-" + sklearn.__version__ + ".joblib")
    with tempfile.NamedTemporaryFile(dir=directory, delete=False) as temp:
        joblib.dump(bundle, temp, compress=3)
    os.replace(temp.name, target)


def train_public(directory, progress):
    csv.field_size_limit(16_000_000)
    progress("Downloading public datasets")
    urls, emails = public_data()
    progress("Training and evaluating both models")
    bundle = fit(urls, emails, "PhiUSIIL + CEAS 2008", evaluate=True)
    progress("Saving trained models")
    install(directory, bundle)


def main():
    from app import home_dir
    parser = argparse.ArgumentParser()
    parser.add_argument("--public", action="store_true", help="Download public benchmark datasets")
    parser.add_argument("--urls", type=Path)
    parser.add_argument("--emails", type=Path)
    parser.add_argument("--compare", action="store_true", help="Also evaluate XGBoost")
    parser.add_argument("--evaluate-only", action="store_true")
    args = parser.parse_args()
    csv.field_size_limit(16_000_000)
    if args.public:
        urls, emails = public_data()
        source = "PhiUSIIL + CEAS 2008"
    elif args.urls and args.emails:
        with args.urls.open(encoding="utf-8-sig", newline="") as f:
            urls = deduplicate(url_rows(csv.DictReader(f)))
        with args.emails.open(encoding="utf-8-sig", newline="") as f:
            emails = deduplicate(email_rows(csv.DictReader(f)))
        source = "Local labeled CSVs"
    elif args.urls or args.emails:
        parser.error("Supply both --urls and --emails")
    else:
        urls, emails = starter()
        source = "Starter · synthetic examples"
    for dataset in (urls, emails):
        if any(sum(y == label for x, y in dataset) < 10 for label in (0, 1)):
            raise ValueError("Each class needs at least ten distinct labeled samples")
    print("Evaluating stratified 80/20 splits, then refitting with all rows ...", flush=True)
    bundle = fit(urls, emails, source, evaluate=True, compare=args.compare)
    print(json.dumps(bundle[-1], indent=2))
    if not args.evaluate_only:
        install(home_dir(), bundle)
        print("Installed under the private application directory. Restart Mailwatch.")


if __name__ == "__main__":
    main()
