# Mailwatch | Phishing Detector

A local Flask app for checking emails and URLs and monitoring new mail. It runs one background worker alongside a single-user dashboard. The [original NLC project](https://github.com/Thiruselvam80/Phishing_Detector/tree/373dd1a9d538df2235ebb805299f31ebb5c03b77) remains available in Git history. This version replaces the separate Flask experiments with one application and one shared detection pipeline.

## Start on Windows

1. Install Python 3.11 or 3.12. Download and extract the [project ZIP](https://github.com/Thiruselvam80/Phishing_Detector/archive/refs/heads/main.zip) or clone this repository.
2. Open the extracted folder containing `app.py`, `tests` and `templates`. Double-click `start.cmd` for first-time setup. If Python and the dependencies are already installed, double-click `run-and-test.cmd` to run the automated tests before starting the dashboard at [127.0.0.1:5000](http://127.0.0.1:5000). Keep the launcher inside the project. To run it from your desktop, create a Windows shortcut to it.
3. Click **Connect mailbox** to authorize Gmail, or use the IMAP launcher below. **Folder only** means no online account is being checked. Wait for **Monitoring** before testing new mail.
4. Leave the terminal running. Closing the browser tab is fine. Press Ctrl+C in the terminal to stop. Run the same launcher to restart.

If the launcher reports a missing test folder, check that the entire ZIP was extracted. A standalone copy of `run-and-test.cmd` in Downloads cannot start the project. Wait until the console prints the dashboard address before opening it. The test-only command is `run-and-test.cmd --test-only`.

For macOS, Linux or a manual installation, run the following from the project directory.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python app.py
```

Use a single process on a trusted computer. Do not expose this personal dashboard on a public host, shared workstation, tunnel or LAN. It relies on OS account isolation and loopback access. It has no multi-user authentication.

## Automatic incoming mail

Choose one connection for each mailbox. No ChatGPT or browser session is reused. Mailwatch never requests permission to send messages, move mail, mark it read or delete it.

### Gmail OAuth

1. In [Google Cloud](https://console.cloud.google.com/apis/library/gmail.googleapis.com), select a project and enable the Gmail API.
2. Configure Google Auth Platform branding and audience. For an external project in testing, add your Gmail address as a test user. Configure the Gmail read-only scope.
3. Create an [OAuth client](https://console.cloud.google.com/auth/clients) with app type **Desktop app** and download its JSON. Do not commit it.
4. On the computer running Mailwatch, open **Connect mailbox**, select that JSON, click **Connect Gmail**, sign in and grant read-only access. The local callback uses the dashboard port. The client file can instead be placed at `credentials.json` in the private data directory.
5. Wait for the first successful check. Send yourself a harmless test email **from another account**. Watch recent scans appear automatically. Enable the bell for browser alerts when the tab is open.

Gmail polling uses [message history](https://developers.google.com/workspace/gmail/api/guides/sync) and raw MIME. It records the current history ID on first connection, then follows new messages including spam and filtered arrivals. It skips messages labeled sent, draft, chat or trash. It catches up across restarts using saved checkpoints. An expired history ID triggers a paginated search after the previous check. Google may require reauthorization, especially for test clients. **Disconnect Gmail locally** removes the stored grant. To revoke the app on Google's side, use [Google Account connections](https://myaccount.google.com/connections).

### Read-only IMAP over TLS

On Windows stop any existing instance and launch `connect-imap.cmd`. Enter the provider's host, your address and a provider-issued app password when prompted. The terminal hides the password and the app does not save it to disk. Gmail accounts with [app password support](https://support.google.com/accounts/answer/185833) can use `imap.gmail.com`. Prefer OAuth when available. Never use a main mailbox password or paste credentials into an issue or a chat.

For an unattended process, supply `IMAP_HOST`, `IMAP_USER` and `IMAP_PASSWORD` through a private environment or secret manager. The default `IMAP_PORT` is 993. The app opens INBOX read-only and fetches new UIDs with BODY.PEEK, including mail already read elsewhere. It does not scan other folders. If the server rebuilds the mailbox and changes UIDVALIDITY, Mailwatch rescans the available inbox to avoid losing messages. This can produce repeats. An app password may have broader permissions than the operations used here.

### Local folder

Open mailbox settings to see the exact watched path. Save a message as an `.eml` in that folder. Existing files are included on the first check. The monitor waits two seconds for writes to settle and remembers filename, size and modification time as a fingerprint. It leaves original files in place. This also works with mail clients that export incoming messages automatically.

The monitor polls every 15 seconds by default, plus processing time. Set `POLL_SECONDS` between 5 and 600. **Pause** persists across restarts. **Resume** catches up. Connection failures show a retry status. The worker records one report per provider event and retries incomplete batches. High and critical findings appear in **Open alerts** and the terminal. Browser notifications require permission and an open tab. Mailwatch does not block delivery or quarantine messages.

## Scan and review

- Paste a URL, an email including headers, or upload one .eml file up to 8 MiB. Click **Try an example** for a synthetic test.
- Email analysis checks the subject, body, reply domain, HTML link labels, hidden text, forms, embedded URLs and attachment metadata. SPF, DKIM and DMARC are **reported Authentication-Results header values**. Mailwatch does not independently verify DNS, cryptographic signatures or sending IPs. Untrusted headers can be forged.
- The attachment check looks for dangerous suffixes, executable signatures, archives and active file types. It does not execute, unpack, disinfect or certify files. The parser limits inspection to 100 MIME parts, 250,000 characters per text part and 30 distinct links. Oversized or unparseable automatic messages are recorded for review.
- Link scoring uses lexical URL features and a 96-tree Random Forest. The report shows the largest class-share changes along its tree paths. Email text uses word and bigram TF-IDF with logistic regression. The strongest positive matched terms appear in the report. These explanations are model signals, not evidence of intent.
- Scores combine model output with explicit risk indicators and the worst link. Low is 0–29, Medium 30–59, High 60–79 and Critical 80–100. A malicious reputation result forces 100. These are configurable-in-code triage heuristics, not calibrated probabilities. Low risk does not establish safety.
- Open any row to download a JSON report or set the review status. The dashboard includes source filters, a false-positive queue, seven-day UTC activity and model metrics.

### External reputation

Automatic mail stays local. Manual scans default to local analysis. If explicitly enabled for a scan, up to three eligible URL positions are checked with configured [VirusTotal](https://docs.virustotal.com/reference/url-info) and [PhishTank](https://phishtank.org/api_info.php) APIs. Set `VIRUSTOTAL_API_KEY` and/or `PHISHTANK_API_KEY` in the process environment and follow provider terms. External checks share URLs, including paths, with those providers. Only enable for public links. Query strings, fragments, user information and recognized local destinations are withheld. Missing keys, unlisted URLs, rate limits and errors never count as proof of safety. The scanner does not load target pages.

## Models and data

Offline startup fits small **synthetic starter models** from the examples in `training/messages.tsv` and `detector/model.py`. These demonstrate the pipeline. They have no validated real-world detection rate.

For public-data models, open **Models → Download and train**. Monitoring continues during training and switches to the new models when they are ready. Alternatively, stop the server and double-click `train-and-start.cmd` or run `python train.py --public` in the activated environment and restart. Training requires an internet connection, time and memory. Downloads are parsed locally. No mailbox data is used.

### Public data sources

- Prasad and Chandra, [PhiUSIIL Phishing URL (Website)](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset), UCI, 2024, CC BY 4.0. Only URL strings and labels are used. The source label is inverted to make phishing 1.
- Champa et al., [Phishing Email Curated Datasets](https://doi.org/10.5281/zenodo.8339691), 2023, CC BY 4.0. The CEAS 2008 slice is fetched from a [checksum-checked mirror](https://huggingface.co/datasets/kudzaiprichard/aura-phishing-email-corpus) with Zenodo fallback. Historical spam and phishing labels may differ from current inbox threats.

For local data use `python train.py --urls urls.csv --emails emails.csv`. UTF-8 CSV headers are `url,label` and `subject,body,label`. Both files use 1 for phishing and 0 for legitimate. Duplicates and conflicting exact labels are removed. The trainer evaluates a reproducible stratified 80/20 split, reports precision, recall, F1 and confusion matrices, then refits on all samples. Related domains and campaigns may span both partitions. Check performance on independent, recent, representative mail before operational use.

### Reproducible benchmark

The [first public benchmark](https://github.com/Thiruselvam80/Phishing_Detector/actions/runs/52484313555/job/162366375965) retained 235,354 URLs and 34,435 emails after cleaning. These measurements apply to the individual classifiers on the historical split, before combining rules and reputation. They do not measure the end-to-end detector or a live inbox.

| Model | Held out | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: |
| Random Forest, URLs | 47,071 | 0.9892 | 0.9577 | 0.9732 |
| XGBoost comparison, URLs | 47,071 | 0.9991 | 0.9905 | 0.9948 |
| TF-IDF logistic regression, email | 6,887 | 0.9950 | 0.9945 | 0.9948 |

The URL forest relied heavily on plain HTTP in this dataset. Phishing sites can use HTTPS. Test across different time periods, hosts and campaigns before using these scores to make policy decisions.

Install `requirements-extra.txt` for optional XGBoost comparison with `python train.py --public --compare`. Random Forest stays primary. `--evaluate-only` avoids replacing models. Models are versioned by scikit-learn version. Only load trusted local training output. Joblib files can execute code.

## Data and deployment

- Defaults to `%LOCALAPPDATA%\.mailwatch` on Windows or `~/.mailwatch` elsewhere. Set `MAILWATCH_HOME` to override. Keep this directory private. It can contain OAuth refresh credentials in a local JSON file, trained models, folder originals and SQLite reports.
- Reports contain timestamps, source, truncated subject, sender and link domains, model terms, attachment types, evidence and review status. Set `MASK_SUBJECTS=1` to suppress subjects in new reports. Message bodies, raw provider responses and full URLs are not intentionally logged or stored in the database. Reports persist until removed. Protect exported reports and backups.
- By default a new SQLite database is used. Previous experimental raw logs and databases are not imported. For PostgreSQL install `requirements-extra.txt` and supply a private `MAILWATCH_POSTGRES` connection string for a dedicated database.
- Run `docker compose up --build` for the local SQLite container. The port is published on loopback only. A named volume retains the private state. Do not share the container network with untrusted workloads.
- Run `python -m unittest discover -s tests -v` and `node --check static/app.js`. The optional browser smoke test uses Playwright Chromium against a throwaway server. No real mailbox credentials are needed. The Google, IMAP and reputation tests use simulated responses.
