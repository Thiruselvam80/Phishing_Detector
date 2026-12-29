"""Explicit, opt-in lookups. Nothing here connects to the target site."""
import base64
import ipaddress
import os
from urllib.parse import urlsplit
import requests


def lookup(url, host):
    parts = urlsplit(url)
    if (parts.username is not None or parts.password is not None or parts.fragment
            or parts.query or host.endswith((".local", ".internal", ".localhost", ".home.arpa"))):
        return {"Reputation": "Private or token-bearing URL withheld"}
    try:
        if not ipaddress.ip_address(host).is_global:
            return {"Reputation": "Private address withheld"}
    except ValueError:
        pass
    result = {"VirusTotal": "Key missing", "PhishTank": "Key missing"}
    vt, pt = os.getenv("VIRUSTOTAL_API_KEY"), os.getenv("PHISHTANK_API_KEY")
    if vt:
        ident = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
        try:
            response = requests.get("https://www.virustotal.com/api/v3/urls/" + ident,
                                    headers={"x-apikey": vt}, timeout=5, allow_redirects=False)
            if response.status_code == 404:
                result["VirusTotal"] = "Unlisted"
            elif response.status_code == 200:
                stats = response.json()["data"]["attributes"]["last_analysis_stats"]
                result["VirusTotal"] = ("Malicious" if int(stats["malicious"]) > 0 else
                                        "Suspicious" if int(stats["suspicious"]) > 0 else "No detections")
            else:
                result["VirusTotal"] = "Unavailable"
        except (requests.RequestException, KeyError, TypeError, ValueError):
            result["VirusTotal"] = "Unavailable"
    if pt:
        try:
            response = requests.post("https://checkurl.phishtank.com/checkurl/",
                                     data={"url": url, "format": "json", "app_key": pt},
                                     headers={"User-Agent": "phishtank/PhishingDetector"},
                                     timeout=5, allow_redirects=False)
            if response.status_code != 200:
                raise ValueError
            record = response.json()["results"]
            if str(record["in_database"]).lower() == "false":
                result["PhishTank"] = "Unlisted"
            elif str(record["in_database"]).lower() == "true":
                result["PhishTank"] = ("Malicious" if str(record.get("verified")).lower() == "true"
                                       and str(record.get("valid")).lower() == "true" else "Inconclusive")
            else:
                raise ValueError
        except (requests.RequestException, KeyError, TypeError, ValueError, AttributeError):
            result["PhishTank"] = "Unavailable"
    return result
