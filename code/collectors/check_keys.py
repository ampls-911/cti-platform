"""Check that every API key in .env is accepted by its service.

Run inside the collectors container, which sees the same .env as the platform:
    docker compose exec collectors python check_keys.py

The keys themselves are never printed: only whether each one is set and accepted.
"""
import os

import requests

UA = {"User-Agent": "cti-platform/1.0 (ITBS student project)"}
TIMEOUT = 30


def key(name):
    value = os.environ.get(name, "").strip()
    return value or None


def report(service, ok, detail):
    print(f"{'OK  ' if ok else 'FAIL'}  {service:<10} {detail}")


def check_nvd():
    k = key("NVD_API_KEY")
    if not k:
        return report("NVD", False, "NVD_API_KEY is not set")
    r = requests.get("https://services.nvd.nist.gov/rest/json/cves/2.0",
                     params={"resultsPerPage": 1}, headers={**UA, "apiKey": k}, timeout=TIMEOUT)
    # NVD answers 404 when the apiKey header is invalid, 200 when it is accepted
    if r.status_code == 200:
        report("NVD", True, f"key accepted ({r.json().get('totalResults')} CVEs in the database)")
    else:
        report("NVD", False, f"HTTP {r.status_code}: key rejected or service down")


def check_github():
    k = key("GITHUB_TOKEN")
    if not k:
        return report("GitHub", False, "GITHUB_TOKEN is not set")
    r = requests.get("https://api.github.com/rate_limit",
                     headers={**UA, "Authorization": f"Bearer {k}"}, timeout=TIMEOUT)
    if r.status_code == 200:
        search = r.json()["resources"]["search"]
        # Anonymous search is limited to 10 requests per minute, authenticated to 30
        report("GitHub", search["limit"] >= 30,
               f"token accepted, search limit {search['limit']}/min ({search['remaining']} left)")
    else:
        report("GitHub", False, f"HTTP {r.status_code}: token rejected or expired")


def check_abusech():
    k = key("ABUSECH_AUTH_KEY")
    if not k:
        return report("abuse.ch", False, "ABUSECH_AUTH_KEY is not set")
    headers = {**UA, "Auth-Key": k}
    r = requests.post("https://threatfox-api.abuse.ch/api/v1/",
                      json={"query": "get_iocs", "days": 1}, headers=headers, timeout=TIMEOUT)
    status = r.json().get("query_status") if r.ok else f"HTTP {r.status_code}"
    report("ThreatFox", status == "ok", f"query_status = {status}")
    r = requests.get("https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1/",
                     headers=headers, timeout=TIMEOUT)
    status = r.json().get("query_status") if r.ok else f"HTTP {r.status_code}"
    report("URLhaus", status == "ok", f"query_status = {status}")


def check_telegram():
    api_id, api_hash = key("TELEGRAM_API_ID"), key("TELEGRAM_API_HASH")
    if not (api_id and api_hash):
        return report("Telegram", False, "not set (expected: collector not built yet)")
    # Telegram keys can only be tested by logging in with Telethon: done when the collector exists
    report("Telegram", True, "set (not testable until the collector is built)")


if __name__ == "__main__":
    for check in (check_nvd, check_github, check_abusech, check_telegram):
        try:
            check()
        except Exception as e:  # network error: show the type only, never the request
            report(check.__name__.replace("check_", ""), False, f"{type(e).__name__}")
