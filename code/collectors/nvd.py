"""NVD collector: new and modified CVEs from the NVD CVE API 2.0 (FR-01).

How the API works:
- It only answers for a time window of at most 120 days (lastModStartDate / lastModEndDate).
- It returns at most 2,000 CVEs per page; we ask page after page with startIndex.
- It is rate limited; NIST recommends waiting 6 seconds between requests.
The collector remembers the end of the last window in /state/nvd.json,
so each run only asks for what changed since the previous run.
"""

import os
import time
from datetime import datetime, timedelta, timezone

from common import get_logger, http_session, load_state, save_state, send_to_logstash

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE_SIZE = 2000
MAX_WINDOW = timedelta(days=120)
FIRST_RUN_DAYS = int(os.environ.get("NVD_FIRST_RUN_DAYS", "30"))
SLEEP_SECONDS = 6
LOGSTASH_PORT = 5011

log = get_logger("nvd")


def fmt(dt):
    # Format required by the API, with an explicit UTC offset
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000+00:00")


def fetch_window(session, start, end):
    """Fetch every CVE modified between start and end, page by page."""
    cves = []
    index = 0
    while True:
        params = {
            "lastModStartDate": fmt(start),
            "lastModEndDate": fmt(end),
            "resultsPerPage": PAGE_SIZE,
            "startIndex": index,
        }
        r = session.get(API, params=params, timeout=120)
        if r.status_code in (403, 429, 503):
            log.warning("NVD answered %s, waiting 30 s", r.status_code)
            time.sleep(30)
            continue
        r.raise_for_status()
        data = r.json()
        total = data.get("totalResults", 0)
        page = [item["cve"] for item in data.get("vulnerabilities", [])]
        cves.extend(page)
        log.info("window %s -> %s: %s/%s CVEs", start.date(), end.date(), len(cves), total)
        index += len(page)
        time.sleep(SLEEP_SECONDS)
        if not page or index >= total:
            return cves


def run():
    api_key = os.environ.get("NVD_API_KEY", "").strip()
    session = http_session({"apiKey": api_key} if api_key else None)
    if not api_key:
        log.warning("NVD_API_KEY is empty: running with the low anonymous rate limit")

    state = load_state("nvd")
    now = datetime.now(timezone.utc)
    if "last_end" in state:
        start = datetime.fromisoformat(state["last_end"]) - timedelta(minutes=5)  # small overlap
    else:
        start = now - timedelta(days=FIRST_RUN_DAYS)
        log.info("first run: loading CVEs modified in the last %s days", FIRST_RUN_DAYS)

    while start < now:
        end = min(start + MAX_WINDOW, now)
        cves = fetch_window(session, start, end)
        sent = send_to_logstash(LOGSTASH_PORT, cves, log=log)
        log.info("sent %s CVEs to Logstash", sent)
        state["last_end"] = end.isoformat()
        save_state("nvd", state)  # checkpoint after each window
        start = end


# --- On-demand enrichment (FR-14) ---------------------------------------------------------
# A CVE that is exploited (KEV), weaponized (GitHub) or in the news may be older than the
# NVD window we load, so its description and CVSS score would be missing. The backfill job
# finds those CVEs and asks NVD for each one by ID.

BACKFILL_MAX_PER_RUN = int(os.environ.get("NVD_BACKFILL_MAX", "400"))
BACKFILL_SOURCES = ["cti-kev", "cti-exploits", "cti-news", "cti-attack"]


def referenced_cves():
    """Every CVE mentioned in the sources that carry a signal (KEV, GitHub, news, ATT&CK)."""
    import es
    ids = set()
    for index in BACKFILL_SOURCES:
        for hit in es.scan(index, {"exists": {"field": "vulnerability.id"}}, source=["vulnerability.id"]):
            ids.update(hit["_source"].get("vulnerability", {}).get("id", []))
    return ids


def backfill():
    import es
    api_key = os.environ.get("NVD_API_KEY", "").strip()
    # With a key: 50 requests per 30 s; without: 5 per 30 s
    pause = 0.7 if api_key else 6.5
    session = http_session({"apiKey": api_key} if api_key else None)
    state = load_state("nvd_backfill")
    not_in_nvd = set(state.get("not_in_nvd", []))   # IDs NVD does not know (typos, reserved IDs)

    wanted = referenced_cves() - not_in_nvd
    present = set(es.mget("cti-cves", wanted, source=["vulnerability.id"]).keys())
    missing = sorted(wanted - present, reverse=True)[:BACKFILL_MAX_PER_RUN]   # newest first
    log.info("backfill: %s referenced CVEs, %s missing from cti-cves, fetching %s",
             len(wanted), len(wanted - present), len(missing))

    batch = []
    for cve_id in missing:
        r = session.get(API, params={"cveId": cve_id}, timeout=60)
        if r.status_code in (403, 429, 503):
            log.warning("NVD answered %s, stopping this backfill run", r.status_code)
            break
        if r.status_code == 404:
            not_in_nvd.add(cve_id)
            continue
        r.raise_for_status()
        items = r.json().get("vulnerabilities", [])
        if items:
            batch.append(items[0]["cve"])
        else:
            not_in_nvd.add(cve_id)
        time.sleep(pause)
    sent = send_to_logstash(LOGSTASH_PORT, batch, log=log) if batch else 0
    log.info("backfill: sent %s CVEs to Logstash, %s IDs unknown to NVD", sent, len(not_in_nvd))
    state["not_in_nvd"] = sorted(not_in_nvd)
    save_state("nvd_backfill", state)
