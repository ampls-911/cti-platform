"""EPSS collector: daily exploitation probability of every CVE (FR-02).

FIRST publishes one gzip-compressed CSV per day with about 300,000 rows:
    #model_version:...,score_date:...
    cve,epss,percentile
    CVE-1999-0001,0.01,0.5
The file is downloaded once a day and sent to Logstash in batches.
"""

import csv
import gzip
import io
from datetime import datetime, timedelta, timezone

from common import get_logger, http_session, load_state, save_state, send_to_logstash

CURRENT_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
DATED_URL = "https://epss.empiricalsecurity.com/epss_scores-{day}.csv.gz"
LOGSTASH_PORT = 5012

log = get_logger("epss")


def download(session):
    r = session.get(CURRENT_URL, timeout=120)
    if r.status_code == 200:
        return r.content
    # Fallback: dated files for today and yesterday
    for days_back in (0, 1):
        day = (datetime.now(timezone.utc) - timedelta(days=days_back)).strftime("%Y-%m-%d")
        r = session.get(DATED_URL.format(day=day), timeout=120)
        if r.status_code == 200:
            return r.content
    r.raise_for_status()


def parse(raw_gz):
    text = gzip.decompress(raw_gz).decode("utf-8")
    lines = text.splitlines()
    model, score_date = "", ""
    if lines and lines[0].startswith("#"):
        # "#model_version:v2025.03.14,score_date:2026-11-12T00:00:00+0000"
        for part in lines[0][1:].split(","):
            key, _, value = part.partition(":")
            if key == "model_version":
                model = value
            elif key == "score_date":
                score_date = value
        lines = lines[1:]
    docs = []
    for row in csv.DictReader(io.StringIO("\n".join(lines))):
        docs.append({
            "cve_id": row["cve"],
            "epss": float(row["epss"]),
            "percentile": float(row["percentile"]),
            "model_version": model,
            "score_date": score_date,
        })
    return docs, score_date


def run():
    state = load_state("epss")
    session = http_session()
    docs, score_date = parse(download(session))
    if score_date and score_date == state.get("last_score_date"):
        log.info("EPSS scores of %s already loaded, nothing to do", score_date)
        return
    log.info("parsed %s EPSS scores (score date %s)", len(docs), score_date)
    sent = send_to_logstash(LOGSTASH_PORT, docs, batch_size=2000, log=log)
    log.info("sent %s EPSS scores to Logstash", sent)
    state["last_score_date"] = score_date
    save_state("epss", state)
