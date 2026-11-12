"""Shared helpers for all collectors: logging, state, HTTP sessions, sending to Logstash."""

import json
import logging
import os
import time
from pathlib import Path

import requests

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)

STATE_DIR = Path(os.environ.get("STATE_DIR", "/state"))
LOGSTASH_HOST = os.environ.get("LOGSTASH_HOST", "logstash")
USER_AGENT = "cti-platform/1.0 (ITBS student project)"


def get_logger(name):
    return logging.getLogger(name)


def load_state(name):
    """Return the saved state (a dict) of a collector, or {} on first run."""
    path = STATE_DIR / f"{name}.json"
    if path.exists():
        return json.loads(path.read_text())
    return {}


def save_state(name, state):
    """Save a collector's state, so it resumes where it stopped after a restart (NFR-07)."""
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    path = STATE_DIR / f"{name}.json"
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=2))
    tmp.replace(path)


def http_session(extra_headers=None):
    session = requests.Session()
    session.headers["User-Agent"] = USER_AGENT
    if extra_headers:
        session.headers.update(extra_headers)
    return session


def send_to_logstash(port, docs, batch_size=500, log=None):
    """POST documents to a Logstash http input as JSON arrays.

    Logstash's json codec turns each element of the array into one event.
    Retries with backoff while Logstash is starting or busy.
    """
    log = log or get_logger("send")
    url = f"http://{LOGSTASH_HOST}:{port}"
    sent = 0
    for start in range(0, len(docs), batch_size):
        batch = docs[start:start + batch_size]
        for attempt in range(1, 11):
            try:
                r = requests.post(url, json=batch, timeout=60)
                if r.status_code == 200:
                    sent += len(batch)
                    break
                log.warning("Logstash answered %s, retry %s/10", r.status_code, attempt)
            except requests.RequestException as e:
                log.warning("Logstash not reachable (%s), retry %s/10", e.__class__.__name__, attempt)
            time.sleep(min(5 * attempt, 30))
        else:
            raise RuntimeError(f"could not send batch to Logstash port {port}")
    return sent
