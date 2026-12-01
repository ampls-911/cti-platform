"""GitHub collector: new repositories with exploits, proofs of concept and offensive tools (FR-04).

It uses the official search API with the token from .env:
- 30 search requests per minute with a token, so we wait 2.5 s between requests;
- at most 1,000 results (10 pages of 100) per search.
Only repository metadata is stored. Nothing is cloned or executed (NFR-05).
"""

import os
import time
from datetime import datetime, timedelta, timezone

from common import get_logger, http_session, load_state, save_state, send_to_logstash

API = "https://api.github.com/search/repositories"
SLEEP_SECONDS = 2.5
WINDOW_DAYS = 7          # search window, refreshed on every run
LOGSTASH_PORT = 5014

# {since} is replaced by the start of the search window
QUERIES = {
    "cve-current-year": "CVE-{year} created:>={since}",
    "cve-previous-year": "CVE-{prev_year} created:>={since}",
    "exploit-poc": "exploit poc created:>={since}",
    "proof-of-concept": "\"proof of concept\" created:>={since}",
    "c2-framework": "c2 framework created:>={since}",
    "red-team-tool": "\"red team\" tool created:>={since}",
}

log = get_logger("github")


def search(session, query):
    items = []
    for page in range(1, 11):
        r = session.get(API, params={"q": query, "sort": "updated", "order": "desc",
                                     "per_page": 100, "page": page}, timeout=60)
        if r.status_code in (403, 429):
            reset = int(r.headers.get("X-RateLimit-Reset", time.time() + 60))
            wait = max(reset - int(time.time()), 5)
            log.warning("rate limited, waiting %s s", wait)
            time.sleep(wait)
            continue
        if r.status_code == 422:
            # GitHub refuses pages beyond the first 1,000 results
            break
        r.raise_for_status()
        data = r.json()
        batch = data.get("items", [])
        items.extend(batch)
        time.sleep(SLEEP_SECONDS)
        if len(batch) < 100:
            break
    return items


def slim(repo, query_name):
    """Keep the useful repository fields; drop the dozens of API URLs."""
    return {
        "repo_id": repo["id"],
        "full_name": repo["full_name"],
        "html_url": repo["html_url"],
        "description": repo.get("description"),
        "topics": repo.get("topics", []),
        "language": repo.get("language"),
        "owner": repo["owner"]["login"],
        "fork": repo.get("fork", False),
        "stars": repo.get("stargazers_count", 0),
        "forks": repo.get("forks_count", 0),
        "created_at": repo.get("created_at"),
        "updated_at": repo.get("updated_at"),
        "pushed_at": repo.get("pushed_at"),
        "matched_query": query_name,
    }


def run():
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if not token:
        log.error("GITHUB_TOKEN is empty, skipping")
        return
    session = http_session({"Authorization": f"Bearer {token}",
                            "Accept": "application/vnd.github+json",
                            "X-GitHub-Api-Version": "2022-11-28"})
    state = load_state("github")
    now = datetime.now(timezone.utc)
    # Phase 3: always search the last 7 days, not only since the last run. Repositories
    # found again are updated (same id), so their star counts stay current: alert AL-4
    # needs the stars gained by a new tool within 7 days.
    since = now - timedelta(days=WINDOW_DAYS)
    since_str = since.strftime("%Y-%m-%dT%H:%M:%SZ")

    docs = {}
    for name, template in QUERIES.items():
        query = template.format(year=now.year, prev_year=now.year - 1, since=since_str)
        for repo in search(session, query):
            docs[repo["id"]] = slim(repo, name)  # a repo found by 2 queries is kept once
        log.info("query %s: %s repositories so far", name, len(docs))

    sent = send_to_logstash(LOGSTASH_PORT, list(docs.values()), log=log)
    log.info("sent %s repositories to Logstash", sent)
    state["last_run"] = now.isoformat()
    save_state("github", state)
