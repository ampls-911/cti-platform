"""Small Elasticsearch client used by the analysis jobs (phase 3).

The collectors send raw data through Logstash; the analysis jobs read the
normalized indices directly and write their results (risk, alerts, health)
directly with the bulk API.
"""
import json
import os

import requests

ES = os.environ.get("ELASTICSEARCH_URL", "http://elasticsearch:9200")
TIMEOUT = 120


def exists(index):
    return requests.head(f"{ES}/{index}", timeout=TIMEOUT).status_code == 200


def search(index, body):
    r = requests.post(f"{ES}/{index}/_search", params={"ignore_unavailable": "true"},
                      json=body, timeout=TIMEOUT)
    r.raise_for_status()
    return r.json()


def count(index, query=None):
    if not exists(index):
        return 0
    r = requests.post(f"{ES}/{index}/_count", json={"query": query or {"match_all": {}}}, timeout=TIMEOUT)
    r.raise_for_status()
    return r.json()["count"]


def scan(index, query=None, source=None, page_size=2000):
    """Yield every matching document, using a point in time and search_after.

    This is the standard way to read a whole index page by page without the
    10,000-result limit of a normal search.
    """
    if not exists(index):
        return
    r = requests.post(f"{ES}/{index}/_pit", params={"keep_alive": "2m"}, timeout=TIMEOUT)
    r.raise_for_status()
    pit = r.json()["id"]
    after = None
    try:
        while True:
            body = {
                "size": page_size,
                "query": query or {"match_all": {}},
                "pit": {"id": pit, "keep_alive": "2m"},
                "sort": [{"_shard_doc": "asc"}],
                "track_total_hits": False,
            }
            if source is not None:
                body["_source"] = source
            if after:
                body["search_after"] = after
            r = requests.post(f"{ES}/_search", json=body, timeout=TIMEOUT)
            r.raise_for_status()
            data = r.json()
            pit = data.get("pit_id", pit)
            hits = data["hits"]["hits"]
            if not hits:
                return
            for h in hits:
                yield h
            after = hits[-1]["sort"]
    finally:
        requests.delete(f"{ES}/_pit", json={"id": pit}, timeout=TIMEOUT)


def mget(index, ids, source=None, chunk=1000):
    """Return {id: _source} for the ids that exist in the index."""
    found = {}
    if not ids or not exists(index):
        return found
    ids = list(ids)
    for i in range(0, len(ids), chunk):
        body = {"ids": ids[i:i + chunk]}
        params = {"_source_includes": ",".join(source)} if source else None
        r = requests.post(f"{ES}/{index}/_mget", params=params, json=body, timeout=TIMEOUT)
        r.raise_for_status()
        for d in r.json()["docs"]:
            if d.get("found"):
                found[d["_id"]] = d.get("_source", {})
    return found


def bulk(index, docs, op="index", chunk=1000):
    """Write documents given as (id, source) pairs.

    op="index"  creates or replaces the document (used for risk and health);
    op="create" only creates it, and an existing id is skipped (used for alerts,
                so the same alert is never raised twice).
    Returns (written, skipped).
    """
    written = skipped = 0
    docs = list(docs)
    for i in range(0, len(docs), chunk):
        lines = []
        for doc_id, source in docs[i:i + chunk]:
            lines.append(json.dumps({op: {"_index": index, "_id": doc_id}}))
            lines.append(json.dumps(source, default=str))
        r = requests.post(f"{ES}/_bulk", data="\n".join(lines) + "\n",
                          headers={"Content-Type": "application/x-ndjson"}, timeout=TIMEOUT)
        r.raise_for_status()
        for item in r.json()["items"]:
            result = item[op]
            if result.get("status") in (200, 201):
                written += 1
            elif result.get("status") == 409 and op == "create":
                skipped += 1
            else:
                raise RuntimeError(f"bulk {op} failed for {result.get('_id')}: {result.get('error')}")
    return written, skipped
