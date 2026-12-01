"""Install the Elasticsearch templates of the platform (phase 3).

Runs once at start-up, in the "es-setup" container, before Logstash starts.
Templates only apply to indices created AFTER they are installed:
existing indices keep their old mappings until they are deleted and collected again.

Files read from TEMPLATE_DIR:
    <name>.json        component template  -> PUT _component_template/<name>
    <name>.index.json  index template      -> PUT _index_template/<name>
Component templates are installed first, because index templates refer to them.
"""
import json
import os
import sys
import time
from pathlib import Path

import requests

from common import get_logger

ES = os.environ.get("ELASTICSEARCH_URL", "http://elasticsearch:9200")
TEMPLATE_DIR = Path(os.environ.get("TEMPLATE_DIR", "/templates"))
log = get_logger("es-setup")


def wait_for_elasticsearch(timeout=300):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            r = requests.get(f"{ES}/_cluster/health", params={"wait_for_status": "yellow", "timeout": "5s"}, timeout=10)
            if r.ok:
                return
        except requests.RequestException:
            pass
        time.sleep(5)
    raise RuntimeError("Elasticsearch did not become ready")


def put(path, body):
    r = requests.put(f"{ES}/{path}", json=body, timeout=30)
    if not r.ok:
        raise RuntimeError(f"PUT {path} failed: HTTP {r.status_code} {r.text[:500]}")
    log.info("installed %s", path)


def main():
    wait_for_elasticsearch()
    files = sorted(TEMPLATE_DIR.glob("*.json"))
    components = [f for f in files if not f.name.endswith(".index.json")]
    indexes = [f for f in files if f.name.endswith(".index.json")]
    for f in components:
        put(f"_component_template/{f.stem}", json.loads(f.read_text()))
    for f in indexes:
        put(f"_index_template/{f.name[:-len('.index.json')]}", json.loads(f.read_text()))
    log.info("%d component and %d index templates installed", len(components), len(indexes))


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        log.error("%s", e)
        sys.exit(1)       # a failed setup stops Logstash from starting (depends_on)
