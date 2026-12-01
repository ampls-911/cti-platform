"""Create the Kibana data views and the Blue Team / Red Team dashboards (FR-23, FR-24).

Runs once at start-up in the "kibana-setup" container, after Kibana is ready. All objects
are imported with overwrite, so running it again simply restores the official version.
To keep a dashboard you changed by hand, save it under another name in Kibana.

Run it manually with:   docker compose run --rm kibana-setup
Write the objects to a file instead:   python kibana_setup.py --dump cti.ndjson
"""
import json
import os
import sys
import time

import requests

from common import get_logger

KIBANA = os.environ.get("KIBANA_URL", "http://kibana:5601")
log = get_logger("kibana-setup")

# --- Data views -------------------------------------------------------------------------
# (id, index pattern, display name, time field). Risk and health documents are rewritten
# every hour, so they have no time field: the dashboards always show their current state.
DATA_VIEWS = [
    ("dv-all", "cti-*", "CTI: all indices", "@timestamp"),
    ("dv-cves", "cti-cves", "CVEs (NVD)", "@timestamp"),
    ("dv-kev", "cti-kev", "Exploited CVEs (CISA KEV)", "@timestamp"),
    ("dv-epss", "cti-epss", "EPSS scores", None),
    ("dv-exploits", "cti-exploits", "GitHub repositories", "@timestamp"),
    ("dv-news", "cti-news", "Security news", "@timestamp"),
    ("dv-attack", "cti-attack", "MITRE ATT&CK", None),
    ("dv-iocs", "cti-iocs", "Indicators of compromise (abuse.ch)", "@timestamp"),
    ("dv-leaks", "cti-leaks", "Leak messages", "@timestamp"),
    ("dv-risk", "cti-risk", "Risk by CVE", None),
    ("dv-alerts", "cti-alerts", "Alerts", "@timestamp"),
    ("dv-health", "cti-health", "Source health", None),
]


def data_view(dv_id, pattern, name, time_field):
    attrs = {"title": pattern, "name": name}
    if time_field:
        attrs["timeFieldName"] = time_field
    return {"type": "index-pattern", "id": dv_id, "attributes": attrs, "references": []}


def search_source(query="", filters=None):
    return json.dumps({"query": {"query": query, "language": "kuery"}, "filter": filters or [],
                       "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"})


def saved_search(obj_id, title, dv_id, columns, sort, query=""):
    """A table of documents (a Discover session) that a dashboard can show as a panel."""
    return {
        "type": "search", "id": obj_id,
        "attributes": {"title": title, "description": "", "columns": columns, "sort": sort,
                       "grid": {}, "hideChart": True, "isTextBasedQuery": False,
                       "kibanaSavedObjectMeta": {"searchSourceJSON": search_source(query)}},
        "references": [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index",
                        "type": "index-pattern", "id": dv_id}],
    }


def lens_bar(obj_id, title, dv_id, field, metric=None, query="", size=10):
    """Horizontal bar chart: count (or max of a field) per value of `field`."""
    if metric:
        value = {"label": metric[1], "dataType": "number", "operationType": "max",
                 "sourceField": metric[0], "isBucketed": False, "params": {"emptyAsNull": True}}
    else:
        value = {"label": "Count", "dataType": "number", "operationType": "count",
                 "sourceField": "___records___", "isBucketed": False, "params": {"emptyAsNull": True}}
    columns = {
        "c1": {"label": title, "dataType": "string", "operationType": "terms", "sourceField": field,
               "isBucketed": True,
               "params": {"size": size, "orderBy": {"type": "column", "columnId": "c2"},
                          "orderDirection": "desc", "otherBucket": False, "missingBucket": False}},
        "c2": value,
    }
    return lens(obj_id, title, dv_id, "lnsXY", columns, ["c1", "c2"], {
        "preferredSeriesType": "bar_horizontal",
        "legend": {"isVisible": False, "position": "right"},
        "valueLabels": "show",
        "layers": [{"layerId": "l1", "layerType": "data", "seriesType": "bar_horizontal",
                    "xAccessor": "c1", "accessors": ["c2"]}],
    }, query)


def lens_metric(obj_id, title, dv_id, query=""):
    columns = {"c1": {"label": title, "dataType": "number", "operationType": "count",
                      "sourceField": "___records___", "isBucketed": False, "params": {"emptyAsNull": True}}}
    return lens(obj_id, title, dv_id, "lnsMetric", columns, ["c1"],
                {"layerId": "l1", "layerType": "data", "metricAccessor": "c1"}, query)


def lens(obj_id, title, dv_id, vis_type, columns, order, visualization, query):
    return {
        "type": "lens", "id": obj_id,
        # Declares the object as already in the 8.9+ Lens format. Without it, Kibana assumes
        # the object comes from version 7.7 and runs every old migration on it, which fails
        # ("Cannot read properties of undefined (reading 'currentIndexPatternId')").
        "typeMigrationVersion": "8.9.0",
        "migrationVersion": {"lens": "8.9.0"},   # older field name for the same information
        "coreMigrationVersion": "8.8.0",
        "attributes": {
            "title": title, "description": "", "visualizationType": vis_type,
            "state": {
                "datasourceStates": {"formBased": {"layers": {"l1": {
                    "columns": columns, "columnOrder": order, "incompleteColumns": {}}}}},
                "visualization": visualization,
                "query": {"query": query, "language": "kuery"},
                "filters": [],
            },
        },
        "references": [{"type": "index-pattern", "id": dv_id, "name": "indexpattern-datasource-layer-l1"}],
    }


def dashboard(obj_id, title, description, panels, time_from="now-7d"):
    """panels: list of (object type, object id, x, y, width, height) on a 48-column grid."""
    panels_json, refs = [], []
    for i, (ptype, pid, x, y, w, h) in enumerate(panels, start=1):
        panels_json.append({"type": ptype, "panelIndex": str(i), "gridData": {"x": x, "y": y, "w": w, "h": h, "i": str(i)},
                            "embeddableConfig": {}, "panelRefName": f"panel_{i}"})
        refs.append({"name": f"panel_{i}", "type": ptype, "id": pid})
    return {
        "type": "dashboard", "id": obj_id,
        "attributes": {
            "title": title, "description": description,
            "panelsJSON": json.dumps(panels_json),
            "optionsJSON": json.dumps({"useMargins": True, "syncColors": False, "hidePanelTitles": False}),
            "timeRestore": True, "timeFrom": time_from, "timeTo": "now", "refreshInterval": {"pause": False, "value": 300000},
            "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})},
        },
        "references": refs,
    }


def objects():
    objs = [data_view(*dv) for dv in DATA_VIEWS]
    blue_alerts = 'cti.alert.team : ("Blue" or "Both" or "Platform")'
    red_alerts = 'cti.alert.team : ("Red" or "Both")'
    tools = 'github.matched_query : ("c2-framework" or "red-team-tool")'
    objs += [
        # Blue Team: defend the clients
        lens_metric("lens-blue-count", "Blue Team alerts", "dv-alerts", blue_alerts),
        lens_bar("lens-blue-rules", "Alerts by rule", "dv-alerts", "cti.alert.rule", query=blue_alerts),
        lens_bar("lens-blue-clients", "Alerts by client", "dv-alerts", "cti.clients", query=blue_alerts),
        saved_search("search-blue-alerts", "Latest Blue Team alerts", "dv-alerts",
                     ["cti.alert.rule", "cti.alert.severity", "cti.clients", "cti.alert.message"],
                     [["@timestamp", "desc"]], blue_alerts),
        saved_search("search-client-cves", "Client CVEs by risk", "dv-risk",
                     ["vulnerability.id", "cti.risk.score", "cti.risk.level", "cti.clients",
                      "cti.risk.kev", "cti.risk.epss", "cti.risk.poc_owners", "cti.risk.cvss_missing"],
                     [["cti.risk.score", "desc"]], "cti.clients : *"),
        saved_search("search-leaks", "Leak mentions", "dv-leaks",
                     ["cti.feed", "cti.leak.channel", "cti.leak.keywords", "cti.leak.domains",
                      "cti.leak.credential_count"],
                     [["@timestamp", "desc"]], "cti.leak.keyword_match : true"),
        saved_search("search-health", "Source health", "dv-health",
                     ["cti.health.index", "cti.health.ok", "cti.health.age_hours",
                      "cti.health.max_age_hours", "cti.health.documents"],
                     [["cti.health.index", "asc"]]),
        # Red Team: what attackers have in hand
        lens_metric("lens-red-count", "Red Team alerts", "dv-alerts", red_alerts),
        lens_bar("lens-red-poc", "CVEs with the most public code (distinct owners)", "dv-risk",
                 "vulnerability.id", metric=("cti.risk.poc_owners", "Owners"), query="cti.risk.poc_owners > 0"),
        saved_search("search-top-risk", "Highest-risk CVEs", "dv-risk",
                     ["vulnerability.id", "cti.risk.score", "cti.risk.level", "cti.risk.kev",
                      "cti.risk.epss", "cti.risk.poc_owners", "cti.risk.news_count", "cti.attack_software"],
                     [["cti.risk.score", "desc"]]),
        saved_search("search-new-poc", "New exploit repositories", "dv-exploits",
                     ["github.full_name", "vulnerability.id", "github.stars", "github.owner", "github.matched_query"],
                     [["@timestamp", "desc"]], "vulnerability.id : *"),
        saved_search("search-tools", "New offensive tools", "dv-exploits",
                     ["github.full_name", "github.stars", "github.language", "github.description"],
                     [["github.stars", "desc"]], tools),
        saved_search("search-red-alerts", "Latest Red Team alerts", "dv-alerts",
                     ["cti.alert.rule", "cti.alert.severity", "cti.alert.message"],
                     [["@timestamp", "desc"]], red_alerts),
    ]
    objs.append(dashboard("dash-blue", "CTI - Blue Team",
                          "Alerts and exposure of the watched clients, leak mentions and source health.", [
        ("lens", "lens-blue-count", 0, 0, 12, 8),
        ("lens", "lens-blue-rules", 12, 0, 18, 8),
        ("lens", "lens-blue-clients", 30, 0, 18, 8),
        ("search", "search-blue-alerts", 0, 8, 48, 14),
        ("search", "search-client-cves", 0, 22, 48, 14),
        ("search", "search-leaks", 0, 36, 30, 12),
        ("search", "search-health", 30, 36, 18, 12),
    ]))
    objs.append(dashboard("dash-red", "CTI - Red Team",
                          "Highest-risk vulnerabilities, public exploit code and new offensive tools.", [
        ("lens", "lens-red-count", 0, 0, 12, 10),
        ("lens", "lens-red-poc", 12, 0, 36, 10),
        ("search", "search-top-risk", 0, 10, 48, 14),
        ("search", "search-new-poc", 0, 24, 24, 14),
        ("search", "search-tools", 24, 24, 24, 14),
        ("search", "search-red-alerts", 0, 38, 48, 10),
    ]))
    return objs


def wait_for_kibana(timeout=600):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            r = requests.get(f"{KIBANA}/api/status", timeout=10)
            if r.ok and r.json().get("status", {}).get("overall", {}).get("level") == "available":
                return
        except (requests.RequestException, ValueError):
            pass
        time.sleep(5)
    raise RuntimeError("Kibana did not become available")


def import_objects(objs):
    """Import a list of saved objects. Returns the list of errors (empty when all succeeded)."""
    ndjson = "\n".join(json.dumps(o) for o in objs) + "\n"
    r = requests.post(f"{KIBANA}/api/saved_objects/_import", params={"overwrite": "true"},
                      headers={"kbn-xsrf": "true"},
                      files={"file": ("cti.ndjson", ndjson, "application/ndjson")}, timeout=120)
    if not r.ok:
        return [f"HTTP {r.status_code}: {r.text[:800]}"]
    return [f"{e.get('type')} {e.get('id')}: {e.get('error')}" for e in r.json().get("errors", [])]


def main():
    objs = objects()
    if len(sys.argv) == 3 and sys.argv[1] == "--dump":
        with open(sys.argv[2], "w") as f:
            f.write("\n".join(json.dumps(o) for o in objs) + "\n")
        return
    wait_for_kibana()
    # One object at a time, in dependency order (data views, then panels, then dashboards),
    # so a single bad object is named in the log and does not block the others.
    order = {"index-pattern": 0, "search": 1, "lens": 1, "dashboard": 2}
    failed = 0
    for o in sorted(objs, key=lambda o: order[o["type"]]):
        errors = import_objects([o])
        for err in errors:
            log.error("%s %s -> %s", o["type"], o["id"], err)
        failed += bool(errors)
    log.info("imported %s objects, %s failed", len(objs) - failed, failed)
    if failed:
        sys.exit(1)


if __name__ == "__main__":
    main()
