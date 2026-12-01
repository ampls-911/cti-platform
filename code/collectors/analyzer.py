"""Analysis job (phase 3): correlation, risk score, alerts and health checks.

Runs every hour after the collectors. It reads the normalized indices and writes:
    cti-risk     one document per CVE: every signal about it and its risk score (FR-17, FR-18)
    cti-alerts   one document per alert, raised once (FR-19, rules AL-1 to AL-6)
    cti-health   one document per index: is the source still updating?

Risk score (0 to 100), defined in the specification:
    35 x CVSS/10  +  25 x EPSS  +  20 x KEV  +  10 x public code  +  10 x client match
It is a ranking heuristic, not a probability. The EPSS authors warn that CVSS and EPSS
measure different things (severity versus likelihood) and should not be combined into a
single "true" risk value; here the weights only order the CVEs for an analyst.
"""
import os
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone

import es
import watchlist
from common import get_logger

log = get_logger("analyzer")

NEW_DAYS = int(os.environ.get("ALERT_NEW_DAYS", "7"))      # what "new" means for the alert rules
TOOL_QUERIES = {"c2-framework", "red-team-tool"}           # GitHub queries that find offensive tools
TOOL_STARS = 50                                            # AL-4: stars gained in 7 days
EPSS_ALERT = 0.5                                           # AL-2
RISK_AL1, RISK_AL3 = 70, 50                                # AL-1, AL-3 thresholds

# Maximum age of the newest document of each index before the source counts as stalled.
# ATT&CK is absent on purpose: MITRE publishes about twice a year, so no new document is normal.
HEALTH_MAX_AGE = {
    "cti-cves": timedelta(hours=6),
    "cti-kev": timedelta(hours=14),
    "cti-epss": timedelta(days=2),
    "cti-exploits": timedelta(hours=4),
    "cti-iocs": timedelta(hours=4),
    "cti-news": timedelta(hours=2),
}


def now_utc():
    return datetime.now(timezone.utc)


def parse_date(value):
    if not value:
        return None
    try:
        d = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)   # "2026-11-24" (KEV) is a UTC date


def risk_score(cvss, epss, kev, poc, client):
    parts = {
        "cvss": round(35 * (cvss or 0) / 10, 2),
        "epss": round(25 * (epss or 0), 2),
        "kev": 20 if kev else 0,
        "poc": 10 if poc else 0,
        "client": 10 if client else 0,
    }
    return round(sum(parts.values()), 2), parts


def risk_level(score):
    if score >= 70:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 30:
        return "medium"
    return "low"


# ---------------------------------------------------------------------------------------
# 1. Gather the signals about each CVE
# ---------------------------------------------------------------------------------------

def ids_of(source):
    return source.get("vulnerability", {}).get("id", []) or []


def gather():
    s = defaultdict(lambda: {"repos": [], "owners": set(), "news": [], "attack": set()})

    for h in es.scan("cti-cves", source=["vulnerability", "cti.affected", "@timestamp", "nvd.vulnStatus"]):
        src = h["_source"]
        v = src.get("vulnerability", {})
        d = s[h["_id"]]
        d["cvss"] = (v.get("score") or {}).get("base")
        d["cvss_version"] = (v.get("score") or {}).get("version")
        d["severity"] = v.get("severity")
        d["description"] = v.get("description")
        d["published"] = src.get("@timestamp")
        d["nvd_status"] = (src.get("nvd") or {}).get("vulnStatus")
        aff = (src.get("cti") or {}).get("affected") or {}
        d["vendors"] = set(aff.get("vendor") or [])
        d["pairs"] = set(aff.get("pair") or [])
        d["in_nvd"] = True

    for h in es.scan("cti-kev", source=["kev.dateAdded", "kev.knownRansomwareCampaignUse",
                                        "kev.shortDescription", "cti.affected"]):
        src = h["_source"]
        d = s[h["_id"]]
        d["kev"] = True
        d["kev_date"] = src["kev"].get("dateAdded")
        d["ransomware"] = src["kev"].get("knownRansomwareCampaignUse") == "Known"
        d.setdefault("description", src["kev"].get("shortDescription"))
        aff = (src.get("cti") or {}).get("affected") or {}
        d.setdefault("vendors", set()).update([aff.get("vendor")] if aff.get("vendor") else [])
        d.setdefault("pairs", set()).update([aff.get("pair")] if aff.get("pair") else [])

    for h in es.scan("cti-exploits", {"exists": {"field": "vulnerability.id"}},
                     source=["vulnerability.id", "github"]):
        g = h["_source"].get("github", {})
        for cve in ids_of(h["_source"]):
            s[cve]["repos"].append(g)
            s[cve]["owners"].add(g.get("owner"))

    for h in es.scan("cti-news", {"exists": {"field": "vulnerability.id"}},
                     source=["vulnerability.id", "title", "link", "@timestamp"]):
        for cve in ids_of(h["_source"]):
            s[cve]["news"].append({"title": h["_source"].get("title"), "link": h["_source"].get("link"),
                                   "date": h["_source"].get("@timestamp")})

    return s


def attack_links():
    """From ATT&CK: which CVEs each malware/tool/group is documented to exploit.

    The link is a "uses" relationship whose description mentions a CVE; its source_ref
    is the STIX id of the software or group. Returns:
        names_by_stix  {stix id: name}
        cves_by_stix   {stix id: set of CVEs}
        software_keys  {normalized name or alias: stix id}   (to match abuse.ch malware families)
    """
    names_by_stix, software_keys = {}, {}
    has_name = {"bool": {"should": [{"exists": {"field": "threat.software.name"}},
                                    {"exists": {"field": "threat.group.name"}}]}}
    for h in es.scan("cti-attack", has_name,
                     source=["stix.id", "stix.type", "stix.name", "stix.x_mitre_aliases"]):
        st = h["_source"]["stix"]
        names_by_stix[st["id"]] = st.get("name")
        if st.get("type") in ("malware", "tool"):
            for name in [st.get("name")] + list(st.get("x_mitre_aliases") or []):
                if name:
                    software_keys[watchlist.norm(name)] = st["id"]
    cves_by_stix = defaultdict(set)
    for h in es.scan("cti-attack", {"exists": {"field": "vulnerability.id"}},
                     source=["vulnerability.id", "cti.relationship.source_ref"]):
        ref = ((h["_source"].get("cti") or {}).get("relationship") or {}).get("source_ref")
        if ref:
            cves_by_stix[ref].update(ids_of(h["_source"]))
    return names_by_stix, cves_by_stix, software_keys


# ---------------------------------------------------------------------------------------
# 2. Risk documents
# ---------------------------------------------------------------------------------------

def build_risk(signals, clients, names_by_stix, cves_by_stix):
    attack_by_cve = defaultdict(set)
    for stix_id, cves in cves_by_stix.items():
        for cve in cves:
            if names_by_stix.get(stix_id):
                attack_by_cve[cve].add(names_by_stix[stix_id])

    epss = es.mget("cti-epss", list(signals.keys()), source=["epss.score", "epss.percentile"])
    now = now_utc().isoformat()
    risk = {}
    for cve, d in signals.items():
        e = (epss.get(cve) or {}).get("epss", {})
        matched = watchlist.match(clients, d.get("vendors"), d.get("pairs"))
        owners = {o for o in d["owners"] if o}
        score, parts = risk_score(d.get("cvss"), e.get("score"), d.get("kev"), owners, matched)
        risk[cve] = {
            "@timestamp": now,
            "vulnerability": {
                "id": [cve],
                "description": d.get("description"),
                "severity": d.get("severity"),
                "score": {"base": d.get("cvss"), "version": d.get("cvss_version")},
            },
            "cti": {
                "source": "analyzer",
                "type": "risk",
                "risk": {
                    "score": score,
                    "level": risk_level(score),
                    "components": parts,
                    "cvss_missing": d.get("cvss") is None,
                    "epss": e.get("score"),
                    "epss_percentile": e.get("percentile"),
                    "kev": bool(d.get("kev")),
                    "kev_date": d.get("kev_date"),
                    "ransomware": bool(d.get("ransomware")),
                    # distinct owners, not repositories: one account can publish many repositories
                    "poc_owners": len(owners),
                    "poc_repos": len(d["repos"]),
                    "news_count": len(d["news"]),
                    "attack_count": len(attack_by_cve.get(cve, ())),
                    "published": d.get("published"),
                    "nvd_status": d.get("nvd_status"),
                },
                "clients": sorted(matched),
                "client_products": sorted({p for ps in matched.values() for p in ps}),
                "attack_software": sorted(attack_by_cve.get(cve, ())),
            },
        }
    return risk


# ---------------------------------------------------------------------------------------
# 3. Alert rules
# ---------------------------------------------------------------------------------------

RULES = {
    "AL-1": ("Critical CVE on client software", "Blue", "critical"),
    "AL-2": ("Exploitation confirmed", "Blue", "high"),
    "AL-3": ("New public exploit", "Both", "high"),
    "AL-4": ("New offensive tool", "Red", "medium"),
    "AL-5": ("Leak mention", "Blue", "high"),
    "AL-6": ("Active IOC for a tracked malware", "Blue", "high"),
    "HEALTH": ("Source stopped updating", "Platform", "warning"),
}


def slug(text):
    return "-".join(re.findall(r"[a-z0-9]+", str(text).lower()))


def alert(rule, alert_id, message, client=None, cve=None, evidence=None):
    """Build one alert. Its id is deterministic (rule + what it is about), so the same
    alert written twice is rejected by Elasticsearch: each alert is raised only once."""
    name, team, severity = RULES[rule]
    doc = {
        "@timestamp": now_utc().isoformat(),
        "cti": {
            "source": "analyzer",
            "type": "alert",
            "alert": {"rule": rule, "name": name, "team": team, "severity": severity,
                      "message": message, "status": "new"},
            "clients": [client] if client else [],
            "evidence": evidence or {},
        },
    }
    if cve:
        doc["vulnerability"] = {"id": [cve]}
    return f"{rule}-{slug(alert_id)}", doc


def recent(value, days=NEW_DAYS):
    d = parse_date(value)
    return d is not None and d >= now_utc() - timedelta(days=days)


def rules_vulnerabilities(risk, signals):
    alerts = []
    for cve, r in risk.items():
        rk = r["cti"]["risk"]
        for client in r["cti"]["clients"]:
            # AL-1: new CVE on a client product, risk 70 or more
            if rk["score"] >= RISK_AL1 and recent(rk.get("published")):
                alerts.append(alert("AL-1", f"{cve}-{client}",
                                    f"{cve} (risk {rk['score']}) affects {client}",
                                    client, cve, {"risk": rk["score"], "products": r["cti"]["client_products"]}))
            # AL-2: a client CVE is added to KEV, or its EPSS rises above 0.5
            if rk["kev"] and recent(rk.get("kev_date")):
                alerts.append(alert("AL-2", f"kev-{cve}-{client}",
                                    f"{cve} affecting {client} was added to CISA KEV on {rk['kev_date']}",
                                    client, cve, {"kev_date": rk["kev_date"]}))
            if (rk.get("epss") or 0) > EPSS_ALERT:
                alerts.append(alert("AL-2", f"epss-{cve}-{client}",
                                    f"EPSS of {cve} affecting {client} is {rk['epss']:.2f}",
                                    client, cve, {"epss": rk["epss"]}))
        # AL-3: a new repository mentions a CVE with a risk of 50 or more
        if rk["score"] >= RISK_AL3:
            for repo in signals[cve]["repos"]:
                if recent(repo.get("created_at")):
                    alerts.append(alert("AL-3", f"{cve}-{repo.get('repo_id')}",
                                        f"New public code for {cve} (risk {rk['score']}): {repo.get('full_name')}",
                                        None, cve, {"repository": repo.get("html_url"), "owner": repo.get("owner")}))
    return alerts


def rules_tools():
    """AL-4: a new repository found by a tool query has 50 stars or more.

    The GitHub collector searches the last 7 days on every run, so the stars of these
    repositories are refreshed every hour; a repository created less than 7 days ago
    with 50 stars has gained them within 7 days.
    """
    alerts = []
    query = {"bool": {"filter": [
        {"terms": {"github.matched_query": sorted(TOOL_QUERIES)}},
        {"range": {"github.stars": {"gte": TOOL_STARS}}},
        {"range": {"github.created_at": {"gte": f"now-{NEW_DAYS}d"}}},
    ]}}
    for h in es.scan("cti-exploits", query, source=["github"]):
        g = h["_source"]["github"]
        alerts.append(alert("AL-4", str(g.get("repo_id")),
                            f"New offensive tool {g.get('full_name')} has {g.get('stars')} stars",
                            evidence={"repository": g.get("html_url"), "stars": g.get("stars")}))
    return alerts


def rules_iocs(risk, names_by_stix, cves_by_stix, software_keys):
    """AL-6: a new abuse.ch IOC belongs to a malware family linked to a client CVE in ATT&CK."""
    client_cves = {cve: r["cti"]["clients"] for cve, r in risk.items() if r["cti"]["clients"]}
    alerts = []
    query = {"bool": {"filter": [
        {"exists": {"field": "threat.software.name"}},
        {"range": {"event.created": {"gte": f"now-{NEW_DAYS}d"}}},
    ]}}
    for h in es.scan("cti-iocs", query, source=["threat"]):
        t = h["_source"]["threat"]
        family = t["software"]["name"]
        stix_id = software_keys.get(watchlist.norm(family))
        if not stix_id:
            continue
        for cve in cves_by_stix.get(stix_id, ()):
            for client in client_cves.get(cve, ()):
                ind = t.get("indicator", {})
                alerts.append(alert("AL-6", f"{h['_id']}-{cve}-{client}",
                                    f"Active {family} indicator {ind.get('name')}; {names_by_stix.get(stix_id)} "
                                    f"is documented exploiting {cve}, which affects {client}",
                                    client, cve, {"indicator": ind.get("name"), "type": ind.get("type"),
                                                  "malware": family}))
    return alerts


def rules_leaks(clients):
    """AL-5: a monitored message mentions a client domain with leak keywords.

    Reads cti-leaks (Telegram messages and the synthetic infostealer dataset), where the
    leak pipeline has already tagged messages that contain leak keywords.
    """
    alerts = []
    for c in clients:
        for domain in c["domains"]:
            query = {"bool": {"filter": [
                {"term": {"cti.leak.keyword_match": True}},
                {"term": {"cti.leak.domains": domain}},
                {"range": {"event.created": {"gte": f"now-{NEW_DAYS}d"}}},
            ]}}
            for h in es.scan("cti-leaks", query, source=["cti.leak", "cti.feed"]):
                lk = h["_source"]["cti"]["leak"]
                alerts.append(alert("AL-5", f"{h['_id']}-{domain}",
                                    f"{domain} ({c['name']}) mentioned in a leak message from {lk.get('channel')}",
                                    c["name"], None, {"channel": lk.get("channel"),
                                                      "keywords": lk.get("keywords"),
                                                      "feed": h["_source"]["cti"].get("feed")}))
    return alerts


# ---------------------------------------------------------------------------------------
# 4. Health checks
# ---------------------------------------------------------------------------------------

def health():
    docs, alerts = [], []
    now = now_utc()
    for index, max_age in HEALTH_MAX_AGE.items():
        res = es.search(index, {"size": 0, "aggs": {"newest": {"max": {"field": "event.created"}}}})
        newest = ((res.get("aggregations") or {}).get("newest") or {}).get("value_as_string")
        newest_dt = parse_date(newest)
        age = (now - newest_dt) if newest_dt else None
        ok = age is not None and age <= max_age
        docs.append((index, {
            "@timestamp": now.isoformat(),
            "cti": {"source": "analyzer", "type": "health",
                    "health": {"index": index, "ok": ok, "newest": newest,
                               "age_hours": round(age.total_seconds() / 3600, 2) if age else None,
                               "max_age_hours": max_age.total_seconds() / 3600,
                               "documents": es.count(index)}},
        }))
        if not ok:
            what = f"no new document for {age}" if age else "index missing or empty"
            # one alert per index and per day at most
            alerts.append(alert("HEALTH", f"{index}-{now.date()}", f"{index}: {what}",
                                evidence={"index": index, "newest": newest}))
    return docs, alerts


# ---------------------------------------------------------------------------------------

def run():
    clients = watchlist.load()
    signals = gather()
    names_by_stix, cves_by_stix, software_keys = attack_links()
    risk = build_risk(signals, clients, names_by_stix, cves_by_stix)
    written, _ = es.bulk("cti-risk", risk.items())
    log.info("risk: %s CVEs scored (%s critical, %s high)", written,
             sum(r["cti"]["risk"]["level"] == "critical" for r in risk.values()),
             sum(r["cti"]["risk"]["level"] == "high" for r in risk.values()))

    alerts = (rules_vulnerabilities(risk, signals) + rules_tools()
              + rules_iocs(risk, names_by_stix, cves_by_stix, software_keys) + rules_leaks(clients))
    health_docs, health_alerts = health()
    es.bulk("cti-health", health_docs)
    new, old = es.bulk("cti-alerts", alerts + health_alerts, op="create")
    log.info("alerts: %s new, %s already raised", new, old)
