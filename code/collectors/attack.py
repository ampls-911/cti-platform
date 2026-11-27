"""MITRE ATT&CK collector: tactics, techniques, groups, software and their links (FR-08).

MITRE publishes the Enterprise matrix as one STIX 2.1 bundle (about 55 MB) on GitHub.
We keep the object types the platform needs and skip revoked or deprecated objects.
"""

from common import get_logger, http_session, load_state, save_state, send_to_logstash

URL = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
       "master/enterprise-attack/enterprise-attack.json")
KEEP_TYPES = {"x-mitre-tactic", "attack-pattern", "intrusion-set", "malware", "tool", "campaign", "relationship"}
KEEP_RELATIONSHIPS = {"uses", "subtechnique-of"}
LOGSTASH_PORT = 5013

log = get_logger("attack")


def select(objects):
    kept = []
    for obj in objects:
        if obj.get("type") not in KEEP_TYPES:
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        if obj["type"] == "relationship" and obj.get("relationship_type") not in KEEP_RELATIONSHIPS:
            continue
        # Add the human ATT&CK ID (T1055.011, G0007...) next to the STIX id
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack":
                obj["attack_id"] = ref.get("external_id")
                obj["attack_url"] = ref.get("url")
                break
        kept.append(obj)
    return kept


def run():
    state = load_state("attack")
    session = http_session()
    bundle = session.get(URL, timeout=300).json()
    objects = select(bundle["objects"])
    newest = max(o.get("modified", "") for o in objects)
    if newest == state.get("last_modified"):
        log.info("ATT&CK unchanged since %s", newest)
        return
    log.info("sending %s ATT&CK objects", len(objects))
    sent = send_to_logstash(LOGSTASH_PORT, objects, batch_size=1000, log=log)
    log.info("sent %s ATT&CK objects to Logstash", sent)
    state["last_modified"] = newest
    save_state("attack", state)
