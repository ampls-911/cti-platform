"""Synthetic infostealer dataset (FR-16).

Real infostealer logs contain stolen credentials of real people: downloading or storing them
is not allowed (Tunisian Organic Law 2004-63). This job generates FICTIONAL messages that
look like the summaries posted in leak channels, so the leak pipeline and alert AL-5 can be
demonstrated end to end. Everything is invented:
  - domains are reserved for documentation (.example, example.net, example.org): no real
    organization can own them;
  - people's names come from a short list of placeholder names;
  - passwords are random strings.
The documents are labeled cti.feed = "synthetic" in Elasticsearch.
"""
import random
import string
from datetime import datetime, timedelta, timezone

import watchlist
from common import get_logger, load_state, save_state, send_to_logstash

LOGSTASH_PORT = 5015
CHANNEL = "synthetic-stealer-feed"
MESSAGES_PER_RUN = 12
CLIENT_MESSAGE_RATE = 0.2        # share of messages that mention a watched client domain

FAMILIES = ["Lumma", "RedLine", "Vidar", "StealC", "Raccoon"]
OTHER_DOMAINS = ["example.net", "example.org", "shop.example.net", "mail.example.org", "portal.example.net"]
FIRST = ["alex", "sam", "jordan", "taylor", "morgan", "casey", "riley", "jamie"]
LAST = ["doe", "roe", "smith", "martin", "test", "sample"]
PATHS = ["/login", "/owa/auth", "/wp-login.php", "/sso", "/vpn/index.html", "/admin"]

log = get_logger("synthetic")


def fake_password(rnd):
    return "".join(rnd.choice(string.ascii_letters + string.digits) for _ in range(10)) + rnd.choice("!#$%")


def fake_line(rnd, domain):
    user = f"{rnd.choice(FIRST)}.{rnd.choice(LAST)}"
    if rnd.random() < 0.5:
        return f"https://{domain}{rnd.choice(PATHS)}:{user}:{fake_password(rnd)}"
    return f"{user}@{domain}:{fake_password(rnd)}"


def fake_message(rnd, client_domains):
    family = rnd.choice(FAMILIES)
    n_logs = rnd.randint(200, 5000)
    lines = []
    for _ in range(rnd.randint(2, 4)):
        if client_domains and rnd.random() < CLIENT_MESSAGE_RATE:
            lines.append(fake_line(rnd, rnd.choice(client_domains)))
        else:
            lines.append(fake_line(rnd, rnd.choice(OTHER_DOMAINS)))
    header = rnd.choice([
        f"[{family} logs] {n_logs:,} fresh logs, URL:LOGIN:PASS sample below",
        f"New {family} stealer drop: {n_logs:,} logs, combolist attached",
        f"{family} infostealer cloud update, {n_logs:,} logs with cookies and passwords",
    ])
    return header + "\n" + "\n".join(lines)


def run():
    state = load_state("synthetic")
    next_id = state.get("next_id", 1)
    rnd = random.Random(next_id)                # reproducible from the message counter
    client_domains = [d for c in watchlist.load() for d in c["domains"]]
    now = datetime.now(timezone.utc)
    docs = []
    for i in range(MESSAGES_PER_RUN):
        posted = now - timedelta(minutes=rnd.randint(0, 24 * 60))
        docs.append({
            "feed": "synthetic",
            "channel": CHANNEL,
            "message_id": next_id + i,
            "date": posted.isoformat(),
            "text": fake_message(rnd, client_domains),
        })
    sent = send_to_logstash(LOGSTASH_PORT, docs, log=log)
    log.info("sent %s synthetic leak messages", sent)
    state["next_id"] = next_id + MESSAGES_PER_RUN
    save_state("synthetic", state)
