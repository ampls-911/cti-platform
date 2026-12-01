"""Telegram collector: messages of monitored PUBLIC channels (FR-05).

Rules (specification, section on scope and ethics):
  - public channels only, listed in code/telegram/channels.yml; no private group is joined;
  - only the message text is collected: photos, documents and other files are ignored and
    never downloaded;
  - the platform never posts, replies or interacts with anyone;
  - the leak pipeline redacts logins, passwords and e-mail user names before storage.

The account must be logged in once, interactively (it asks for the code Telegram sends):
    docker compose run --rm collectors python telegram_login.py
The session file is kept in the collectors-state volume, never in Git.
"""
import os
from pathlib import Path

import yaml

from common import STATE_DIR, get_logger, load_state, save_state, send_to_logstash

LOGSTASH_PORT = 5015
CHANNELS_FILE = Path(os.environ.get("TELEGRAM_CHANNELS_FILE", "/telegram/channels.yml"))
SESSION = str(STATE_DIR / "telegram")       # Telethon adds ".session"
FIRST_RUN_MESSAGES = 200                    # per channel, on the first run
log = get_logger("telegram")


def credentials():
    api_id = os.environ.get("TELEGRAM_API_ID", "").strip()
    api_hash = os.environ.get("TELEGRAM_API_HASH", "").strip()
    return (int(api_id), api_hash) if api_id and api_hash else (None, None)


def channels():
    if not CHANNELS_FILE.exists():
        return []
    data = yaml.safe_load(CHANNELS_FILE.read_text()) or {}
    return [c.lstrip("@") for c in data.get("channels") or []]


def run():
    api_id, api_hash = credentials()
    names = channels()
    if not api_id:
        log.info("TELEGRAM_API_ID / TELEGRAM_API_HASH not set, skipping")
        return
    if not names:
        log.info("no channel listed in %s, skipping", CHANNELS_FILE)
        return
    if not Path(SESSION + ".session").exists():
        log.warning("not logged in yet: run telegram_login.py once (see the docstring)")
        return

    from telethon.sync import TelegramClient     # imported here: only needed when configured

    state = load_state("telegram")
    docs = []
    with TelegramClient(SESSION, api_id, api_hash) as client:
        if not client.is_user_authorized():
            log.warning("Telegram session expired: run telegram_login.py again")
            return
        for name in names:
            last_id = state.get(name, 0)
            kwargs = {"min_id": last_id, "reverse": True} if last_id else {"limit": FIRST_RUN_MESSAGES}
            count = 0
            try:
                for msg in client.iter_messages(name, **kwargs):
                    text = msg.message                       # text only; media is ignored
                    last_id = max(last_id, msg.id)
                    if not text:
                        continue
                    docs.append({"feed": "telegram", "channel": name, "message_id": msg.id,
                                 "date": msg.date.isoformat(), "text": text})
                    count += 1
            except Exception as e:                           # one bad channel must not stop the others
                log.warning("channel %s: %s", name, e.__class__.__name__)
                continue
            state[name] = last_id
            log.info("channel %s: %s new text messages", name, count)
    sent = send_to_logstash(LOGSTASH_PORT, docs, log=log) if docs else 0
    log.info("sent %s Telegram messages", sent)
    save_state("telegram", state)
