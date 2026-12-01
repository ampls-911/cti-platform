"""Scheduler: runs each collector at its own interval, one after another.

A collector that fails is logged and retried at its next turn;
it never stops the other collectors.
"""

import time
from types import SimpleNamespace

import analyzer
import attack
import epss
import github
import nvd
import synthetic_leaks
import telegram_collector
from common import get_logger, load_state, save_state

# (name, module, interval in seconds)
JOBS = [
    ("nvd", nvd, 2 * 3600),        # every 2 hours (FR-01)
    ("github", github, 3600),      # every hour (FR-04)
    ("epss", epss, 24 * 3600),     # daily (FR-02)
    ("attack", attack, 24 * 3600), # daily check, reloads only when MITRE publishes changes (FR-08)
    ("nvd_backfill", SimpleNamespace(run=nvd.backfill), 3600),  # NVD details of referenced CVEs (FR-14)
    ("telegram", telegram_collector, 1800),     # public channels, text only (FR-05)
    ("synthetic", synthetic_leaks, 6 * 3600),   # fictional infostealer messages (FR-16)
    ("analyzer", analyzer, 3600),  # risk score, alerts, health checks (FR-17 to FR-19); runs last
]

log = get_logger("scheduler")


def main():
    log.info("collectors started")
    while True:
        schedule = load_state("scheduler")
        for name, module, interval in JOBS:
            last = schedule.get(name, 0)
            if time.time() - last < interval:
                continue
            log.info("running %s", name)
            try:
                module.run()
                schedule[name] = time.time()
            except Exception:
                log.exception("%s failed, will retry in 10 minutes", name)
                schedule[name] = time.time() - interval + 600
            save_state("scheduler", schedule)
        time.sleep(30)


if __name__ == "__main__":
    main()
