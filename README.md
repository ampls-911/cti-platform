# Cyber Threat Intelligence Platform

A threat intelligence platform built on the Elastic Stack. It collects public vulnerability,
exploit and indicator data, links it around CVE identifiers, ranks every CVE by risk, and
raises alerts for a watchlist of clients. Results are presented in two Kibana dashboards:
one for the Blue Team (defense), one for the Red Team (offense).

Mini-project for the Big Data Frameworks course, IT Business School (Tunisia), 2026-2027,
based on the EY end-of-studies subject *Cyber Threat Intelligence Platform*.
Author: Garaali Mohamed Amine. Supervisor: Dr. Dalel Ayed Lakhal.

![Blue Team dashboard](docs/screenshots/blue-team-alerts.png)

## What it does

- **Collects** about 500,000 records from public sources, on a schedule, with rate limits respected.
- **Normalizes** every source to one schema based on the Elastic Common Schema (ECS), so a single
  query on `vulnerability.id` returns a CVE's NVD record, KEV status, EPSS score, public exploit
  repositories, news articles and ATT&CK references.
- **Ranks** about 34,000 CVEs with a risk score:
  `35 x CVSS/10 + 25 x EPSS + 20 x KEV + 10 x public exploit + 10 x client match`.
  Each component is stored with the total, so the score can be explained.
- **Alerts** on six rules (new critical CVE on a client product, exploitation confirmed, new public
  exploit, new offensive tool, leak mention, active IOC for a tracked malware). Each alert is raised once.
- **Monitors itself**: a health check raises an alert when a source stops updating.
- **Monitors leaks** in public Telegram channels and a synthetic infostealer dataset, redacting
  logins, passwords and e-mail user names before anything is stored.

## Data sources

| Source | Data | Collection |
|---|---|---|
| NVD (NIST) | CVE records, CVSS scores, affected products (CPE) | Python, every 2 h |
| CISA KEV | CVEs exploited in the wild | Logstash, every 6 h |
| FIRST EPSS | Exploitation probability of every CVE | Python, daily |
| GitHub | Repositories mentioning CVEs, offensive tools (metadata only) | Python, hourly |
| abuse.ch | ThreatFox, URLhaus and Feodo Tracker indicators | Logstash, hourly |
| MITRE ATT&CK | Techniques, groups, malware, campaigns (STIX 2.1) | Python, daily |
| Security news | The Hacker News, BleepingComputer, SecurityWeek | Logstash, every 15 min |
| Telegram | Public channel messages, text only | Python, every 30 min (optional) |

## Architecture

![Architecture](report/figures/architecture.png)

Everything runs in Docker Compose on a single machine:

| Container | Role |
|---|---|
| `elasticsearch` | Storage and search (8.17.0, single node, localhost only) |
| `kibana` | Dashboards |
| `logstash` | One pipeline per source: parsing, normalization, deduplication |
| `collectors` | Python jobs for API sources, NVD backfill, and the hourly analyzer |
| `es-setup` | Installs the index templates before Logstash starts |
| `kibana-setup` | Creates the data views and dashboards |

The analyzer writes three derived indices: `cti-risk` (one document per CVE), `cti-alerts`
and `cti-health`.

## Getting started

Requirements: Docker with Compose, about 6 GB of free memory, and free API keys for
NVD, GitHub and abuse.ch (see `code/.env.example`).

```
cd code
cp .env.example .env          # fill in the keys
docker compose up -d --build
docker compose exec collectors python check_keys.py
```

Open Kibana at http://localhost:5601 and go to **Dashboards**. The first full load takes about
20 minutes. More details, including how to edit the client watchlist and enable Telegram, are
in [code/README.md](code/README.md).

## Repository layout

```
code/
  docker-compose.yml
  collectors/              Python collectors, analyzer, setup jobs
  logstash/pipeline/       one pipeline per source
  elasticsearch/templates/ index templates (field types)
  watchlist/clients.yml    fictional clients and their products
  telegram/channels.yml    public channels to monitor
  kibana/                  exported dashboards
report/                    project report (LaTeX and PDF)
docs/screenshots/
```

## Data protection and ethics

- No real stolen credentials are collected or stored. Leak monitoring is demonstrated with a
  synthetic dataset using reserved `.example` domains, in line with Tunisian Organic Law 2004-63.
- Exploit code is never cloned or executed: only repository metadata is collected.
- Telegram collection is limited to public channels and message text, with no interaction.
- API keys stay in a local `.env` file that is excluded from version control.

## Report

The full report (context, state of the art, design and results) is in
[report/rapport.pdf](report/rapport.pdf).
