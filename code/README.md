# Cyber Threat Intelligence Platform — code

Big Data Frameworks mini-project, ITBS 2026-2027.

This folder will hold the platform built in phase 1 onward:

```
code/
  docker-compose.yml     Elastic Stack 8.17.0 + collectors
  .env                   API keys (never committed to Git)
  logstash/config/       pipelines.yml (list of pipelines)
  logstash/pipeline/     one pipeline per source family
  collectors/github/     Python GitHub collector
  collectors/telegram/   Python Telegram collector
  elasticsearch/         index templates
  kibana/                exported dashboards (NDJSON)
```

Status: phase 1 in progress (core stack + heartbeat test pipeline).
