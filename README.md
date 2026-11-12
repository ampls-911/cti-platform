# Cyber Threat Intelligence Platform Using Big Data Frameworks

Big Data Frameworks mini-project, IT Business School, 2026-2027.
Author: Garaali Mohamed Amine. Supervisor: Dr. Dalel Ayed Lakhal.

A platform that collects, correlates and prioritizes public threat intelligence
(CVEs, GitHub exploits, leak announcements, IOCs, MITRE ATT&CK) with the Elastic Stack.

- `code/`   the platform (Docker Compose, Logstash pipelines, collectors)
- `report/` the project report (LaTeX + PDF), updated after each phase

## Start the platform

```
cd code
copy .env.example .env      # then fill in the API keys
docker compose up -d
```

Kibana: http://localhost:5601
