# CyberSim — Threat Intelligence Dashboard

A full-stack Security Operations Center (SOC) dashboard for critical infrastructure cybersecurity research. Built as part of a master's-level cybersecurity thesis project.

## Overview

CyberSim ingests live CVE data from the NVD (National Vulnerability Database), maps vulnerabilities to critical infrastructure sectors (Energy, Water, Finance, Telecom), computes composite risk scores, and overlays MITRE ATT&CK/ICS techniques — all displayed in a Bloomberg-terminal-style dark dashboard with a live threat-actor world map.

## Tech Stack

| Layer    | Technology                              |
|----------|-----------------------------------------|
| Backend  | Python 3.11+, FastAPI, httpx, uvicorn   |
| Frontend | React 18, Vite, Recharts, Leaflet.js    |
| Data     | NVD REST API v2, MITRE CTI (GitHub)     |

## Setup

### Backend

```bash
cd cybersim/backend
pip install -r requirements.txt
python -m uvicorn main:app --reload --port 8000
```

> **Note (Windows):** Use `python -m uvicorn` instead of `uvicorn` if the command is not found in PATH.

API will be live at `http://localhost:8000`

### Frontend

```bash
cd cybersim/frontend
npm install
npm run dev
```

Dashboard will be live at `http://localhost:5173`

## API Reference

| Endpoint                    | Description                                           |
|-----------------------------|-------------------------------------------------------|
| `GET /api/cves`             | All CVEs (last 90 days, ICS/SCADA keywords)           |
| `GET /api/cves/{sector}`    | CVEs filtered by sector (energy/water/finance/telecom)|
| `GET /api/risk-scores`      | Composite risk score per sector                       |
| `GET /api/mitre-techniques` | Top MITRE ATT&CK/ICS techniques per sector            |
| `GET /api/stats`            | Summary stats + 7-day trend + severity counts         |
| `GET /api/threat-actors`    | APT group locations, affiliated sectors, and CVEs     |
| `GET /api/summary`          | Headline summary, top threat, trend direction         |
| `GET /health`               | Health check                                          |

### Risk Score Formula

```
composite_score = (avg_cvss × 0.5) + (sector_weight × 10 × 0.3) + (normalized_frequency × 10 × 0.2)

Sector weights: Energy=1.0 | Finance=0.9 | Water=0.85 | Telecom=0.7
```

## Dashboard Panels

- **Panel A** — Total CVE count, severity donut chart, THREAT LEVEL indicator (CRITICAL / HIGH / ELEVATED / NOMINAL)
- **Panel B** — 7-day CVE trend bar chart with trend direction label (▲ INCREASING / — STABLE / ▼ DECREASING)
- **Panel C** — Live CVE notification feed (● LIVE), sorted by CVSS, top 15 only
- **Panel D** — Sector risk index bars + MITRE ATT&CK/ICS technique count
- **Panel E** — World map: APT actor markers, animated attack arc overlays, sector filter buttons, live attack ticker
- **Panel F** — Severity breakdown, count-up animation for critical CVEs, system status indicator

## Pages

| Page           | Description                                                    |
|----------------|----------------------------------------------------------------|
| CVE Feed       | Full sortable/filterable CVE table, severity bar, CSV export   |
| MITRE ATT&CK   | All ICS techniques grouped by sector with tactic badges        |
| Sectors        | Per-sector deep dive: risk score, top threat CVE, CVE list     |
| Reports        | Aggregate stats, radar chart, severity trends, export          |

## Resilience & Data Quality

- **Fallback data**: 55 realistic CVEs and 48 MITRE techniques are pre-loaded at startup so all panels always show data — even if NVD and MITRE APIs are unreachable
- **Retry logic**: NVD keyword fetches retry up to 3 times with 2-second delays before falling back to cached data
- **Background refresh**: Live NVD data is merged on top of fallback data every hour; fallback CVEs are never overwritten
- **Frontend retry**: Each API call retries twice (2s / 4s delay) and preserves the last successful response on failure

## Data Sources

- **NVD API v2**: `https://services.nvd.nist.gov/rest/json/cves/2.0`
- **MITRE ATT&CK for ICS**: `https://github.com/mitre/cti` (ICS attack bundle)

## Notes

- NVD API is rate-limited; the backend adds 0.8s delays between keyword searches
- All data is cached in memory for 1 hour; frontend auto-refreshes every 60 seconds
- Dashboard renders gracefully with fallback data if APIs are unreachable
