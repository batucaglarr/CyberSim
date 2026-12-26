# CyberSim — Threat Intelligence Dashboard

A full-stack Security Operations Center (SOC) dashboard for critical infrastructure cybersecurity research. Built as part of a master's-level cybersecurity thesis project.

## Overview

CyberSim ingests CVE data from the NVD (National Vulnerability Database), maps vulnerabilities to critical infrastructure sectors (Energy, Water, Finance, Telecom), computes composite risk scores, and overlays MITRE ATT&CK/ICS techniques — all displayed in a Bloomberg-terminal-style dark dashboard with a live threat-actor world map.

Data is persisted in **PostgreSQL** (Supabase). A background worker syncs NVD and MITRE on a schedule; the API only ever reads from the database, so **no user request ever hits the NVD API**.

## Tech Stack

| Layer    | Technology                                             |
|----------|--------------------------------------------------------|
| Backend  | Python 3.11+, FastAPI, SQLAlchemy 2 (async), asyncpg   |
| Database | PostgreSQL (Supabase), Alembic migrations              |
| Worker   | APScheduler (AsyncIOScheduler), httpx                  |
| Frontend | React 18, Vite, Recharts, Leaflet.js                   |
| Data     | NVD REST API v2, MITRE CTI (GitHub)                    |

## Architecture

```
NVD API ─┐
MITRE ───┼──▶  Background worker (APScheduler)  ──▶  PostgreSQL  ──▶  FastAPI  ──▶  Frontend
         │     sync_cves / compute_sector_scores / sync_mitre
```

The worker runs inside the FastAPI process (started in the lifespan handler):

- **sync_cves** — every `SYNC_INTERVAL_HOURS` (default 4h). Incremental by `lastModStartDate`/`lastModEndDate`; full 90-day backfill on first run. Paginated (2000/page), chunked to NVD's 120-day cap, retried with exponential backoff, and recorded in `sync_log`.
- **compute_sector_scores** — right after each CVE sync. Recomputes risk and writes a daily snapshot row per sector into `sector_scores` (the real time series behind `/api/trend`).
- **sync_mitre** — weekly. Reloads MITRE ATT&CK for ICS into `mitre_techniques`.

## Configuration

All config is read from `backend/.env` (see `backend/.env.example`):

| Variable             | Description                                                        |
|----------------------|--------------------------------------------------------------------|
| `DATABASE_URL`       | Supabase Postgres URL, **`postgresql+asyncpg://` scheme**          |
| `NVD_API_KEY`        | NVD API key (sent in the case-sensitive `apiKey` header)           |
| `ALLOWED_ORIGINS`    | Comma-separated CORS origins, e.g. `http://localhost:5173`         |
| `SYNC_INTERVAL_HOURS`| CVE sync cadence in hours (default `4`)                            |
| `DB_SSL_MODE`        | Database TLS mode (default `require`); see [Database TLS](#database-tls) |

`backend/.env` is git-ignored. Copy `backend/.env.example` to `backend/.env` and fill in real values.

## Setup

### Backend

Run everything from the **project root** (`cybersim/`) so the `backend` package resolves:

```bash
cd cybersim
pip install -r backend/requirements.txt
cp backend/.env.example backend/.env    # then edit backend/.env

# 1. Create the database schema
alembic upgrade head

# 2. Trigger the first sync (full 90-day backfill + sector scores + MITRE)
python -m backend.sync --all

# 3. Start the API (the background worker starts automatically in the lifespan)
python -m uvicorn backend.main:app --reload --port 8000
```

> **Note (Windows):** Use `python -m uvicorn` instead of `uvicorn` if the command is not found in PATH.

> The scheduler also auto-triggers an initial backfill on startup if the tables are empty, so step 2 is optional — but running it explicitly lets you watch the first sync finish before serving traffic.

#### Running a sync manually

```bash
python -m backend.sync            # CVEs + sector scores
python -m backend.sync --mitre    # MITRE techniques only
python -m backend.sync --all      # everything
```

API will be live at `http://localhost:8000`

### Frontend

```bash
cd cybersim/frontend
npm install
npm run dev
```

Dashboard will be live at `http://localhost:5173`

## Deployment (Railway)

The repo is Railway-ready via `railway.toml` (Nixpacks builder). The Python version is pinned in `.python-version`, and a root `requirements.txt` forwards to `backend/requirements.txt` so Nixpacks installs dependencies from the repo root.

**On boot, Railway runs:**

```
alembic upgrade head && uvicorn backend.main:app --host 0.0.0.0 --port $PORT
```

`alembic upgrade head` applies any pending migrations first; only if it succeeds does the API start. The two run as separate processes, so the background sync worker (which lives in `backend.main`'s lifespan) never runs during the migration step. The server binds `0.0.0.0` and reads the port from `$PORT` (Railway injects it; locally it defaults to `8000`).

Health check: `GET /api/health` (timeout 300s). Restart policy: `on_failure`.

If `DATABASE_URL` is missing or the database is unreachable at startup, the app logs a clear error and exits non-zero instead of serving a half-working API.

**Environment variables to set in Railway:**

| Variable              | Required | Notes                                                        |
|-----------------------|----------|--------------------------------------------------------------|
| `DATABASE_URL`        | yes      | Supabase Postgres, `postgresql+asyncpg://` scheme            |
| `NVD_API_KEY`         | yes      | Sent in the case-sensitive `apiKey` header                   |
| `ALLOWED_ORIGINS`     | yes      | Comma-separated, no spaces required (e.g. your frontend URL) |
| `SYNC_INTERVAL_HOURS` | no       | Defaults to `4`                                              |
| `DB_SSL_MODE`         | no       | Database TLS mode; defaults to `require` (see below)         |
| `PORT`                | no       | Injected by Railway; defaults to `8000` locally              |

> `ALLOWED_ORIGINS` set to an empty value allows **no** origins (it never falls back to `*`). Leave it unset to use the `http://localhost:5173` default, or list explicit origins.

### Database TLS

The database connection requires TLS explicitly rather than relying on driver negotiation. The mode is controlled by `DB_SSL_MODE` (default `require`):

| Mode          | Encrypted | Cert chain verified | Hostname verified |
|---------------|-----------|---------------------|-------------------|
| `require`     | yes       | no                  | no                |
| `verify-ca`   | yes       | yes                 | no                |
| `verify-full` | yes       | yes                 | yes               |
| `disable`     | no        | —                   | —                 |

The default is `require`: the connection is always encrypted, but the server certificate is **not** verified. **`verify-full`** (verify the full chain against Supabase's CA bundle *and* match the hostname) is the hardened option — it defeats man-in-the-middle attacks that `require` does not. It is **not enabled yet** because it needs Supabase's CA certificate bundle shipped with the deploy and the connection host to match the certificate's name; the connection currently goes through the Supabase pooler host, so this needs verification before flipping it on. Because `DB_SSL_MODE` is read from the environment, tightening to `verify-full` later is a config change, not a code change (point `_build_ssl()` at the CA bundle via the context if your Python trust store does not already include it).

## Frontend Deployment (Vercel)

The frontend is a Vite SPA. All API calls go through `frontend/src/api.js`, whose base URL is read from `VITE_API_URL` at build time (falling back to `http://localhost:8000` for local dev). `frontend/vercel.json` adds SPA rewrites so client-side routes (`/cve-feed`, `/mitre`, …) don't 404 on refresh.

**Vercel project settings:**

| Setting           | Value              |
|-------------------|--------------------|
| Root directory    | `frontend`         |
| Build command     | `npm run build`    |
| Output directory  | `dist`             |
| Install command   | `npm install`      |

**Environment variable Vercel needs:**

| Variable       | Value                                                        |
|----------------|--------------------------------------------------------------|
| `VITE_API_URL` | `https://cybersim-production-c5f67404.up.railway.app` (no trailing slash) |

`VITE_API_URL` is baked in at build time, so set it before building and redeploy after changing it. Copy `frontend/.env.example` to `frontend/.env` for local overrides (git-ignored). If the backend is unreachable, the dashboard shows the offline banner and keeps the last successful data rather than going blank.

## API Reference

| Endpoint                    | Description                                           |
|-----------------------------|-------------------------------------------------------|
| `GET /api/cves`             | All CVEs (last 90 days, ICS/SCADA keywords)           |
| `GET /api/cves/{sector}`    | CVEs filtered by sector (energy/water/finance/telecom)|
| `GET /api/risk-scores`      | Composite risk score per sector                       |
| `GET /api/mitre-techniques` | Top MITRE ATT&CK/ICS techniques per sector            |
| `GET /api/stats`            | Summary stats + 7-day trend + severity counts         |
| `GET /api/trend?days=30`    | Real historical sector risk time series (`sector_scores`) |
| `GET /api/threat-actors`    | APT group locations, affiliated sectors, and CVEs     |
| `GET /api/summary`          | Headline summary, top threat, trend direction         |
| `GET /api/health`           | DB connectivity, last sync time/status, CVE count     |
| `GET /api/sync-status`      | Latest `sync_log` row                                 |
| `GET /health`               | Lightweight liveness check                            |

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

- **Persistent storage**: all CVEs, sector snapshots, and MITRE techniques live in PostgreSQL; the API never calls external services on a user request
- **Incremental sync**: only CVEs modified since the last successful sync are fetched; the first run does a 90-day backfill
- **Retry logic**: every NVD HTTP call retries up to 3 times with exponential backoff
- **Never crashes the app**: a failed sync is logged, recorded in `sync_log`, and exits cleanly
- **Audit trail**: one `sync_log` row per run (`success` / `partial` / `failed`) with fetched/inserted/updated counts; surfaced via `/api/sync-status` and `/api/health`
- **Frontend retry**: each API call retries twice (2s / 4s delay) and preserves the last successful response on failure

## Database Schema

| Table              | Purpose                                                              |
|--------------------|----------------------------------------------------------------------|
| `cves`             | One row per CVE (description, CVSS, severity, sector, risk score)    |
| `sector_scores`    | Daily snapshot per sector — the real risk-score time series          |
| `mitre_techniques` | MITRE ATT&CK for ICS techniques, classified by sector                |
| `sync_log`         | One row per sync run for observability                               |

Migrations are managed with Alembic (`backend/alembic/`). Apply with `alembic upgrade head` from the project root.

## Data Sources

- **NVD API v2**: `https://services.nvd.nist.gov/rest/json/cves/2.0`
- **MITRE ATT&CK for ICS**: `https://github.com/mitre/cti` (ICS attack bundle)

## Notes

- NVD API is rate-limited; the worker spaces out requests (tighter with an API key) and sends the key in the case-sensitive `apiKey` header
- The API reads only from PostgreSQL; the frontend auto-refreshes every 60 seconds
- The background worker runs inside the API process — no separate service to deploy for the MVP
