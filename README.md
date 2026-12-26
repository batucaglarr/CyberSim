# CyberSim — Threat Intelligence Dashboard

A full-stack Security Operations Center (SOC) dashboard for critical infrastructure cybersecurity research. Built as part of a master's-level cybersecurity thesis project.

## Overview

CyberSim ingests CVE data from the NVD (National Vulnerability Database), maps vulnerabilities to critical infrastructure sectors (Energy, Water, Finance, Telecom), computes composite risk scores, and overlays MITRE ATT&CK for ICS techniques. Each CVE is then enriched with **CISA KEV** (is it known to be used in attacks?) and **FIRST EPSS** (the estimated chance of exploitation in the next 30 days).

The interface is black, white and grey. Orange marks one thing only: a CVE in the CISA KEV catalogue. Every figure on screen comes from the API — nothing is derived or filled in by the browser.

Data is persisted in **PostgreSQL** (Supabase). A background worker syncs NVD and MITRE on a schedule; the API only ever reads from the database, so **no user request ever hits the NVD API**.

## Tech Stack

| Layer    | Technology                                             |
|----------|--------------------------------------------------------|
| Backend  | Python 3.11+, FastAPI, SQLAlchemy 2 (async), asyncpg   |
| Database | PostgreSQL (Supabase), Alembic migrations              |
| Worker   | APScheduler (AsyncIOScheduler), httpx                  |
| Frontend | React 19, Vite, react-router-dom (no chart or map libraries — all SVG) |
| Data     | NVD REST API v2, CISA KEV, FIRST EPSS, MITRE CTI (GitHub) |

## Architecture

```
NVD API ──┐
CISA KEV ─┤
FIRST EPSS┼──▶  Background worker (APScheduler)  ──▶  PostgreSQL  ──▶  FastAPI  ──▶  Frontend
MITRE ────┘     sync_cves / sync_cisa_advisories / ingest_advisory_cves /
                enrich_cves / resolve_sectors / compute_sector_scores / sync_mitre
```

The worker runs inside the FastAPI process (started in the lifespan handler):

- **sync_cves** — every `SYNC_INTERVAL_HOURS` (default 4h). Incremental by `lastModStartDate`/`lastModEndDate`; full 90-day backfill on first run. Paginated (2000/page), chunked to NVD's 120-day cap, retried with exponential backoff, and recorded in `sync_log`.
- **enrich_cves** — over all stored CVEs. Downloads the CISA KEV catalogue once and matches on CVE ID, then fetches EPSS in batches sized to the API's documented limits. KEV and EPSS are separate steps: either can fail, be logged, and leave existing values untouched without failing the sync.
- **sync_cisa_advisories** — right after enrichment. Reads `changes.csv` from the CISA CSAF repository and downloads only the ICS advisories that changed since the last run (last 2 years). If CISA is unreachable the step is logged as failed and the stored advisories are kept: the cycle continues on the last good data rather than losing it.
- **ingest_advisory_cves** — right after the advisory import. Our NVD sync finds CVEs by keyword, which misses whole sectors: a water-utility CVE whose description never says "water" is never fetched. This job asks NVD for the exact CVE ids that recent advisories name in our four sectors and that we do not already hold. The 90-day rule is unchanged and applied to the **CVE's own published date**, never the advisory's, so a new advisory about an old CVE brings in nothing. Requests are one id each, paced by the same inter-request delay as the rest of the NVD client. Every id asked about is recorded in `advisory_cve_lookups`, so repeating the import neither duplicates rows nor re-asks about a CVE that fell outside the window.
- **enrich_cves** — runs after ingestion so CVEs that arrived from an advisory get their KEV and EPSS in the same cycle.
- **resolve_sectors** — right after enrichment. Rebuilds `cve_sectors`, one row per (CVE, sector) with the rule behind it. Sources are tried in order — CISA advisory, then CPE vendor/product, then description keyword — and a later source is used only when the earlier one names none of the four sectors we track. Matching is on exact CVE ID; a vendor name is never used to guess which advisory applies. A CVE can belong to several sectors.
- **compute_sector_scores** — right after sector resolution. Recomputes risk and writes a daily snapshot row per sector into `sector_scores` (the real time series behind `/api/trend`).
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
| `DB_POOL_SIZE`       | Connections kept open (default `5`)                                |
| `DB_MAX_OVERFLOW`    | Extra connections allowed under load (default `2`)                 |
| `DB_POOL_TIMEOUT`    | Seconds to wait for a free connection (default `30`)               |
| `DB_POOL_RECYCLE`    | Seconds before a pooled connection is replaced (default `1800`)    |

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
python -m backend.sync            # CVEs + KEV/EPSS enrichment + sector scores
python -m backend.sync --enrich   # KEV + EPSS over all stored CVEs only
python -m backend.sync --mitre    # MITRE techniques only
python -m backend.sync --all      # everything
```

`enrich_cves` runs after every `sync_cves`, over **all** stored CVEs rather than
just the new ones: an old CVE can enter the KEV catalogue at any time, and EPSS
scores change daily. KEV and EPSS are enriched in separate steps — a failure in
either is logged and leaves the existing values alone, and neither can fail the
NVD sync.

### Tests

```bash
pip install -r backend/requirements-dev.txt
python -m pytest -q
```

The suite runs against in-memory SQLite and makes no network calls (an autouse
fixture blocks outbound HTTP).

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
| `GET /api/cves`             | CVE list: `sector`, `severity`, `kev`, `new`, `q`, `sort` (cvss/epss/published), `page`, `page_size`. Returns the rows, the total, and the count for every filter option given the other active filters. Called with no query parameters it returns the old plain array. |
| `GET /api/cves/{sector}`    | CVEs filtered by sector (energy/water/finance/telecom)|
| `GET /api/risk-scores`      | Composite risk score per sector, plus its three parts (cvss, weight, frequency) on the same 0–10 scale, which add up to the total |
| `GET /api/changes?hours=24` | New CVEs, how many are critical, how many newly in KEV, and sector scores that moved since the previous daily snapshot. Says so explicitly when there is no earlier snapshot to compare with. |
| `GET /api/timeline?days=90` | Every CVE in the window as `{id, sector, cvss, severity, kev, published_at}` — light enough for the strips |
| `GET /api/mitre-techniques` | Every live ICS technique, grouped into columns by tactic taken from `kill_chain_phases`. A technique can appear under several tactics; revoked and deprecated ones are skipped. |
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

`/api/risk-scores` returns the three terms alongside the total. They are already
on the same 0–10 scale as the composite and are rounded so that they add up to
it exactly; the formula itself is unchanged.

## Pages

Five real routes, each with its own URL. The back button and a refresh both
work everywhere, and the filters live in the address bar, so a link to what you
are looking at is just the URL.

| Route             | What it holds                                                                 |
|-------------------|-------------------------------------------------------------------------------|
| `/`               | The last 24 hours, sector scores, the dotted origin map, one 90-day strip per sector, the score breakdown, and the four CVEs to deal with first. Choosing a sector updates the map, strips, breakdown and table together. |
| `/cves`           | The full list: search, filters that carry their own counts, sorting, paging, a detail panel beside the table with a real NVD link, and CSV export of the current filter |
| `/sectors/:sector`| One sector: its strip, all of its CVEs, the score breakdown, and the groups known to target it |
| `/techniques`     | Every live ICS technique in columns by tactic, searchable, each linking to its MITRE page |
| `/reports`        | Severity split, the sector table, the last 7 days, and CSV, JSON and report export |

## Design rules

- Black, white and greys. **Orange `#f08a24` means one thing: the CVE is in the
  CISA KEV catalogue** ("Used in attacks"). It is also the focus ring. Nothing
  else is coloured.
- No emoji, no decorative icons, no donuts, no glow, no gradients, no rounded cards.
- Hanken Grotesk, self-hosted, with tabular numbers.
- A sector with no CVEs shows "No data", never a score. A CVE with no EPSS
  estimate shows "No estimate", never 0.
- When nothing on a list is in KEV the row stays and says "None of these are
  known to be used in attacks" — it is not hidden.
- The map shows the attributed origins of known groups and says so:
  "Reference data, not live traffic". There is no live traffic and no ticker.
- When our own API is unreachable the app says "CyberSim cannot reach its
  server. Showing the last loaded data." and keeps the last response on screen.
  It does not blame NVD, and it never renders a figure the server did not send.
- Works at 390px wide: the menu wraps, tables scroll in their own box, every
  tap target is at least 44px, and the whole thing is keyboard usable.

## Resilience & Data Quality

- **Persistent storage**: all CVEs, sector snapshots, and MITRE techniques live in PostgreSQL; the API never calls external services on a user request
- **Incremental sync**: only CVEs modified since the last successful sync are fetched; the first run does a 90-day backfill
- **Retry logic**: every NVD HTTP call retries up to 3 times with exponential backoff
- **Never crashes the app**: a failed sync is logged, recorded in `sync_log`, and exits cleanly
- **Audit trail**: one `sync_log` row per run (`success` / `partial` / `failed`) with fetched/inserted/updated counts; surfaced via `/api/sync-status` and `/api/health`
- **Frontend retry**: each API call retries twice (2s / 4s delay) and preserves the last successful response on failure
- **Enrichment never destroys data**: an empty KEV catalogue is treated as a failed download rather than "nothing is exploited", and only EPSS values actually returned are written
- **No invented figures**: where a response is missing the page says so ("Could not load …") instead of rendering zeros; the 7-day trend shows the real counts, including zero days
- **Bounded connection pool**: Supabase's session-mode pooler caps total client connections, so the pool is bounded well below it (`DB_POOL_SIZE`, `DB_MAX_OVERFLOW`) to leave room for migrations, manual syncs and a second instance

## Database Schema

| Table              | Purpose                                                              |
|--------------------|----------------------------------------------------------------------|
| `cves`             | One row per CVE (description, CVSS, `cvss_source`, severity, sector, risk score, `kev`, `kev_date_added`, `epss`, `epss_percentile`, `enriched_at`) |
| `sector_scores`    | Daily snapshot per sector — the real risk-score time series          |
| `mitre_techniques` | MITRE ATT&CK for ICS techniques, classified by sector                |
| `cisa_advisories`  | CISA ICS advisories: id, title, release date, URL, sectors, CVE IDs   |
| `cve_sectors`      | One row per (CVE, sector) with the source (cisa/cpe/keyword), the evidence and the advisory URL |
| `advisory_cve_lookups` | Every CVE id asked of NVD because an advisory named it, and the outcome (imported / too_old / not_found / failed) |
| `sync_log`         | One row per sync run for observability                               |

Migrations are managed with Alembic (`backend/alembic/`). Apply with `alembic upgrade head` from the project root.

## Data Sources

- **NVD API v2**: `https://services.nvd.nist.gov/rest/json/cves/2.0`
- **CISA KEV**: `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` — one download per run, matched on CVE ID
- **FIRST EPSS**: `https://api.first.org/data/v1/epss` — IDs are batched to stay inside the documented 2000-character limit on the `cve` parameter, with retry and backoff per batch. No EPSS value is stored as `NULL` and shown as "No estimate", never as 0.
- **MITRE ATT&CK for ICS**: `https://github.com/mitre/cti` (ICS attack bundle). The ATT&CK group entries are also the source for the threat groups in `backend/actors.py`.
- **CISA CSAF advisories**: `https://github.com/cisagov/CSAF` (`csaf_files/OT/white`). Each advisory names its critical-infrastructure sectors in `document.notes[]`, under the note titled "Critical infrastructure sectors". Only Energy, Financial Services, Water and Wastewater Systems, and Communications are mapped, to Energy, Finance, Water and Telecom. Advisories are also the source for **ingest_advisory_cves**, which fetches the CVEs they name by exact id. CSAF carries a CVSS per vulnerability; when NVD has no score for a CVE yet, that score is stored with `cvss_source = 'cisa'` and the page says so. With neither source scoring it, the CVE stays unscored — never zero.

All are credited in the dashboard footer.

### Attribution

Every threat group, its country and each of its sector links is backed by a MITRE ATT&CK group entry or a published CISA advisory, recorded next to the claim in `backend/actors.py`. Claims that no official source supports are listed in `UNVERIFIED` in the same file and are not served anywhere. The documented attacks shown per sector are history only and never feed into a risk score.

## Notes

- NVD API is rate-limited; the worker spaces out requests (tighter with an API key) and sends the key in the case-sensitive `apiKey` header
- The API reads only from PostgreSQL; the frontend auto-refreshes every 60 seconds
- The background worker runs inside the API process — no separate service to deploy for the MVP
