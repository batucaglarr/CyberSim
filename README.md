# CyberSim

A threat intelligence dashboard that tracks public vulnerabilities affecting four critical infrastructure sectors: energy, water, finance and telecom.

Live site: **https://cyber-sim-mauve.vercel.app**

![The CyberSim overview page](docs/images/overview.png)

CyberSim started as an engineering course project during my M.Sc. in Computer Science. It was later rebuilt and deployed.

## What it does

A background worker pulls CVEs from the National Vulnerability Database every four hours and stores them in PostgreSQL. Each CVE is then:

- enriched with **CISA KEV** (is it known to be used in real attacks?) and **FIRST EPSS** (the estimated chance of exploitation in the next 30 days),
- assigned to one or more sectors, using CISA ICS advisories first, then CPE vendor and product names, then description keywords, with the deciding evidence stored next to the result,
- rolled into a risk score per sector, snapshotted once a day so the trend line is real history rather than a recomputation.

The API only ever reads from the database, so no visitor request reaches NVD.

Every figure on screen comes from the API. A sector with no CVEs shows "No data" instead of a score, and a CVE with no EPSS estimate shows "No estimate" instead of zero. Orange means one thing only: the CVE is in the CISA KEV catalogue.

The dashboard has five pages: overview, the full CVE list, one page per sector, MITRE ATT&CK for ICS techniques, and reports.

![The CVE list, with filters that carry their own counts](docs/images/cves.png)

![The water sector page, showing how its score is made up](docs/images/sector-water.png)

## Data sources

| Source | Used for |
|--------|----------|
| [NVD API v2](https://services.nvd.nist.gov/rest/json/cves/2.0) | The CVEs themselves: description, CVSS, published date, CPE list |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Whether a vulnerability is known to be exploited |
| [FIRST EPSS](https://www.first.org/epss/) | Estimated chance of exploitation in the next 30 days |
| [CISA CSAF advisories](https://github.com/cisagov/CSAF) | Which sectors an ICS advisory names, and which CVEs it covers |
| [MITRE ATT&CK for ICS](https://github.com/mitre/cti) | ICS techniques, and the threat groups shown on the map |

Every threat group, its country and each of its sector links is backed by a MITRE ATT&CK entry or a published CISA advisory, recorded next to the claim in `backend/actors.py`. Claims no official source supports are listed as `UNVERIFIED` in the same file and are never served.

## Architecture

```mermaid
flowchart LR
    NVD["NVD API v2"] --> W
    KEV["CISA KEV"] --> W
    EPSS["FIRST EPSS"] --> W
    CSAF["CISA CSAF advisories"] --> W
    MITRE["MITRE ATT&CK for ICS"] --> W
    W["Background worker<br/>(APScheduler, inside the API process)"] --> DB[("PostgreSQL<br/>Supabase")]
    DB --> API["FastAPI<br/>read-only API"]
    API --> UI["React SPA<br/>Vercel"]
```

The worker runs seven jobs in order on each cycle: fetch CVEs, enrich with KEV and EPSS, import changed CISA advisories, fetch the CVEs those advisories name, enrich again, resolve sectors, and recompute sector scores. MITRE techniques reload weekly. Each job logs its outcome; a step that fails leaves the previous good data in place rather than wiping it.

## Score formula

```
score = avg_cvss x 0.5  +  sector_weight x 10 x 0.3  +  normalised_frequency x 10 x 0.2
```

| Sector | Weight |
|--------|--------|
| Energy | 1.0 |
| Finance | 0.9 |
| Water | 0.85 |
| Telecom | 0.7 |

Each of the three terms is already a number of points out of 10, so they add up to the total exactly. `/api/risk-scores` returns the parts alongside the score, which is what the "How the score adds up" panel shows. A sector with no CVEs in the window returns `null`, not a weight-only score.

This is a composite of my own design, not a published standard. See [Known limitations](#known-limitations).

## Tech stack

| Layer | Technology |
|-------|-----------|
| Backend | Python 3.13, FastAPI, SQLAlchemy 2 (async), asyncpg |
| Database | PostgreSQL on Supabase, Alembic migrations |
| Worker | APScheduler, httpx |
| Frontend | React 19, Vite 8, react-router-dom 7 |
| Hosting | Railway (API), Vercel (frontend) |

No chart or map library. The strips, the score bars and the dotted world map are hand-written SVG.

## Quick start

Run backend commands from the project root so the `backend` package resolves.

```bash
pip install -r backend/requirements.txt
cp backend/.env.example backend/.env     # then fill in DATABASE_URL and NVD_API_KEY

alembic upgrade head                     # create the schema
python -m backend.sync --all             # first 90-day backfill
python -m uvicorn backend.main:app --reload --port 8000
```

The API is then on `http://localhost:8000`.

```bash
cd frontend
npm install
npm run dev
```

The dashboard is then on `http://localhost:5173`.

Full variable reference in [docs/configuration.md](docs/configuration.md).

## Tests

```bash
pip install -r backend/requirements-dev.txt
python -m pytest -q
```

248 tests. They run against in-memory SQLite and make no network calls: an autouse fixture blocks outbound HTTP, so a test that forgets to mock a client fails instead of hitting NVD.

## Known limitations

- **Rolling 90-day window.** The first sync backfills 90 days and later syncs are incremental. Older CVEs are never backfilled, so the dashboard is a current-risk view, not an archive.
- **Sector classification is a heuristic.** CISA advisories give exact attributions, but most CVEs fall through to CPE and keyword matching, and roughly a third of stored CVEs end up unclassified. They are shown as "Unclassified" rather than being forced into a sector.
- **The risk score is not a standard.** The weights are my own judgement about relative consequence, not a published or validated model. The parts are shown so the number can be argued with.
- **One process.** The worker runs inside the API process, so running a second instance would run the sync twice. Splitting it into its own service is the next step if the data set grows.
- **Database TLS is `require`, not `verify-full`.** The connection is always encrypted, but the server certificate is not verified. Hardening it needs Supabase's CA bundle shipped with the deploy; it is a config change, not a code change.
- **No authentication.** The API is public and read-only, and serves only data that is already public.
- **The map is reference data.** It shows the attributed origins of known groups, not live traffic, and says so on the page.

## Documentation

| Document | Contents |
|----------|----------|
| [docs/configuration.md](docs/configuration.md) | Every environment variable, and the database TLS modes |
| [docs/deployment.md](docs/deployment.md) | Deploying the API to Railway and the frontend to Vercel |
| [docs/api.md](docs/api.md) | Every endpoint, its parameters and what it returns |
| [docs/database.md](docs/database.md) | Tables, what each one holds, and migrations |
