# Configuration

All backend configuration comes from environment variables. Nothing is hardcoded.

Locally they are read from `backend/.env`, which is git-ignored. Copy `backend/.env.example` to `backend/.env` and fill in real values. In production they are set in the hosting provider's dashboard, see [deployment.md](deployment.md).

## Backend variables

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `DATABASE_URL` | yes | none | PostgreSQL connection string. Must use the `postgresql+asyncpg://` scheme. On Supabase, use the connection pooler host. |
| `NVD_API_KEY` | yes | none | NVD API key, from https://nvd.nist.gov/developers/request-an-api-key. Sent in the case-sensitive `apiKey` header. Without one, NVD rate limits are far tighter and a backfill takes much longer. |
| `ALLOWED_ORIGINS` | yes in production | `http://localhost:5173` | Comma-separated CORS origins. An empty value allows no origins; it never falls back to `*`. |
| `SYNC_INTERVAL_HOURS` | no | `4` | How often the worker syncs CVEs from NVD. |
| `PORT` | no | `8000` | Port the server binds to. Railway injects this. The server always binds `0.0.0.0`. |
| `DB_SSL_MODE` | no | `require` | Database TLS mode. See below. |
| `DB_POOL_SIZE` | no | `5` | Connections kept open. |
| `DB_MAX_OVERFLOW` | no | `2` | Extra connections allowed under load. |
| `DB_POOL_TIMEOUT` | no | `30` | Seconds to wait for a free connection. |
| `DB_POOL_RECYCLE` | no | `1800` | Seconds before a pooled connection is replaced. |

If `DATABASE_URL` is missing or the database is unreachable at startup, the app logs the reason and exits non-zero rather than serving a half-working API.

### Why the pool is small

Supabase's session-mode pooler caps total client connections across everything using the same credentials (15 on the default plan). The pool is deliberately bounded well below that, so a migration, a manual sync or a second instance still has connections available.

## Database TLS

The connection requires TLS explicitly rather than relying on driver negotiation. `DB_SSL_MODE` controls how far the verification goes.

| Mode | Encrypted | Certificate chain verified | Hostname verified |
|------|-----------|----------------------------|-------------------|
| `disable` | no | no | no |
| `require` (default) | yes | no | no |
| `verify-ca` | yes | yes | no |
| `verify-full` | yes | yes | yes |

`allow` and `prefer` are also accepted. An unrecognised value raises rather than silently downgrading to an unencrypted connection.

The default is `require`: always encrypted, but the server certificate is not checked. `verify-full` is the hardened setting and is the one that defeats a man-in-the-middle, but it needs Supabase's CA bundle shipped with the deploy and the connection host to match the certificate name. The connection currently goes through the Supabase pooler host, so that needs verifying before it is switched on. Because the mode is read from the environment, switching later is a config change, not a code change. If your Python trust store does not already include the CA, point `_build_ssl()` in `backend/db.py` at the bundle.

## Frontend variables

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `VITE_API_URL` | yes in production | `http://localhost:8000` | Base URL of the backend API, with no trailing slash. |

`VITE_API_URL` is baked in at build time, so it must be set before the build and the site redeployed after it changes. For local overrides, copy `frontend/.env.example` to `frontend/.env`, which is git-ignored.

## Running a sync by hand

```bash
python -m backend.sync            # CVEs, then KEV and EPSS enrichment, then sector scores
python -m backend.sync --enrich   # KEV and EPSS over all stored CVEs only
python -m backend.sync --mitre    # MITRE techniques only
python -m backend.sync --all      # everything
```

`enrich_cves` runs over all stored CVEs rather than only the new ones: a CVE can enter the KEV catalogue at any time, and EPSS scores change daily. KEV and EPSS are separate steps, so a failure in one is logged and leaves the other alone, and neither can fail the NVD sync.

The scheduler also triggers a backfill on startup if the tables are empty, so the first manual sync is optional. Running it explicitly just lets you watch it finish before serving traffic.
