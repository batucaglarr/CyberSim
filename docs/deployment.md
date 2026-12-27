# Deployment

The API runs on Railway and the frontend on Vercel. They are deployed separately from the same repository.

| Piece | Host | URL |
|-------|------|-----|
| Frontend | Vercel | https://cyber-sim-mauve.vercel.app |
| API | Railway | https://cybersim-production-c5f67404.up.railway.app |
| Database | Supabase | PostgreSQL, session-mode pooler |

## API on Railway

The repository is Railway-ready through `railway.toml`, which uses the Nixpacks builder. The Python version is pinned in `.python-version`, and the root `requirements.txt` forwards to `backend/requirements.txt` so Nixpacks finds the dependency list from the repository root.

On boot Railway runs:

```
alembic upgrade head && uvicorn backend.main:app --host 0.0.0.0 --port $PORT
```

Pending migrations are applied first, and the API starts only if they succeed. The two are separate processes, so the background worker, which only starts inside `backend.main`'s lifespan, never runs during the migration step.

| Setting | Value |
|---------|-------|
| Health check path | `/api/health` |
| Health check timeout | 300 seconds |
| Restart policy | `on_failure` |

Variables to set in the Railway dashboard:

| Variable | Required | Notes |
|----------|----------|-------|
| `DATABASE_URL` | yes | Supabase PostgreSQL, `postgresql+asyncpg://` scheme |
| `NVD_API_KEY` | yes | Sent in the case-sensitive `apiKey` header |
| `ALLOWED_ORIGINS` | yes | The frontend URL. Comma-separated if more than one. |
| `SYNC_INTERVAL_HOURS` | no | Defaults to `4` |
| `DB_SSL_MODE` | no | Defaults to `require` |
| `PORT` | no | Injected by Railway |

Setting `ALLOWED_ORIGINS` to an empty value allows no origins. It never falls back to `*`. Leave it unset only in local development, where it defaults to `http://localhost:5173`.

The full variable reference is in [configuration.md](configuration.md).

## Frontend on Vercel

The frontend is a Vite single-page app. Every API call goes through `frontend/src/api.js`, whose base URL is read from `VITE_API_URL` at build time. `frontend/vercel.json` adds a catch-all rewrite to `index.html` so client-side routes such as `/cves` and `/sectors/water` do not 404 on a refresh or a direct link.

| Setting | Value |
|---------|-------|
| Root directory | `frontend` |
| Build command | `npm run build` |
| Output directory | `dist` |
| Install command | `npm install` |

| Variable | Value |
|----------|-------|
| `VITE_API_URL` | The Railway API URL, with no trailing slash |

`VITE_API_URL` is baked into the bundle at build time, so set it before building and redeploy after changing it.

If the API is unreachable, the dashboard shows an offline banner and keeps the last successful response on screen rather than going blank. It does not blame the upstream data sources, and it never renders a figure the server did not send.

## First deploy

1. Create the Supabase project and copy the pooler connection string.
2. Deploy the API to Railway with the variables above. `alembic upgrade head` creates the schema on the first boot.
3. Wait for the first sync. The worker starts a 90-day backfill automatically when the tables are empty. `/api/sync-status` and `/api/health` show the progress.
4. Deploy the frontend to Vercel with `VITE_API_URL` pointing at the Railway URL.
5. Add the Vercel URL to `ALLOWED_ORIGINS` on Railway and redeploy the API.

## Checking a deploy

```bash
curl https://cybersim-production-c5f67404.up.railway.app/api/health
```

```json
{"status":"ok","db_connected":true,"last_sync_at":"...","last_sync_status":"success","cve_count":809}
```

`/health` is a lighter liveness check that does not touch the database.
