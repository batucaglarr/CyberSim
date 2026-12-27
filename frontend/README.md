# CyberSim frontend

The React single-page app for CyberSim. The project overview, architecture and quick start are in the [root README](../README.md).

```bash
npm install
npm run dev      # http://localhost:5173
npm run build    # production bundle into dist/
npm run lint
```

The app expects the backend on `http://localhost:8000`. To point it somewhere else, copy `.env.example` to `.env` and set `VITE_API_URL`. It is read at build time, so restart the dev server or rebuild after changing it.

## Layout

| Path | Contents |
|------|----------|
| `src/api.js` | Every call to the backend, with retry and the base URL |
| `src/useApi.js` | The fetch hook, including the 60 second refresh |
| `src/pages/` | One file per route: overview, CVEs, sector, techniques, reports |
| `src/components/` | Shared pieces: the nav, the CVE table, the 90-day strip, the score bars, the dotted map and the pager |
| `src/lib/` | Formatting helpers and the strip geometry |
| `src/data/` | The dot coordinates the world map is drawn from |
| `vercel.json` | SPA rewrites, so client-side routes survive a refresh |

There is no chart or map library. Everything visual is SVG written by hand.

Deployment settings are in [docs/deployment.md](../docs/deployment.md).
