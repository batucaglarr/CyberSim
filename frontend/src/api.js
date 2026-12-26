// Central API client — the single source of the backend base URL and all
// network calls. The base URL is injected at build time via VITE_API_URL
// (set it in Vercel / a .env file) and falls back to localhost for local dev.

export const API_BASE = import.meta.env.VITE_API_URL || 'http://localhost:8000';

const RETRY_DELAYS = [2000, 4000]; // 2 retry attempts after the initial failure

/** Build a query string, dropping anything unset. `false` is kept — it is a
 *  real filter value (kev=false means "not known to be used in attacks"). */
export function qs(params = {}) {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === '') continue;
    search.set(key, String(value));
  }
  const out = search.toString();
  return out ? `?${out}` : '';
}

// Fetch a JSON endpoint with retry/backoff. Throws after the final attempt so
// callers (useApi) can surface the offline state.
export async function apiFetch(path, { signal } = {}) {
  let lastErr;
  for (let attempt = 0; attempt <= RETRY_DELAYS.length; attempt++) {
    try {
      const res = await fetch(`${API_BASE}${path}`, { signal });
      if (!res.ok) throw new Error(res.status);
      return await res.json();
    } catch (err) {
      if (err?.name === 'AbortError') throw err;
      lastErr = err;
      if (attempt < RETRY_DELAYS.length) {
        await new Promise(r => setTimeout(r, RETRY_DELAYS[attempt]));
      }
    }
  }
  throw lastErr;
}

/** A CSV/JSON export of the current filter, built from the same rows the table
 *  shows. Nothing is re-derived in the browser that the API did not send. */
export function exportUrl(params) {
  return `${API_BASE}/api/cves${qs(params)}`;
}
