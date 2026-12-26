// Central API client — the single source of the backend base URL and all
// network calls. The base URL is injected at build time via VITE_API_URL
// (set it in Vercel / a .env file) and falls back to localhost for local dev.

export const API_BASE =
  import.meta.env.VITE_API_URL || 'http://localhost:8000';

const RETRY_DELAYS = [2000, 4000]; // 2 retry attempts after the initial failure

// Fetch a JSON endpoint with retry/backoff. Throws after the final attempt so
// callers (useApi) can surface the offline state.
export async function apiFetch(path) {
  let lastErr;
  for (let attempt = 0; attempt <= RETRY_DELAYS.length; attempt++) {
    try {
      const res = await fetch(`${API_BASE}${path}`);
      if (!res.ok) throw new Error(res.status);
      return await res.json();
    } catch (err) {
      lastErr = err;
      if (attempt < RETRY_DELAYS.length) {
        await new Promise(r => setTimeout(r, RETRY_DELAYS[attempt]));
      }
    }
  }
  throw lastErr;
}
