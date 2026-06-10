import { useState, useEffect, useCallback, useRef } from 'react';

const BASE = 'http://localhost:8000';
const REFRESH_MS = 60_000;
const RETRY_DELAYS = [2000, 4000]; // 2 retry attempts after initial failure

async function fetchWithRetry(url) {
  let lastErr;
  for (let attempt = 0; attempt <= RETRY_DELAYS.length; attempt++) {
    try {
      const res = await fetch(url);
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

function useFetch(path) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(false);
  const prevData = useRef(null);

  const fetch_ = useCallback(async () => {
    try {
      const result = await fetchWithRetry(`${BASE}${path}`);
      prevData.current = result;
      setData(result);
      setError(false);
    } catch {
      // On failure, keep showing last good data rather than going empty
      if (prevData.current !== null) {
        setData(prevData.current);
      }
      setError(true);
    } finally {
      setLoading(false);
    }
  }, [path]);

  useEffect(() => {
    fetch_();
    const id = setInterval(fetch_, REFRESH_MS);
    return () => clearInterval(id);
  }, [fetch_]);

  return { data, loading, error, refresh: fetch_ };
}

export function useStats()  { return useFetch('/api/stats'); }
export function useCVEs()   { return useFetch('/api/cves'); }
export function useRisk()   { return useFetch('/api/risk-scores'); }
export function useMitre()  { return useFetch('/api/mitre-techniques'); }
