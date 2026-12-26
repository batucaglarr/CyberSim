import { useCallback, useEffect, useRef, useState, useSyncExternalStore } from 'react';
import { apiFetch } from './api';

const REFRESH_MS = 60_000;

/* Whether the API is reachable is a property of the app, not of one endpoint.
 * The banner used to follow the health poll alone, so a page whose own request
 * had just failed showed nothing until that poll next ran a minute later.
 * Every request now reports its outcome here, and the banner follows the most
 * recent one that settled. */
let apiReachable = true;
const listeners = new Set();

function reportOutcome(reachable) {
  if (reachable === apiReachable) return;
  apiReachable = reachable;
  for (const fn of listeners) fn();
}

/** Subscribe to whether the last request to our API succeeded. */
export function useOffline() {
  return useSyncExternalStore(
    cb => {
      listeners.add(cb);
      return () => listeners.delete(cb);
    },
    () => !apiReachable,
    () => false
  );
}

/**
 * Fetch one endpoint, keeping the last good response if the API goes away.
 *
 * `offline` is true when the most recent attempt failed. The caller shows the
 * banner for that and keeps rendering `data`, which is why a failed refresh
 * never blanks the screen. `loading` is not raised again when the path
 * changes, for the same reason: the previous answer stays on screen until the
 * new one arrives.
 */
export function useEndpoint(path, { refresh = true } = {}) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [offline, setOffline] = useState(false);
  const lastGood = useRef(null);

  const run = useCallback(
    signal =>
      apiFetch(path, { signal })
        .then(result => {
          if (signal?.aborted) return;
          lastGood.current = result;
          setData(result);
          setOffline(false);
          setLoading(false);
          reportOutcome(true);
        })
        .catch(err => {
          if (signal?.aborted || err?.name === 'AbortError') return;
          // Keep the last response we did get, rather than going empty.
          if (lastGood.current !== null) setData(lastGood.current);
          setOffline(true);
          setLoading(false);
          reportOutcome(false);
        }),
    [path]
  );

  useEffect(() => {
    // An in-flight request for the previous path is abandoned, so a slow
    // response cannot land after a newer one and overwrite it.
    const controller = new AbortController();
    run(controller.signal);
    const id = refresh
      ? setInterval(() => run(controller.signal), REFRESH_MS)
      : null;
    return () => {
      controller.abort();
      if (id) clearInterval(id);
    };
  }, [run, refresh]);

  const reload = useCallback(() => run(), [run]);

  return { data, loading, offline, reload };
}
