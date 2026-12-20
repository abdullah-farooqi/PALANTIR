import { useCallback, useEffect, useMemo, useRef, useState } from 'react';

/** Wraps `fn` so a call made while the last one is still waiting gets that same promise instead of a new request. */
export function skipWhileBusy(fn) {
  let busy = null;
  return () => {
    busy = busy || Promise.resolve().then(fn).finally(() => { busy = null; });
    return busy;
  };
}

/**
 * Calls `fetcher()` immediately and then every `intervalMs` while `enabled`. A timed refresh never starts while
 * the previous one is still waiting, so a slow API is not sent a growing pile of requests.
 * State is reset when `deps` change (e.g. another node was selected), and a slow
 * response from a previous selection is ignored.
 *
 * Returns { data, error, loading, refreshing, updatedAt, refresh }.
 */
export function usePolling(fetcher, deps, intervalMs, enabled = true) {
  const [state, setState] = useState({ data: null, error: '', loading: enabled, updatedAt: null });
  const [refreshing, setRefreshing] = useState(false);
  const fnRef = useRef(fetcher);
  fnRef.current = fetcher;
  const runId = useRef(0);

  const run = useCallback(async (initial) => {
    const id = (runId.current += 1);
    if (!initial) setRefreshing(true);
    try {
      const data = await fnRef.current();
      if (id !== runId.current) return;
      setState({ data, error: '', loading: false, updatedAt: Date.now() });
    } catch (err) {
      if (id !== runId.current) return;
      setState((s) => ({ ...s, error: (err && err.message) || String(err), loading: false }));
    } finally {
      if (id === runId.current) setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    if (!enabled) {
      runId.current += 1;
      setState({ data: null, error: '', loading: false, updatedAt: null });
      return undefined;
    }
    setState({ data: null, error: '', loading: true, updatedAt: null });
    run(true);
    return () => {
      runId.current += 1;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, enabled]);

  // Timed refreshes skip while one is waiting. `refresh` (after a write) always asks again, so it never shows data
  // from a request that started before the write.
  const tick = useMemo(() => skipWhileBusy(() => run(false)), [run]);
  const refresh = useCallback(() => run(false), [run]);

  useEffect(() => {
    if (!enabled || !intervalMs) return undefined;
    // A hidden tab asks for nothing, and catches up as soon as it is seen again.
    const id = setInterval(() => { if (!document.hidden) tick(); }, intervalMs);
    const onShow = () => { if (!document.hidden) tick(); };
    document.addEventListener('visibilitychange', onShow);
    return () => { clearInterval(id); document.removeEventListener('visibilitychange', onShow); };
  }, [tick, intervalMs, enabled]);

  return { ...state, refreshing, refresh };
}
