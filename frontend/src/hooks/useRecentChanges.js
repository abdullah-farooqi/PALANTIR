import { useCallback, useState } from 'react';

// What the person just did, shown straight away: a stopped container reads "exited" and a terminated process leaves
// the list as soon as the host says yes, instead of after the next collection. A list fetched later than `settleMs`
// after the change shows what is really true, so it wins; a change is never shown for longer than `ttlMs`.
export function useRecentChanges({ ttlMs = 20000, settleMs = 6000 } = {}) {
  const [changes, setChanges] = useState({});

  const mark = useCallback((keys, value) => {
    const at = Date.now();
    setChanges((all) => {
      const next = { ...all };
      for (const key of [].concat(keys)) next[String(key)] = { at, value };
      return next;
    });
  }, []);

  // `fetchedAt`: when the list on screen was last fetched (a Date.now() value).
  const current = useCallback((key, fetchedAt) => {
    const change = changes[String(key)];
    if (!change) return undefined;
    if (Date.now() - change.at > ttlMs) return undefined;
    if (fetchedAt && fetchedAt > change.at + settleMs) return undefined;
    return change.value;
  }, [changes, ttlMs, settleMs]);

  return { mark, current };
}
