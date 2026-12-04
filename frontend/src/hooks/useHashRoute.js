import { useCallback, useEffect, useState } from 'react';

// The browser address hash, kept in React state. navigate() adds a history entry so Back and Forward work.
export function useHashRoute() {
  const [hash, setHash] = useState(() => window.location.hash);
  useEffect(() => {
    const sync = () => setHash(window.location.hash);
    window.addEventListener('hashchange', sync);
    return () => window.removeEventListener('hashchange', sync);
  }, []);
  const navigate = useCallback((next) => {
    if (next !== window.location.hash) window.location.hash = next;
  }, []);
  return [hash, navigate];
}
