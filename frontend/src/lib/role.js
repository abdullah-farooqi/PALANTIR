// The server says who this person is (GET /api/v1/me): behind the login front door one build serves everyone.
// The value vite.config.js builds in is only the fallback. Any role above read sees the write controls.
// It is only a UI hint: the backend still enforces roles from the Bearer token.
/* global __PALANTIR_UI_ROLE__ */
const canWrite = (role) => !['read', 'none'].includes(role);

export let UI_ROLE = typeof __PALANTIR_UI_ROLE__ !== 'undefined' ? __PALANTIR_UI_ROLE__ : 'read';
export let CAN_WRITE = canWrite(UI_ROLE);

export async function loadRole(fetchImpl = fetch) {
  try {
    const res = await fetchImpl('/api/v1/me', { signal: AbortSignal.timeout(3000) });
    if (!res.ok) return;
    const { role } = await res.json();
    if (!role) return;
    UI_ROLE = role;
    CAN_WRITE = canWrite(role);
  } catch {
    // The server is not answering; the dashboard shows that itself.
  }
}
