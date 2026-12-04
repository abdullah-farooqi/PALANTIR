// Whether the PALANTIR server is answering, as the browser last saw it. The API layer reports every success and
// failure here, so one banner can explain an outage instead of every panel showing its own error.
import { useSyncExternalStore } from 'react';

export const DOWN_MESSAGE = 'The PALANTIR server did not answer.';

let state = { down: false, since: null };
const listeners = new Set();
const emit = () => listeners.forEach((listener) => listener());

export function reportDown() {
  if (state.down) return;
  state = { down: true, since: Date.now() };
  emit();
}

export function reportUp() {
  if (!state.down) return;
  state = { down: false, since: null };
  emit();
}

export const useConnection = () => useSyncExternalStore(
  (listener) => { listeners.add(listener); return () => listeners.delete(listener); },
  () => state,
);

// Words for an HTTP failure, in what the person can do about it. `detail` is what the server said, if it answered.
export function describeFailure(status, detail) {
  const said = detail ? ` ${detail}` : '';
  if (status === 0) return DOWN_MESSAGE;
  if (status === 401) return 'The UI is not signed in to the server: its API token is missing or wrong. Check PALANTIR_API_READ_TOKEN and PALANTIR_API_ADMIN_TOKEN in the .env file, then restart the UI.';
  if (status === 403) return detail || 'This needs the admin role. Start the UI with PALANTIR_UI_ROLE=admin.';
  if (status === 404) return detail || 'That item no longer exists. It may have been deleted or aged out.';
  if (status === 409) return detail || 'That conflicts with the current state. Reload and try again.';
  if (status === 422 || status === 400) return detail || 'The server did not accept that input.';
  if (status === 429) return 'Too many requests in a short time. Wait a moment and try again.';
  if (status === 502 || status === 504) {
    return detail
      ? `${detail} Check that the host is online and its collector is running.`
      : 'A service behind the server did not answer. Try again in a moment.';
  }
  if (status === 503) return detail ? `${detail}` : 'The server is up but a service it needs (database, queue or workers) is not answering. Try again in a moment.';
  if (status >= 500) return `The server hit an error and could not finish.${said} Its log has the details.`;
  return detail || `The request failed (${status}).`;
}
