// Mirrors ThresholdCreateRequest / ThresholdUpdateRequest in backend/api/v1/settings.py,
// so the user gets a plain sentence before the server's regex message.
const NAME_OK = /^[A-Za-z0-9][A-Za-z0-9 _.-]*$/;
const MAX_LEVEL = 10_000_000;

const joinList = (items) => (items.length > 1 ? `${items.slice(0, -1).join(', ')} and ${items[items.length - 1]}` : items[0]);

/** Problem with a warning/critical pair, or '' when the server will accept it. */
export function levelProblem(warnText, critText) {
  const warn = parseFloat(warnText);
  const crit = parseFloat(critText);
  if (Number.isNaN(warn) || Number.isNaN(crit)) return 'Both levels must be numbers.';
  if (warn < 0 || crit < 0) return 'Levels cannot be negative.';
  if (warn > MAX_LEVEL || crit > MAX_LEVEL) return 'Levels cannot be above 10,000,000.';
  if (warn > crit) return 'The warning level must be at or below the critical level.';
  return '';
}

/** Problem with a new threshold, or '' when the server will accept it. */
export function newThresholdProblem({ name = '', metric_key = '', warn = '', crit = '' }) {
  const missing = [
    !name.trim() && 'a name',
    !metric_key && 'a metric',
    String(warn).trim() === '' && 'a warning level',
    String(crit).trim() === '' && 'a critical level',
  ].filter(Boolean);
  if (missing.length) return `To add a threshold, give it ${joinList(missing)}.`;
  const trimmed = name.trim();
  if (trimmed.length < 3) return 'The name needs at least 3 characters.';
  if (trimmed.length > 64) return 'The name can be at most 64 characters.';
  if (!NAME_OK.test(trimmed)) return 'Start the name with a letter or number; then use letters, numbers, spaces, dots, dashes or underscores.';
  return levelProblem(warn, crit);
}
