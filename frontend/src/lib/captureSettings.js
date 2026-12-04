// Per-host packet history: what the choices cost, from what the host itself reports. Nothing here is invented.

export const HISTORY_MINUTES = [15, 30, 60, 120, 240, 720, 1440];
export const DEFAULT_MINUTES = 15;
export const DEFAULT_SIZE_MB = 300;

// The host's own measurement: bytes kept per minute of recording. Null until it has recorded long enough to mean something.
export function bytesPerMinute(status) {
  const covered = status?.history?.covered_seconds ?? status?.coverage_seconds;
  const kept = status?.history?.stored_bytes ?? status?.retained_bytes;
  if (!(covered >= 180) || !(kept >= 0)) return null;
  return kept / (covered / 60);
}

// What `minutes` of history would take at the traffic seen so far, and whether it fits the size limit and the disk.
export function planHistory(status, minutes, sizeMb) {
  const rate = bytesPerMinute(status);
  const limit = sizeMb * 1048576;
  const projected = rate == null ? null : rate * minutes;
  const disk = status?.disk;
  const usable = disk ? (disk.free_bytes + (status?.history?.stored_bytes ?? 0)) * 0.8 : null;
  return {
    rate, projected,
    overLimit: projected != null && projected > limit,
    overDisk: usable != null && limit > usable,
    usableBytes: usable,
    // The longest history the size limit holds at this traffic, in minutes.
    holdsMinutes: rate ? Math.floor(limit / rate) : null,
  };
}

// Shrinking deletes the oldest packets on the host, so it asks first.
export function isShrinking(status, minutes, sizeMb) {
  const target = status?.history?.target_seconds;
  const limit = status?.history?.limit_bytes;
  return (target != null && minutes * 60 < target) || (limit != null && sizeMb * 1048576 < limit);
}

// The options for the history menu, always including what the host runs now.
export function historyOptions(currentMinutes) {
  return currentMinutes && !HISTORY_MINUTES.includes(currentMinutes)
    ? [...HISTORY_MINUTES, currentMinutes].sort((a, b) => a - b)
    : HISTORY_MINUTES;
}

export const minutesLabel = (minutes) => (minutes % 60 === 0 && minutes >= 60 ? `${minutes / 60} h` : `${minutes} min`);
