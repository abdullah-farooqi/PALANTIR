-- Replay protection for collector address reports. Safe to re-run.
ALTER TABLE monitored_nodes ADD COLUMN IF NOT EXISTS heartbeat_ts BIGINT;
