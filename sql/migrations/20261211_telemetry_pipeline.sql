-- Telemetry pipeline truth: keep what the collector reports instead of flattening it.
-- Additive and safe to rerun.

-- Values charted over time. NULL means the collector did not report the value for that poll.
ALTER TABLE metric_snapshots ADD COLUMN IF NOT EXISTS cpu_user_pct FLOAT;
ALTER TABLE metric_snapshots ADD COLUMN IF NOT EXISTS cpu_system_pct FLOAT;
ALTER TABLE metric_snapshots ADD COLUMN IF NOT EXISTS cpu_iowait_pct FLOAT;
ALTER TABLE metric_snapshots ADD COLUMN IF NOT EXISTS cpu_steal_pct FLOAT;
ALTER TABLE metric_snapshots ADD COLUMN IF NOT EXISTS ram_cached_mb FLOAT;
ALTER TABLE metric_snapshots ADD COLUMN IF NOT EXISTS net_rx_bps FLOAT;
ALTER TABLE metric_snapshots ADD COLUMN IF NOT EXISTS net_tx_bps FLOAT;
ALTER TABLE metric_snapshots ADD COLUMN IF NOT EXISTS disk_read_bps FLOAT;
ALTER TABLE metric_snapshots ADD COLUMN IF NOT EXISTS disk_write_bps FLOAT;
ALTER TABLE metric_snapshots ADD COLUMN IF NOT EXISTS disk_busy_pct FLOAT;

-- What the collector said about each category on the last poll, and how long the poll took.
ALTER TABLE node_category_collection_status ADD COLUMN IF NOT EXISTS collector_state VARCHAR(32);
ALTER TABLE node_category_collection_status ADD COLUMN IF NOT EXISTS collector_reason VARCHAR(300);
ALTER TABLE node_category_collection_status ADD COLUMN IF NOT EXISTS duration_ms INTEGER;
ALTER TABLE node_category_collection_status ADD COLUMN IF NOT EXISTS data_age_seconds FLOAT;

-- The collector's clock against the master's, measured on each poll. The error is the poll's round trip.
ALTER TABLE monitored_nodes ADD COLUMN IF NOT EXISTS collector_version VARCHAR(32);
ALTER TABLE monitored_nodes ADD COLUMN IF NOT EXISTS clock_offset_seconds FLOAT;
ALTER TABLE monitored_nodes ADD COLUMN IF NOT EXISTS clock_offset_error_ms INTEGER;
