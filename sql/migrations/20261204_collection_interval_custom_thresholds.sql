-- The fleet poll interval becomes a setting, and thresholds become user-defined rules that pick a
-- metric by metric_key. Safe to re-run.
CREATE TABLE IF NOT EXISTS collection_settings (
    id SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    interval_seconds INTEGER NOT NULL DEFAULT 60 CHECK (interval_seconds BETWEEN 10 AND 120),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
INSERT INTO collection_settings (id) VALUES (1) ON CONFLICT (id) DO NOTHING;

-- The evaluator now matches rows by metric_key, so the seeded rows must carry the catalog keys.
UPDATE system_alert_thresholds SET metric_key = 'cpu_pct' WHERE id = 'cpu';
UPDATE system_alert_thresholds SET metric_key = 'ram_pct' WHERE id = 'ram';
UPDATE system_alert_thresholds SET metric_key = 'root_used_pct' WHERE id = 'disk';
UPDATE system_alert_thresholds SET metric_key = 'rx_packets_per_sec' WHERE id = 'packets';
UPDATE system_alert_thresholds SET metric_key = 'rx_mbit_per_sec' WHERE id = 'bandwidth';
UPDATE system_alert_thresholds SET metric_key = 'syn_recv' WHERE id = 'half_open';
