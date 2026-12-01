-- When an operator acknowledged an alert. Safe to re-run.
ALTER TABLE alert_events ADD COLUMN IF NOT EXISTS acknowledged_at TIMESTAMPTZ;
