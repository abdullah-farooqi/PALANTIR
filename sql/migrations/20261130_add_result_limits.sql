-- Records which analysis ceilings dropped data for a run. Additive and safe to re-run.
ALTER TABLE pcap_analysis_runs ADD COLUMN IF NOT EXISTS result_limits JSONB;
