-- Facts about the capture file that explain what an analysis could and could not see. Safe to re-run.
ALTER TABLE pcap_analysis_runs ADD COLUMN IF NOT EXISTS capture_summary JSONB;
