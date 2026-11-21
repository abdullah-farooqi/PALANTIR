-- Layered capture history: what trimmed evidence dropped, and the saved alert timeline. Safe to re-run.
ALTER TABLE investigation_evidence ADD COLUMN IF NOT EXISTS capture_trim JSONB;
ALTER TABLE agent_investigations ADD COLUMN IF NOT EXISTS timeline JSONB;
