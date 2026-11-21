-- Bounds how often an interrupted capture transfer is retried automatically. Safe to re-run.
ALTER TABLE investigation_evidence ADD COLUMN IF NOT EXISTS recovery_attempts INTEGER NOT NULL DEFAULT 0;
