-- Who put a capture on the master by hand. Captures the collector sent have no uploader.
ALTER TABLE investigation_evidence ADD COLUMN IF NOT EXISTS uploaded_by VARCHAR(128);
