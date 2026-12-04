-- Packets the host's kernel dropped while recording a capture file, as tcpdump reports them on exit. Safe to re-run.
ALTER TABLE investigation_evidence ADD COLUMN IF NOT EXISTS capture_dropped_packets INT;
