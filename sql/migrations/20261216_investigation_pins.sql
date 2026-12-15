-- Findings an analyst pinned to a case. The snapshot keeps what was pinned, so a re-run or purge does not empty the case.
CREATE TABLE IF NOT EXISTS investigation_pins (
    id               BIGSERIAL PRIMARY KEY,
    investigation_id INTEGER NOT NULL REFERENCES agent_investigations(id) ON DELETE CASCADE,
    kind             VARCHAR(16) NOT NULL CHECK (kind IN ('detection', 'connection', 'artifact')),
    label            VARCHAR(200) NOT NULL,
    snapshot         JSONB NOT NULL DEFAULT '{}'::jsonb,
    author           VARCHAR(128),
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_investigation_pins_investigation ON investigation_pins(investigation_id, id);
