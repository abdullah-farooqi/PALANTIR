-- Who is working an investigation, where it stands, and what the analysts wrote down about it.
ALTER TABLE agent_investigations ADD COLUMN IF NOT EXISTS case_status VARCHAR(16) NOT NULL DEFAULT 'new';
ALTER TABLE agent_investigations ADD COLUMN IF NOT EXISTS assignee VARCHAR(64);
ALTER TABLE agent_investigations ADD COLUMN IF NOT EXISTS tags JSONB NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE agent_investigations DROP CONSTRAINT IF EXISTS ck_investigation_case_status;
ALTER TABLE agent_investigations ADD CONSTRAINT ck_investigation_case_status
    CHECK (case_status IN ('new', 'in_progress', 'closed'));

CREATE TABLE IF NOT EXISTS investigation_comments (
    id               BIGSERIAL PRIMARY KEY,
    investigation_id INTEGER NOT NULL REFERENCES agent_investigations(id) ON DELETE CASCADE,
    author           VARCHAR(128),
    body             TEXT NOT NULL CHECK (char_length(body) BETWEEN 1 AND 4000),
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_investigation_comments_investigation ON investigation_comments(investigation_id, id);
