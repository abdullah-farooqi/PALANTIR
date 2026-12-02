-- Smart alert email. Safe to re-run.
ALTER TABLE monitored_nodes ADD COLUMN IF NOT EXISTS alert_emails TEXT;

-- The default only applies while the column is being added, so alerts that already exist are never emailed.
ALTER TABLE alert_events ADD COLUMN IF NOT EXISTS email_processed_at TIMESTAMPTZ DEFAULT NOW();
ALTER TABLE alert_events ALTER COLUMN email_processed_at DROP DEFAULT;
CREATE INDEX IF NOT EXISTS idx_alert_events_email_pending ON alert_events(id) WHERE email_processed_at IS NULL;

CREATE TABLE IF NOT EXISTS alert_incidents (
    id                BIGSERIAL PRIMARY KEY,
    node_id           INT NOT NULL REFERENCES monitored_nodes(id) ON DELETE CASCADE,
    alert_name        TEXT NOT NULL,
    chart             TEXT NOT NULL,
    first_event_id    BIGINT NOT NULL,
    opened_at         TIMESTAMPTZ NOT NULL,
    critical_since    TIMESTAMPTZ,           -- start of the current critical stretch, NULL while recovered
    recovered_at      TIMESTAMPTZ,
    confirmed_at      TIMESTAMPTZ,           -- NULL: not worth an email (yet)
    resolved_at       TIMESTAMPTZ,
    critical_seconds  INT NOT NULL DEFAULT 0,
    spikes            INT NOT NULL DEFAULT 1,
    last_value        FLOAT,
    units             TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_alert_incidents_open
    ON alert_incidents(node_id, alert_name, chart) WHERE resolved_at IS NULL;

-- One row per message owed to one person: dedupe, retries and the hourly limit all read it.
CREATE TABLE IF NOT EXISTS alert_notifications (
    id               BIGSERIAL PRIMARY KEY,
    incident_id      BIGINT NOT NULL REFERENCES alert_incidents(id) ON DELETE CASCADE,
    recipient        TEXT NOT NULL,
    audience         TEXT NOT NULL CHECK (audience IN ('owner', 'admin')),
    kind             TEXT NOT NULL CHECK (kind IN ('opened', 'reminder', 'resolved')),
    created_at       TIMESTAMPTZ NOT NULL,
    sent_at          TIMESTAMPTZ,
    attempts         INT NOT NULL DEFAULT 0,
    next_attempt_at  TIMESTAMPTZ,
    UNIQUE (incident_id, recipient, kind)
);
CREATE INDEX IF NOT EXISTS idx_alert_notifications_pending ON alert_notifications(recipient) WHERE sent_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_alert_notifications_sent ON alert_notifications(recipient, sent_at) WHERE sent_at IS NOT NULL;

-- Settings an admin saves in the dashboard; each overrides its .env value.
CREATE TABLE IF NOT EXISTS app_settings (
    key    TEXT PRIMARY KEY,
    value  TEXT NOT NULL
);
