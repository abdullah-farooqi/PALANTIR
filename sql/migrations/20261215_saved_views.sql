-- A named set of filters on one table of the analysis, kept by whoever saved it or shared with everyone.
CREATE TABLE IF NOT EXISTS saved_views (
    id         SERIAL PRIMARY KEY,
    owner      VARCHAR(128) NOT NULL,
    name       VARCHAR(64) NOT NULL,
    tab        VARCHAR(32) NOT NULL,
    filters    JSONB NOT NULL DEFAULT '{}'::jsonb,
    shared     BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_saved_views_owner_tab_name ON saved_views(owner, tab, name);
