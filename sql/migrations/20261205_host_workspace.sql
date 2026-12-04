-- Network evidence belongs to a host. Captures taken by hand are kept under one internal record per host
-- (hidden from the investigations list); alert and anomaly investigations keep their own.
ALTER TABLE agent_investigations ADD COLUMN IF NOT EXISTS is_workspace BOOLEAN NOT NULL DEFAULT FALSE;
CREATE UNIQUE INDEX IF NOT EXISTS uq_investigation_host_workspace ON agent_investigations(node_id) WHERE is_workspace;
