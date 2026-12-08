-- A key of its own for each host; NULL keeps using the shared AGENT_AUTH_TOKEN.
ALTER TABLE monitored_nodes ADD COLUMN IF NOT EXISTS agent_token TEXT;
