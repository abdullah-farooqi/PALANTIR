-- Databases created by an older init.sql kept its auto-named inline CHECK rules. Postgres enforces
-- them alongside the named ck_* rules from 20261126_schema_sync.sql, so they still reject newer
-- values: http_file artifacts, gre/esp/sctp/other flows, timed_out sessions, any os_type but
-- linux/windows. Each failed insert rolled back the whole analysis run. Safe to re-run.
ALTER TABLE pcap_artifacts DROP CONSTRAINT IF EXISTS pcap_artifacts_artifact_type_check;
ALTER TABLE pcap_flows DROP CONSTRAINT IF EXISTS pcap_flows_protocol_check;
ALTER TABLE tcp_sessions DROP CONSTRAINT IF EXISTS tcp_sessions_state_check;
ALTER TABLE monitored_nodes DROP CONSTRAINT IF EXISTS monitored_nodes_os_type_check;
