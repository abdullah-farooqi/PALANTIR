-- Migration: align existing PostgreSQL database with updated pcap_analysis.py models
BEGIN;

-- 1. PcapFlows adjustments
ALTER TABLE pcap_flows ALTER COLUMN flow_key TYPE character varying(256);

-- 2. TcpSessions adjustments
ALTER TABLE tcp_sessions ADD COLUMN IF NOT EXISTS flow_id bigint REFERENCES pcap_flows(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_tcp_sessions_flow_id ON tcp_sessions(flow_id);

ALTER TABLE tcp_sessions ADD COLUMN IF NOT EXISTS close_reason character varying(16);
ALTER TABLE tcp_sessions ADD COLUMN IF NOT EXISTS handshake_complete boolean NOT NULL DEFAULT false;
ALTER TABLE tcp_sessions ADD COLUMN IF NOT EXISTS is_midstream boolean NOT NULL DEFAULT false;

ALTER TABLE tcp_sessions ADD COLUMN IF NOT EXISTS client_packets integer NOT NULL DEFAULT 0;
ALTER TABLE tcp_sessions ADD COLUMN IF NOT EXISTS server_packets integer NOT NULL DEFAULT 0;
ALTER TABLE tcp_sessions ADD COLUMN IF NOT EXISTS client_bytes bigint NOT NULL DEFAULT 0;
ALTER TABLE tcp_sessions ADD COLUMN IF NOT EXISTS server_bytes bigint NOT NULL DEFAULT 0;

-- 3. PcapArtifacts adjustments
ALTER TABLE pcap_artifacts ADD COLUMN IF NOT EXISTS filename character varying(512);
ALTER TABLE pcap_artifacts ADD COLUMN IF NOT EXISTS detected_type character varying(255);
ALTER TABLE pcap_artifacts ADD COLUMN IF NOT EXISTS is_complete boolean NOT NULL DEFAULT true;
ALTER TABLE pcap_artifacts ADD COLUMN IF NOT EXISTS extraction_error text;
CREATE INDEX IF NOT EXISTS idx_pcap_artifacts_session_id ON pcap_artifacts(session_id);
CREATE INDEX IF NOT EXISTS idx_pcap_artifacts_flow_id ON pcap_artifacts(flow_id);

-- 4. PcapIocs adjustments
ALTER TABLE pcap_iocs ADD COLUMN IF NOT EXISTS flow_id bigint REFERENCES pcap_flows(id) ON DELETE SET NULL;
ALTER TABLE pcap_iocs ADD COLUMN IF NOT EXISTS artifact_id bigint REFERENCES pcap_artifacts(id) ON DELETE SET NULL;
ALTER TABLE pcap_iocs ADD COLUMN IF NOT EXISTS occurrence_count integer NOT NULL DEFAULT 1;
CREATE INDEX IF NOT EXISTS idx_pcap_iocs_flow_id ON pcap_iocs(flow_id);
CREATE INDEX IF NOT EXISTS idx_pcap_iocs_artifact_id ON pcap_iocs(artifact_id);

-- 5. PcapIocAllowlist adjustments
ALTER TABLE pcap_ioc_allowlist ADD COLUMN IF NOT EXISTS match_type character varying(16) NOT NULL DEFAULT 'exact';

-- 6. PcapDetections new table
CREATE TABLE IF NOT EXISTS pcap_detections (
    id bigserial PRIMARY KEY,
    run_id character varying(64) NOT NULL REFERENCES pcap_analysis_runs(run_id) ON DELETE CASCADE,
    evidence_id integer NOT NULL REFERENCES investigation_evidence(id) ON DELETE CASCADE,
    flow_id bigint REFERENCES pcap_flows(id) ON DELETE SET NULL,
    session_id bigint REFERENCES tcp_sessions(id) ON DELETE SET NULL,
    source character varying(16) NOT NULL,
    detection_type character varying(16) NOT NULL,
    category character varying(64),
    signature_id character varying(64),
    signature character varying(512),
    severity character varying(16) NOT NULL,
    score numeric(3, 1),
    confidence character varying(16) NOT NULL DEFAULT 'medium',
    mitre_technique character varying(16),
    src_ip inet,
    dst_ip inet,
    src_port integer,
    dst_port integer,
    description text,
    details jsonb NOT NULL DEFAULT '{}'::jsonb,
    detected_at timestamp with time zone,
    created_at timestamp with time zone NOT NULL DEFAULT (now() AT TIME ZONE 'utc'),
    CONSTRAINT ck_pcap_detections_source CHECK (source IN ('suricata', 'zeek', 'heuristic')),
    CONSTRAINT ck_pcap_detections_type CHECK (detection_type IN ('signature_alert', 'anomaly', 'behavioral')),
    CONSTRAINT ck_pcap_detections_severity CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    CONSTRAINT ck_pcap_detections_confidence CHECK (confidence IN ('low', 'medium', 'high')),
    CONSTRAINT ck_pcap_detections_score CHECK (score IS NULL OR (score >= 0.0 AND score <= 10.0)),
    CONSTRAINT ck_pcap_detections_ports CHECK ((src_port IS NULL OR (src_port >= 0 AND src_port <= 65535)) AND (dst_port IS NULL OR (dst_port >= 0 AND dst_port <= 65535)))
);
CREATE INDEX IF NOT EXISTS idx_pcap_detections_run_sev ON pcap_detections(run_id, severity);
CREATE INDEX IF NOT EXISTS idx_pcap_detections_category ON pcap_detections(category);

-- 7. Update existing check constraints safely
-- PcapFlows protocol
ALTER TABLE pcap_flows DROP CONSTRAINT IF EXISTS ck_pcap_flows_protocol;
ALTER TABLE pcap_flows ADD CONSTRAINT ck_pcap_flows_protocol CHECK (protocol IN ('tcp', 'udp', 'icmp', 'icmpv6', 'sctp', 'gre', 'esp', 'other'));

-- TcpSessions state
ALTER TABLE tcp_sessions DROP CONSTRAINT IF EXISTS ck_tcp_sessions_state;
ALTER TABLE tcp_sessions ADD CONSTRAINT ck_tcp_sessions_state CHECK (state IN ('open', 'established', 'closed', 'reset', 'half_open', 'incomplete', 'timed_out'));

-- PcapArtifacts artifact_type
ALTER TABLE pcap_artifacts DROP CONSTRAINT IF EXISTS ck_pcap_artifacts_type;
ALTER TABLE pcap_artifacts ADD CONSTRAINT ck_pcap_artifacts_type CHECK (artifact_type IN ('http_request', 'http_response', 'http_file', 'dns_query', 'dns_response', 'tls_client_hello', 'tls_server_hello', 'tls_certificate', 'tls_ja3', 'tls_ja3s', 'ftp_file', 'smb_file', 'smtp_attachment', 'tls_ja4', 'ssh_hassh', 'cleartext_login', 'arp_binding', 'dhcp_server', 'ntlm_auth', 'smb_session', 'kerberos_activity'));

-- PcapIocs ioc_type
ALTER TABLE pcap_iocs DROP CONSTRAINT IF EXISTS ck_pcap_iocs_type;
ALTER TABLE pcap_iocs ADD CONSTRAINT ck_pcap_iocs_type CHECK (ioc_type IN ('ipv4', 'ipv6', 'domain', 'url', 'sha256', 'md5', 'ja3', 'ja3s', 'port', 'user_agent'));

-- PcapIocAllowlist ioc_type
ALTER TABLE pcap_ioc_allowlist DROP CONSTRAINT IF EXISTS ck_pcap_ioc_allowlist_type;
ALTER TABLE pcap_ioc_allowlist ADD CONSTRAINT ck_pcap_ioc_allowlist_type CHECK (ioc_type IN ('ipv4', 'ipv6', 'domain', 'url', 'sha256', 'md5', 'ja3', 'ja3s', 'port', 'user_agent'));

-- PcapSeverityScores overall_severity
ALTER TABLE pcap_severity_scores DROP CONSTRAINT IF EXISTS ck_pcap_severity_level;
ALTER TABLE pcap_severity_scores ADD CONSTRAINT ck_pcap_severity_level CHECK (overall_severity IN ('none', 'low', 'medium', 'high', 'critical'));

COMMIT;
