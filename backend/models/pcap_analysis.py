from datetime import datetime, timezone
from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    Numeric,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import INET, JSONB
from sqlalchemy.orm import relationship

from .base import Base


class PcapAnalysisRuns(Base):
    """Execution tracking for automated PCAP analysis pipelines."""

    __tablename__ = "pcap_analysis_runs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    # unique=True already creates an index, so index=True is not repeated
    run_id = Column(String(64), unique=True, nullable=False)
    evidence_id = Column(
        Integer,
        ForeignKey("investigation_evidence.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    investigation_id = Column(
        Integer,
        ForeignKey("agent_investigations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    node_id = Column(
        Integer,
        ForeignKey("monitored_nodes.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    status = Column(
        String(16),
        nullable=False,
        default="pending",
    )
    current_step = Column(String(64), nullable=True)
    started_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
    completed_at = Column(DateTime(timezone=True), nullable=True)
    error_message = Column(Text, nullable=True)
    error_step = Column(String(64), nullable=True)
    rollback_started_at = Column(DateTime(timezone=True), nullable=True)
    rollback_completed_at = Column(DateTime(timezone=True), nullable=True)
    step_durations = Column(JSONB, nullable=False, default=dict)
    step_progress = Column(JSONB, nullable=True)
    # What was actually in the capture file (packets, copies, truncation, payload kept).
    capture_summary = Column(JSONB(none_as_null=True), nullable=True)
    # Set only when an analysis ceiling dropped data, so partial results are never shown as complete.
    result_limits = Column(JSONB(none_as_null=True), nullable=True)
    rollback_id = Column(String(64), nullable=True)
    exit_code = Column(String(32), nullable=True)
    purged_scratch_files = Column(Integer, nullable=False, default=0, server_default="0")
    snaplen = Column(BigInteger, nullable=True, default=65535)
    is_truncated = Column(Boolean, nullable=False, default=False)
    # The pipeline must fill in the versions that were really used for the run.
    # A hard-coded default would label every run with the same versions.
    engine_versions = Column(JSONB, nullable=False, default=dict)

    __table_args__ = (
        CheckConstraint(
            "status IN ('pending', 'running', 'complete', 'failed', 'rolled_back')",
            name="ck_pcap_analysis_runs_status",
        ),
        CheckConstraint(
            "completed_at IS NULL OR completed_at >= started_at",
            name="ck_pcap_analysis_runs_times",
        ),
        CheckConstraint(
            "rollback_completed_at IS NULL OR rollback_started_at IS NOT NULL",
            name="ck_pcap_analysis_runs_rollback",
        ),
        CheckConstraint(
            "snaplen IS NULL OR snaplen > 0",
            name="ck_pcap_analysis_runs_snaplen",
        ),
        CheckConstraint(
            "purged_scratch_files >= 0",
            name="ck_pcap_analysis_runs_purged",
        ),
        Index("idx_pcap_runs_status", "status"),
        Index("idx_pcap_runs_inv_status", "investigation_id", "status"),
    )

    evidence = relationship("InvestigationEvidence", foreign_keys=[evidence_id])
    investigation = relationship("AgentInvestigation", foreign_keys=[investigation_id])
    node = relationship("MonitoredNode", foreign_keys=[node_id])
    flows = relationship("PcapFlows", back_populates="run", cascade="all, delete-orphan", passive_deletes=True)
    sessions = relationship("TcpSessions", back_populates="run", cascade="all, delete-orphan", passive_deletes=True)
    artifacts = relationship("PcapArtifacts", back_populates="run", cascade="all, delete-orphan", passive_deletes=True)
    iocs = relationship("PcapIocs", back_populates="run", cascade="all, delete-orphan", passive_deletes=True)
    cve_matches = relationship("PcapCveMatches", back_populates="run", cascade="all, delete-orphan", passive_deletes=True)
    detections = relationship("PcapDetections", back_populates="run", cascade="all, delete-orphan", passive_deletes=True)
    severity_score = relationship(
        "PcapSeverityScores",
        back_populates="run",
        uselist=False,
        cascade="all, delete-orphan",
        passive_deletes=True,
    )


class PcapFlows(Base):
    """Bidirectional 5-tuple network flows derived from raw packet captures."""

    __tablename__ = "pcap_flows"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    run_id = Column(
        String(64),
        ForeignKey("pcap_analysis_runs.run_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    evidence_id = Column(
        Integer,
        ForeignKey("investigation_evidence.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    # 5-tuple (src = flow initiator, dst = responder)
    src_ip = Column(INET, nullable=False, index=True)
    dst_ip = Column(INET, nullable=False, index=True)
    src_port = Column(Integer, nullable=True)
    dst_port = Column(Integer, nullable=True, index=True)
    protocol = Column(String(8), nullable=False, index=True)

    # Bidirectional normalized key (longer than before so IPv6 keys always fit)
    flow_key = Column(String(256), nullable=False, index=True)
    community_id = Column(String(64), nullable=True, index=True)  # tcp/udp only

    # Flow statistics
    packet_count = Column(Integer, nullable=False, default=0)
    byte_count = Column(BigInteger, nullable=False, default=0)
    first_seen = Column(DateTime(timezone=True), nullable=False)
    last_seen = Column(DateTime(timezone=True), nullable=False)
    duration_seconds = Column(Float, nullable=True)

    # Direction tracking
    bidirectional = Column(Boolean, nullable=False, default=False)
    reverse_packet_count = Column(Integer, nullable=False, default=0)
    reverse_byte_count = Column(BigInteger, nullable=False, default=0)

    # Protocol metadata
    flags = Column(JSONB, nullable=True)
    dscp = Column(Integer, nullable=True)
    fragment_count = Column(Integer, nullable=False, default=0)

    captured_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    __table_args__ = (
        # first_seen is part of the key so the same 5-tuple can appear again
        # in one capture (port reuse, idle timeout) without a collision.
        UniqueConstraint("run_id", "flow_key", "first_seen", name="uq_pcap_flows_run_key"),
        CheckConstraint(
            "protocol IN ('tcp', 'udp', 'icmp', 'icmpv6', 'sctp', 'gre', 'esp', 'other')",
            name="ck_pcap_flows_protocol",
        ),
        CheckConstraint(
            "src_port IS NULL OR (src_port >= 0 AND src_port <= 65535)",
            name="ck_pcap_flows_src_port",
        ),
        CheckConstraint(
            "dst_port IS NULL OR (dst_port >= 0 AND dst_port <= 65535)",
            name="ck_pcap_flows_dst_port",
        ),
        CheckConstraint(
            "duration_seconds IS NULL OR duration_seconds >= 0",
            name="ck_pcap_flows_duration",
        ),
        CheckConstraint("last_seen >= first_seen", name="ck_pcap_flows_time_order"),
        CheckConstraint("packet_count >= 0", name="ck_pcap_flows_packet_count"),
        CheckConstraint("byte_count >= 0", name="ck_pcap_flows_byte_count"),
        CheckConstraint("reverse_packet_count >= 0", name="ck_pcap_flows_rev_packets"),
        CheckConstraint("reverse_byte_count >= 0", name="ck_pcap_flows_rev_bytes"),
        CheckConstraint("fragment_count >= 0", name="ck_pcap_flows_fragments"),
        CheckConstraint(
            "dscp IS NULL OR (dscp >= 0 AND dscp <= 63)",
            name="ck_pcap_flows_dscp",
        ),
        Index("idx_pcap_flows_time", "first_seen", "last_seen"),
        Index("idx_pcap_flows_run_dst", "run_id", "dst_ip", "dst_port"),
    )

    run = relationship("PcapAnalysisRuns", back_populates="flows")
    evidence = relationship("InvestigationEvidence", foreign_keys=[evidence_id])
    artifacts = relationship("PcapArtifacts", back_populates="flow")
    sessions = relationship("TcpSessions", back_populates="flow")


class TcpSessions(Base):
    """Reconstructed TCP session tracking sequence metrics, quality, and reassembly state."""

    __tablename__ = "tcp_sessions"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    run_id = Column(
        String(64),
        ForeignKey("pcap_analysis_runs.run_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    evidence_id = Column(
        Integer,
        ForeignKey("investigation_evidence.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    # Link to the flow this session belongs to
    flow_id = Column(
        BigInteger,
        ForeignKey("pcap_flows.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )

    # src = client (initiator), dst = server
    src_ip = Column(INET, nullable=False)
    dst_ip = Column(INET, nullable=False)
    src_port = Column(Integer, nullable=False)
    dst_port = Column(Integer, nullable=False)

    state = Column(
        String(16),
        nullable=False,
        default="open",
        index=True,
    )
    # Why the session ended: fin, rst, timeout, capture_end
    close_reason = Column(String(16), nullable=True)
    # True when both SYN and SYN-ACK were seen (three-way handshake captured)
    handshake_complete = Column(Boolean, nullable=False, default=False, server_default="false")
    # True when the capture started after the handshake (sequence numbers are relative)
    is_midstream = Column(Boolean, nullable=False, default=False, server_default="false")

    server_isn = Column(BigInteger, nullable=True)
    client_isn = Column(BigInteger, nullable=True)
    server_win_size = Column(Integer, nullable=True)
    client_win_size = Column(Integer, nullable=True)

    # Per-direction counters (needed to spot uploads vs downloads / exfiltration)
    client_packets = Column(Integer, nullable=False, default=0, server_default="0")
    server_packets = Column(Integer, nullable=False, default=0, server_default="0")
    client_bytes = Column(BigInteger, nullable=False, default=0, server_default="0")
    server_bytes = Column(BigInteger, nullable=False, default=0, server_default="0")

    total_bytes = Column(BigInteger, nullable=False, default=0)
    reassembled_bytes = Column(BigInteger, nullable=False, default=0)
    missing_bytes = Column(BigInteger, nullable=False, default=0)
    retransmit_bytes = Column(BigInteger, nullable=False, default=0)
    ooo_bytes = Column(BigInteger, nullable=False, default=0)
    overlap_bytes = Column(BigInteger, nullable=False, default=0)
    # 0.0 (nothing reassembled) to 1.0 (perfect)
    reassembly_quality = Column(Float, nullable=True, index=True)

    syn_time = Column(DateTime(timezone=True), nullable=True)
    established_time = Column(DateTime(timezone=True), nullable=True)
    close_time = Column(DateTime(timezone=True), nullable=True)
    last_activity = Column(DateTime(timezone=True), nullable=True)

    snaplen = Column(BigInteger, nullable=False, default=65535)
    payload_truncated = Column(Boolean, nullable=False, default=False)
    confidence = Column(
        String(8),
        nullable=False,
        default="high",
        index=True,
    )

    first_seen = Column(DateTime(timezone=True), nullable=False)
    last_seen = Column(DateTime(timezone=True), nullable=False)
    duration_seconds = Column(Float, nullable=True)

    captured_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    __table_args__ = (
        UniqueConstraint("run_id", "src_ip", "dst_ip", "src_port", "dst_port", "first_seen", name="uq_tcp_sessions_run_flow"),
        CheckConstraint(
            "state IN ('open', 'established', 'closed', 'reset', 'half_open', 'incomplete', 'timed_out')",
            name="ck_tcp_sessions_state",
        ),
        CheckConstraint(
            "close_reason IS NULL OR close_reason IN ('fin', 'rst', 'timeout', 'capture_end')",
            name="ck_tcp_sessions_close_reason",
        ),
        CheckConstraint(
            "confidence IN ('high', 'medium', 'low')",
            name="ck_tcp_sessions_confidence",
        ),
        CheckConstraint(
            "src_port >= 0 AND src_port <= 65535",
            name="ck_tcp_sessions_src_port",
        ),
        CheckConstraint(
            "dst_port >= 0 AND dst_port <= 65535",
            name="ck_tcp_sessions_dst_port",
        ),
        CheckConstraint(
            "client_isn IS NULL OR (client_isn >= 0 AND client_isn <= 4294967295)",
            name="ck_tcp_sessions_client_isn",
        ),
        CheckConstraint(
            "server_isn IS NULL OR (server_isn >= 0 AND server_isn <= 4294967295)",
            name="ck_tcp_sessions_server_isn",
        ),
        CheckConstraint(
            "total_bytes >= 0 AND reassembled_bytes >= 0 AND missing_bytes >= 0 "
            "AND retransmit_bytes >= 0 AND ooo_bytes >= 0 AND overlap_bytes >= 0",
            name="ck_tcp_sessions_byte_counts",
        ),
        CheckConstraint(
            "client_packets >= 0 AND server_packets >= 0 AND client_bytes >= 0 AND server_bytes >= 0",
            name="ck_tcp_sessions_direction_counts",
        ),
        CheckConstraint(
            "reassembly_quality IS NULL OR (reassembly_quality >= 0.0 AND reassembly_quality <= 1.0)",
            name="ck_tcp_sessions_quality",
        ),
        CheckConstraint("last_seen >= first_seen", name="ck_tcp_sessions_time_order"),
        CheckConstraint(
            "duration_seconds IS NULL OR duration_seconds >= 0",
            name="ck_tcp_sessions_duration",
        ),
        Index("idx_tcp_sessions_run_server", "run_id", "dst_ip", "dst_port"),
    )

    run = relationship("PcapAnalysisRuns", back_populates="sessions")
    evidence = relationship("InvestigationEvidence", foreign_keys=[evidence_id])
    flow = relationship("PcapFlows", back_populates="sessions")
    artifacts = relationship("PcapArtifacts", back_populates="session")


class PcapArtifacts(Base):
    """Forensic payload artifacts extracted from streams (HTTP, DNS, TLS metadata, files)."""

    __tablename__ = "pcap_artifacts"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    run_id = Column(
        String(64),
        ForeignKey("pcap_analysis_runs.run_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    evidence_id = Column(
        Integer,
        ForeignKey("investigation_evidence.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    artifact_type = Column(
        String(32),
        nullable=False,
        index=True,
    )
    session_id = Column(
        BigInteger,
        ForeignKey("tcp_sessions.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    flow_id = Column(
        BigInteger,
        ForeignKey("pcap_flows.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )

    # File reconstruction details
    filename = Column(String(512), nullable=True)
    content_type = Column(String(255), nullable=True)  # type claimed by the protocol (header)
    detected_type = Column(String(255), nullable=True)  # type found from file magic bytes
    content_length = Column(BigInteger, nullable=True)
    sha256 = Column(String(64), nullable=True, index=True)
    md5 = Column(String(32), nullable=True)
    # False when the file could not be rebuilt completely (missing TCP segments)
    is_complete = Column(Boolean, nullable=False, default=True, server_default="true")
    extraction_error = Column(Text, nullable=True)
    source_uri = Column(String(1024), nullable=True)
    source_protocol = Column(String(32), nullable=True)
    expires_at = Column(DateTime(timezone=True), nullable=True)
    storage_key = Column(String(1024), nullable=True)
    storage_prefix = Column(String(255), nullable=True, index=True)

    metadata_json = Column("metadata", JSONB, nullable=False, default=dict)
    size_bytes = Column(BigInteger, nullable=False, default=0)
    max_size_exceeded = Column(Boolean, nullable=False, default=False)

    captured_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    __table_args__ = (
        CheckConstraint(
            "artifact_type IN ('http_request', 'http_response', 'http_file', 'dns_query', 'dns_response', "
            "'tls_client_hello', 'tls_server_hello', 'tls_certificate', 'tls_ja3', 'tls_ja3s', "
            "'ftp_file', 'smb_file', 'smtp_attachment', 'tls_ja4', 'ssh_hassh', 'cleartext_login', 'arp_binding', 'dhcp_server', 'ntlm_auth', 'smb_session', 'kerberos_activity')",
            name="ck_pcap_artifacts_type",
        ),
        CheckConstraint(
            "size_bytes >= 0",
            name="ck_pcap_artifacts_size_bytes",
        ),
        CheckConstraint(
            "content_length IS NULL OR content_length >= 0",
            name="ck_pcap_artifacts_content_length",
        ),
        CheckConstraint(
            "storage_key IS NULL OR sha256 IS NOT NULL",
            name="ck_pcap_artifacts_storage",
        ),
        CheckConstraint(
            "sha256 IS NULL OR length(sha256) = 64",
            name="ck_pcap_artifacts_sha256_len",
        ),
        CheckConstraint(
            "md5 IS NULL OR length(md5) = 32",
            name="ck_pcap_artifacts_md5_len",
        ),
    )

    run = relationship("PcapAnalysisRuns", back_populates="artifacts")
    evidence = relationship("InvestigationEvidence", foreign_keys=[evidence_id])
    session = relationship("TcpSessions", back_populates="artifacts")
    flow = relationship("PcapFlows", back_populates="artifacts")


class PcapIocAllowlist(Base):
    """Allowlist patterns for suppressing benign IOCs during PCAP analysis."""

    __tablename__ = "pcap_ioc_allowlist"

    id = Column(Integer, primary_key=True, autoincrement=True)
    ioc_type = Column(String(32), nullable=False)
    pattern = Column(String(512), nullable=False)
    # How the pattern is compared with the IOC value
    match_type = Column(String(16), nullable=False, default="exact", server_default="exact")
    description = Column(Text, nullable=True)
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    __table_args__ = (
        CheckConstraint(
            "ioc_type IN ('ipv4', 'ipv6', 'domain', 'url', 'sha256', 'md5', 'ja3', 'ja3s', 'port', 'user_agent')",
            name="ck_pcap_ioc_allowlist_type",
        ),
        CheckConstraint(
            "match_type IN ('exact', 'cidr', 'domain_suffix', 'regex')",
            name="ck_pcap_ioc_allowlist_match",
        ),
        Index("idx_pcap_ioc_allowlist_uniq", "ioc_type", "pattern", unique=True),
    )


class PcapIocs(Base):
    """Indicators of Compromise extracted from network flows and forensic artifacts."""

    __tablename__ = "pcap_iocs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    run_id = Column(
        String(64),
        ForeignKey("pcap_analysis_runs.run_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    evidence_id = Column(
        Integer,
        ForeignKey("investigation_evidence.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    # Where the IOC was found
    flow_id = Column(
        BigInteger,
        ForeignKey("pcap_flows.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    artifact_id = Column(
        BigInteger,
        ForeignKey("pcap_artifacts.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )

    ioc_type = Column(String(32), nullable=False)  # ipv4, ipv6, domain, url, sha256, md5, ja3, ja3s, port, user_agent
    ioc_value = Column(String(512), nullable=False)
    occurrence_count = Column(Integer, nullable=False, default=1, server_default="1")
    context = Column(JSONB, nullable=False, default=dict)
    is_allowlisted = Column(Boolean, nullable=False, default=False, index=True)
    # none_as_null: a missing match must be SQL NULL, not the JSON literal null
    threat_intel_match = Column(JSONB(none_as_null=True), nullable=True)
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    __table_args__ = (
        # One row per IOC per run; repeated sightings increase occurrence_count
        UniqueConstraint("run_id", "ioc_type", "ioc_value", name="uq_pcap_iocs_run_value"),
        CheckConstraint(
            "ioc_type IN ('ipv4', 'ipv6', 'domain', 'url', 'sha256', 'md5', 'ja3', 'ja3s', 'port', 'user_agent')",
            name="ck_pcap_iocs_type",
        ),
        CheckConstraint("occurrence_count >= 1", name="ck_pcap_iocs_occurrence"),
        Index("idx_pcap_iocs_type_val", "ioc_type", "ioc_value"),
    )

    run = relationship("PcapAnalysisRuns", back_populates="iocs")
    evidence = relationship("InvestigationEvidence", foreign_keys=[evidence_id])
    flow = relationship("PcapFlows", foreign_keys=[flow_id])
    artifact = relationship("PcapArtifacts", foreign_keys=[artifact_id])


class PcapCveMatches(Base):
    """CVE vulnerabilities matched via passive banners, payload signatures, or heuristic indicators."""

    __tablename__ = "pcap_cve_matches"

    id = Column(Integer, primary_key=True, autoincrement=True)
    run_id = Column(
        String(64),
        ForeignKey("pcap_analysis_runs.run_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    evidence_id = Column(
        Integer,
        ForeignKey("investigation_evidence.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    flow_id = Column(
        BigInteger,
        ForeignKey("pcap_flows.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    artifact_id = Column(
        BigInteger,
        ForeignKey("pcap_artifacts.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )

    cve_id = Column(String(32), nullable=False, index=True)
    cvss_score = Column(Numeric(3, 1), nullable=True)
    severity = Column(String(16), nullable=False, index=True)  # none, low, medium, high, critical
    match_type = Column(String(32), nullable=False)  # banner, payload_signature, ja3_threat, port_heuristic
    confidence = Column(String(16), nullable=False, default="medium")  # low, medium, high
    description = Column(Text, nullable=True)
    matched_data = Column(JSONB, nullable=False, default=dict)
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    __table_args__ = (
        CheckConstraint(
            "cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,}$'",
            name="ck_pcap_cve_id_format",
        ),
        CheckConstraint(
            "cvss_score IS NULL OR (cvss_score >= 0.0 AND cvss_score <= 10.0)",
            name="ck_pcap_cve_score",
        ),
        CheckConstraint(
            "severity IN ('none', 'low', 'medium', 'high', 'critical')",
            name="ck_pcap_cve_severity",
        ),
        CheckConstraint(
            "match_type IN ('banner', 'payload_signature', 'ja3_threat', 'port_heuristic')",
            name="ck_pcap_cve_match_type",
        ),
        CheckConstraint(
            "confidence IN ('low', 'medium', 'high')",
            name="ck_pcap_cve_confidence",
        ),
    )

    run = relationship("PcapAnalysisRuns", back_populates="cve_matches")
    evidence = relationship("InvestigationEvidence", foreign_keys=[evidence_id])
    flow = relationship("PcapFlows", foreign_keys=[flow_id])
    artifact = relationship("PcapArtifacts", foreign_keys=[artifact_id])


class PcapDetections(Base):
    """Individual threat and anomaly findings (IDS alerts, behavioural and statistical anomalies)."""

    __tablename__ = "pcap_detections"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    run_id = Column(
        String(64),
        ForeignKey("pcap_analysis_runs.run_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    evidence_id = Column(
        Integer,
        ForeignKey("investigation_evidence.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    flow_id = Column(
        BigInteger,
        ForeignKey("pcap_flows.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    session_id = Column(
        BigInteger,
        ForeignKey("tcp_sessions.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )

    source = Column(String(16), nullable=False)  # suricata, zeek, heuristic
    detection_type = Column(String(16), nullable=False)  # signature_alert, anomaly, behavioral
    # Examples: port_scan, beaconing, dns_tunneling, data_exfiltration, brute_force
    category = Column(String(64), nullable=True, index=True)
    signature_id = Column(String(64), nullable=True)  # for example the Suricata SID
    signature = Column(String(512), nullable=True)
    severity = Column(String(16), nullable=False)
    score = Column(Numeric(3, 1), nullable=True)
    confidence = Column(String(16), nullable=False, default="medium")
    mitre_technique = Column(String(16), nullable=True)  # for example T1071

    src_ip = Column(INET, nullable=True)
    dst_ip = Column(INET, nullable=True)
    src_port = Column(Integer, nullable=True)
    dst_port = Column(Integer, nullable=True)

    description = Column(Text, nullable=True)
    details = Column(JSONB, nullable=False, default=dict)
    detected_at = Column(DateTime(timezone=True), nullable=True)  # packet time of the event
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    __table_args__ = (
        CheckConstraint(
            "source IN ('suricata', 'zeek', 'heuristic')",
            name="ck_pcap_detections_source",
        ),
        CheckConstraint(
            "detection_type IN ('signature_alert', 'anomaly', 'behavioral')",
            name="ck_pcap_detections_type",
        ),
        CheckConstraint(
            "severity IN ('info', 'low', 'medium', 'high', 'critical')",
            name="ck_pcap_detections_severity",
        ),
        CheckConstraint(
            "confidence IN ('low', 'medium', 'high')",
            name="ck_pcap_detections_confidence",
        ),
        CheckConstraint(
            "score IS NULL OR (score >= 0.0 AND score <= 10.0)",
            name="ck_pcap_detections_score",
        ),
        CheckConstraint(
            "(src_port IS NULL OR (src_port >= 0 AND src_port <= 65535)) "
            "AND (dst_port IS NULL OR (dst_port >= 0 AND dst_port <= 65535))",
            name="ck_pcap_detections_ports",
        ),
        Index("idx_pcap_detections_run_sev", "run_id", "severity"),
    )

    run = relationship("PcapAnalysisRuns", back_populates="detections")
    evidence = relationship("InvestigationEvidence", foreign_keys=[evidence_id])
    flow = relationship("PcapFlows", foreign_keys=[flow_id])
    session = relationship("TcpSessions", foreign_keys=[session_id])


class PcapThreatIntelCache(Base):
    """24h cache for external threat-intel lookups during PCAP IOC enrichment."""

    __tablename__ = "pcap_threat_intel_cache"

    id = Column(Integer, primary_key=True, autoincrement=True)
    ioc_type = Column(String(32), nullable=False)
    ioc_value = Column(String(512), nullable=False)
    provider = Column(String(32), nullable=False)
    payload = Column(JSONB, nullable=False, default=dict)
    fetched_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    __table_args__ = (
        UniqueConstraint("ioc_type", "ioc_value", "provider", name="uq_pcap_threat_intel_cache"),
        Index("idx_pcap_threat_intel_fetched", "fetched_at"),
    )


class PcapSeverityScores(Base):
    """Composite security severity assessment for a PCAP analysis run."""

    __tablename__ = "pcap_severity_scores"

    id = Column(Integer, primary_key=True, autoincrement=True)
    # unique=True already creates an index, so index=True is not repeated
    run_id = Column(
        String(64),
        ForeignKey("pcap_analysis_runs.run_id", ondelete="CASCADE"),
        unique=True,
        nullable=False,
    )
    evidence_id = Column(
        Integer,
        ForeignKey("investigation_evidence.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    investigation_id = Column(
        Integer,
        ForeignKey("agent_investigations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    overall_score = Column(Numeric(3, 1), nullable=False)
    overall_severity = Column(String(16), nullable=False, index=True)  # none, low, medium, high, critical
    cvss_base_max = Column(Numeric(3, 1), nullable=False, default=0.0, server_default="0")
    ioc_risk_score = Column(Numeric(3, 1), nullable=False, default=0.0, server_default="0")
    anomaly_score = Column(Numeric(3, 1), nullable=False, default=0.0, server_default="0")
    factors = Column(JSONB, nullable=False, default=dict)
    top_risk_factors = Column(JSONB, nullable=False, default=list)
    composite_weights = Column(JSONB, nullable=False, default=dict)
    calculated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    __table_args__ = (
        CheckConstraint(
            "overall_score >= 0.0 AND overall_score <= 10.0",
            name="ck_pcap_severity_overall",
        ),
        CheckConstraint(
            "cvss_base_max >= 0.0 AND cvss_base_max <= 10.0 "
            "AND ioc_risk_score >= 0.0 AND ioc_risk_score <= 10.0 "
            "AND anomaly_score >= 0.0 AND anomaly_score <= 10.0",
            name="ck_pcap_severity_components",
        ),
        CheckConstraint(
            "overall_severity IN ('none', 'low', 'medium', 'high', 'critical')",
            name="ck_pcap_severity_level",
        ),
    )

    run = relationship("PcapAnalysisRuns", back_populates="severity_score")
    evidence = relationship("InvestigationEvidence", foreign_keys=[evidence_id])
    investigation = relationship("AgentInvestigation", foreign_keys=[investigation_id])
