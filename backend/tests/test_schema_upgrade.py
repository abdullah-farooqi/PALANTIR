"""An upgraded database must end up with the same CHECK rules as a fresh install."""

from core.database import sync_engine
from tests.conftest import SQL_DIR, _run_script

# Auto-named inline rules an init.sql from before 2026-11-26 left behind, with their old value lists.
LEGACY_RULES = {
    "pcap_artifacts": ("pcap_artifacts_artifact_type_check", "artifact_type IN ('http_request', 'http_response', "
                       "'dns_query', 'dns_response', 'tls_client_hello', 'tls_server_hello', 'tls_certificate', 'tls_ja3')"),
    "pcap_flows": ("pcap_flows_protocol_check", "protocol IN ('tcp', 'udp', 'icmp', 'icmpv6')"),
    "tcp_sessions": ("tcp_sessions_state_check", "state IN ('open', 'established', 'closed', 'reset', 'half_open', 'incomplete')"),
    "monitored_nodes": ("monitored_nodes_os_type_check", "os_type IN ('linux', 'windows')"),
}

CHECK_RULES = (
    "SELECT conrelid::regclass::text, conname, pg_get_constraintdef(oid) FROM pg_constraint "
    "WHERE contype = 'c' AND conrelid::regclass::text = ANY(%(tables)s) ORDER BY 1, 2"
)


def _check_rules() -> list[tuple]:
    with sync_engine.connect() as conn:
        return conn.exec_driver_sql(CHECK_RULES, {"tables": list(LEGACY_RULES)}).all()


def test_migrations_remove_check_rules_an_old_init_sql_left_behind():
    fresh = _check_rules()
    with sync_engine.begin() as conn:
        for table, (name, rule) in LEGACY_RULES.items():
            conn.exec_driver_sql(f"ALTER TABLE {table} DROP CONSTRAINT IF EXISTS {name}")
            conn.exec_driver_sql(f"ALTER TABLE {table} ADD CONSTRAINT {name} CHECK ({rule}) NOT VALID")

    for migration in sorted((SQL_DIR / "migrations").glob("*.sql")):
        _run_script(migration)  # as the master setup does on upgrade

    assert _check_rules() == fresh
