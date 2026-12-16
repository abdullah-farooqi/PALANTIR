"""Network features: hand-worked values, and proof that a model cannot learn who, when or how it was captured."""

import math
import random
from datetime import datetime, timedelta, timezone
from itertools import product
from typing import Any

import pytest
from sqlalchemy import delete, select

from core.database import get_sync_session
from ml_features import schema
from ml_features.dns import domain_features
from ml_features.entity import destination_features, source_features
from ml_features.flow import flow_features
from ml_features.rows import rows_from_capture
from models.pcap_analysis import PcapFlows, TcpSessions
from tests.test_pcap_forensics import _conversation, _seed_run
from tests.test_pcap_pipeline import build_custom_udp_packet, make_custom_pcap
from workers.pcap.extract import extract_capture
from workers.pcap.pipeline import pcap_analysis_parse_capture
from workers.pcap.heuristics import FAILED_ATTEMPT, call_regularity, is_failed_attempt

T0 = datetime(2026, 1, 5, 12, 0, 0, 250_000, tzinfo=timezone.utc)
HOST, SERVER = "10.0.0.5", "203.0.113.9"


def _flow(at: float = 0.0, seconds: float = 2.0, **changes: Any) -> dict[str, Any]:
    return {
        "src_ip": HOST, "dst_ip": SERVER, "src_port": 50000, "dst_port": 443, "protocol": "tcp", "flow_key": "k", "id": 1,
        "packet_count": 6, "byte_count": 600, "reverse_packet_count": 4, "reverse_byte_count": 1800,
        "first_seen": T0 + timedelta(seconds=at), "last_seen": T0 + timedelta(seconds=at + seconds),
        "flags": {"SYN": 2, "ACK": 9, "FIN": 2, "RST": 0, "PSH": 3, "URG": 0}, "dscp": 0, "fragment_count": 0, **changes,
    }


def _session(at: float = 0.0, seconds: float = 2.0, **changes: Any) -> dict[str, Any]:
    start = T0 + timedelta(seconds=at)
    return {
        "src_ip": HOST, "dst_ip": SERVER, "src_port": 50000, "dst_port": 443, "state": "closed", "close_reason": "fin",
        "handshake_complete": True, "is_midstream": False, "client_isn": 7, "client_bytes": 600, "server_bytes": 1800,
        "syn_time": start, "established_time": start + timedelta(milliseconds=40), "close_time": start + timedelta(seconds=seconds),
        "first_seen": start, "last_seen": start + timedelta(seconds=seconds), "snaplen": 65535, "missing_bytes": 0, **changes,
    }


def _query(name: str, host: str = HOST, qtype: int = 1, **changes: Any) -> dict[str, Any]:
    return {"host": host, "query_name": name, "query_type": qtype, "is_response": False, "answers": [], **changes}


# ── one connection ───────────────────────────────────────────────────

def test_a_connection_is_described_by_its_behaviour():
    f = flow_features(_flow(), _session())

    assert (f["proto_tcp"], f["proto_udp"], f["port_443"], f["port_80"], f["port_ephemeral"]) == (1, 0, 1, 0, 0)
    assert f["log_packets_out"] == pytest.approx(math.log1p(6)) and f["log_bytes_in"] == pytest.approx(math.log1p(1800))
    assert (f["bytes_per_packet_out"], f["bytes_per_packet_in"], f["bytes_in_share"]) == (100, 450, 0.75)
    assert (f["bidirectional"], f["packets_per_second"], f["bytes_per_second"]) == (1, 5, 1200)
    assert (f["share_syn"], f["share_ack"], f["share_rst"]) == (0.2, 0.9, 0)
    assert (f["has_session"], f["state_closed"], f["state_reset"], f["close_fin"], f["handshake_complete"]) == (1, 1, 0, 1, 1)
    assert (f["handshake_seconds"], f["seconds_to_close"]) == (pytest.approx(0.04), 2)


def test_a_flow_without_a_session_and_with_no_duration_stays_finite():
    f = flow_features(_flow(seconds=0, protocol="icmp", src_port=None, dst_port=None, flags=None, reverse_packet_count=0,
                            reverse_byte_count=0, dscp=None, fragment_count=3), None)
    assert (f["proto_icmp"], f["has_session"], f["bidirectional"], f["fragmented"]) == (1, 0, 0, 1)
    assert f["packets_per_second"] == 6_000  # a one-millisecond floor, not a division by zero
    assert not any(value for name, value in f.items() if name.startswith(("port_", "state_", "close_", "share_")))
    schema.to_vector("flow", f)


@pytest.mark.parametrize("port, bucket", [(22, "port_22"), (81, "port_other_low"), (8081, "port_registered"), (50001, "port_ephemeral")])
def test_ports_are_grouped(port, bucket):
    f = flow_features(_flow(dst_port=port), None)
    assert [name for name in f if name.startswith("port_") and f[name]] == [bucket]


# ── one host ─────────────────────────────────────────────────────────

def test_a_scanning_host_is_described():
    flows = [_flow(at=n, seconds=0, dst_ip=f"10.0.1.{n}", dst_port=22 + n % 2, packet_count=1, byte_count=60,
                   reverse_packet_count=1, reverse_byte_count=40, flags={"SYN": 1, "RST": 1, "ACK": 1}) for n in range(10)]
    sessions = [_session(at=n, dst_ip=f"10.0.1.{n}", dst_port=22 + n % 2, state="reset", handshake_complete=False) for n in range(9)]
    f = source_features(flows, [*sessions, _session(dst_ip="10.0.1.9", dst_port=23)], [], 60)[HOST]

    assert (f["flows"], f["distinct_hosts"], f["distinct_ports"], f["distinct_services"]) == (10, 10, 2, 10)
    assert (f["failed_share"], f["reset_share"], f["tiny_flow_share"], f["stealth_probes"]) == (0.9, 1, 1, 0)
    assert (f["flows_per_second"], f["peak_flows_per_second"]) == (pytest.approx(10 / 60), 1)
    assert f["beacon_calls"] == 0


def test_stealth_probes_are_counted():
    probe = {"packet_count": 1, "reverse_packet_count": 0, "reverse_byte_count": 0}
    flows = [_flow(flags={"FIN": 1}, **probe), _flow(flags={}, **probe), _flow(flags={"SYN": 1}, **probe)]
    assert source_features(flows, [], [], 60)[HOST]["stealth_probes"] == 2


def test_repeated_logins_show_in_the_busiest_service():
    ssh = [_session(at=n, dst_port=22, seconds=2, client_bytes=1000, server_bytes=1000) for n in range(6)]
    f = source_features([_flow()], [*ssh, _session(dst_port=80)], [], 60)[HOST]
    assert (f["top_service_sessions"], f["top_service_mean_seconds"], f["top_service_mean_bytes"]) == (6, 2, 2000)
    assert (f["top_service_seconds_spread"], f["top_service_bytes_spread"], f["top_service_handshake_share"]) == (0, 0, 1)


def test_a_steady_caller_is_found_behind_busier_traffic():
    beacon = [_flow(at=30 * n, dst_ip="198.51.100.7") for n in range(10)]
    noise = [_flow(at=n * n * 0.7, dst_ip="198.51.100.8") for n in range(20)]
    clock = [_flow(at=20 * n, dst_ip="198.51.100.9", dst_port=123, protocol="udp") for n in range(12)]
    f = source_features([*noise, *beacon, *clock], [], [], 300)[HOST]
    assert (f["beacon_calls"], f["beacon_period"], f["beacon_jitter"], f["beacon_bytes_spread"]) == (10, 30, 0, 0)


def test_upload_ping_and_dns_totals_of_a_host():
    flows = [_flow(byte_count=9000, reverse_byte_count=1000), _flow(byte_count=0, reverse_byte_count=0),
             _flow(protocol="icmp", dst_port=None, packet_count=2, byte_count=1000, reverse_packet_count=2, reverse_byte_count=1000)]
    dns = [_query("a.x.test"), _query("b.x.test"), _query("y.test"), _query("y.test", is_response=True), _query("z.test", host="10.0.0.6")]
    features = source_features(flows, [], dns, 60)
    f = features[HOST]
    assert (f["bytes_out_share"], f["log_largest_flow_out"]) == (pytest.approx(10 / 12), pytest.approx(math.log1p(9000)))
    assert (f["icmp_packets"], f["icmp_mean_bytes"], f["dns_queries"], f["dns_domains"]) == (4, 500, 3, 2)
    assert features["10.0.0.6"]["flows"] == 0 and features["10.0.0.6"]["dns_queries"] == 1


# ── one service ──────────────────────────────────────────────────────

def test_a_flooded_service_is_described():
    flows = [_flow(at=n * 0.01, seconds=0, src_ip=f"10.1.0.{n}", packet_count=1, byte_count=60, reverse_packet_count=0,
                   reverse_byte_count=0) for n in range(70)]
    sessions = [_session(src_ip=f"10.1.0.{n}", state="open", handshake_complete=False) for n in range(70)]
    f = destination_features(flows, sessions, 10)[(SERVER, 443, "tcp")]
    assert (f["distinct_sources"], f["flows"], f["flows_per_second"], f["peak_flows_per_second"]) == (70, 70, 7, 70)
    assert (f["failed_share"], f["reply_share"], f["mean_bytes_in_packet"], f["packets_per_second"]) == (1, 0, 60, 7)
    assert (f["proto_tcp"], f["proto_udp"]) == (1, 0)


# ── one domain ───────────────────────────────────────────────────────

def test_a_tunnel_domain_is_described():
    names = [f"{n:04x}deadbeef0123456789ab.t.evil.test" for n in range(8)]
    dns = [_query(name, qtype=16) for name in names] + [_query("WWW.evil.test", host="10.0.0.6")]
    dns.append(_query(names[0], is_response=True, answers=[{"type": 5, "ttl": 0, "rdata": "x"}, {"type": 1, "ttl": 0, "rdata": "y"}]))
    f = domain_features(dns, 60)["evil.test"]
    assert (f["distinct_names"], f["queries"], f["queries_per_second"], f["hosts"]) == (9, 9, 0.15, 2)
    assert (f["max_label_length"], f["mean_label_length"]) == (24, pytest.approx((8 * 24 + 3) / 9))
    assert (f["digit_label_share"], f["hex_label_share"], f["txt_share"], f["address_share"]) == tuple(pytest.approx(x / 9) for x in (8, 8, 8, 1))
    assert f["max_label_entropy"] > 3.2 and f["mean_labels"] == pytest.approx((8 * 4 + 3) / 9)
    assert (f["cname_share"], f["log_mean_ttl"]) == (0.5, 0)


# ── what a model must not see ────────────────────────────────────────

def _all_vectors(flows, sessions, dns) -> dict[str, list[bytes]]:
    """Every vector as bytes, without the address or name it belongs to."""
    return {
        "flow": sorted(schema.to_vector("flow", flow_features(f, s)).tobytes() for f, s in zip(flows, sessions)),
        "source": sorted(schema.to_vector("source", v).tobytes() for v in source_features(flows, sessions, dns, 300).values()),
        "destination": sorted(schema.to_vector("destination", v).tobytes() for v in destination_features(flows, sessions, 300).values()),
        "dns": sorted(schema.to_vector("dns", v).tobytes() for v in domain_features(dns, 300).values()),
    }


def _busy_window():
    rng = random.Random(7)
    flows, sessions = [], []
    for n in range(120):
        place = {"src_ip": f"10.0.0.{n % 3}", "dst_ip": f"198.51.100.{rng.randrange(6)}", "dst_port": rng.choice((22, 80, 443, 6667))}
        at, seconds = round(rng.uniform(0, 280), 6), round(rng.uniform(0, 9), 6)
        flows.append(_flow(at, seconds, byte_count=rng.randrange(60, 9000), packet_count=rng.randrange(1, 30), **place))
        sessions.append(_session(at, seconds, state=rng.choice(("closed", "reset", "half_open")), client_bytes=rng.randrange(9000), **place))
    flows += [_flow(at=25 * n, dst_ip="198.51.100.77") for n in range(11)]
    sessions += [_session(at=25 * n, dst_ip="198.51.100.77") for n in range(11)]
    return flows, sessions, [_query(f"n{n % 9}.d{n % 4}.test", host=f"10.0.0.{n % 3}") for n in range(60)]


def test_addresses_dates_row_order_and_capture_quality_change_nothing():
    flows, sessions, dns = _busy_window()
    shift = timedelta(days=-5000, hours=-7, seconds=-13)  # another date and another time of day

    def disguise(row: dict[str, Any], n: int) -> dict[str, Any]:
        moved = {k: v + shift if isinstance(v, datetime) else v for k, v in row.items()}
        renamed = {k: "2001:db8::" + str(row[k]).replace(".", ":") for k in ("src_ip", "dst_ip", "host") if k in row}
        return {**moved, **renamed, "src_port": 1 + n, "id": 9000 - n, "flow_key": f"other{n}", "flow_id": n, "community_id": f"c{n}",
                "snaplen": 96, "payload_truncated": True, "confidence": "low", "missing_bytes": 999, "retransmit_bytes": 999, "ooo_bytes": 9,
                "overlap_bytes": 9, "reassembled_bytes": 1, "reassembly_quality": 0.1, "client_win_size": n, "server_win_size": n}

    pairs = [(disguise(f, n), disguise(s, n)) for n, (f, s) in enumerate(zip(flows, sessions))]
    random.Random(1).shuffle(pairs)
    other = _all_vectors([f for f, _ in pairs], [s for _, s in pairs], [disguise(q, n) for n, q in enumerate(reversed(dns))])
    assert other == _all_vectors(flows, sessions, dns)


def test_a_short_packet_capture_gives_the_same_vectors(tmp_path):
    packets = [p for n in range(4) for p in _conversation(50300 + n, 80, b"GET /%d HTTP/1.1\r\nHost: h.test\r\n\r\n" % n + b"a" * 300,
                                                          b"HTTP/1.1 200 OK\r\nContent-Length: 900\r\n\r\n" + b"x" * 900)]
    question = b"\x00\x07\x01\x00\x00\x01" + b"\x00" * 6 + b"\x03www\x07example\x04test\x00\x00\x01\x00\x01"
    packets += [build_custom_udp_packet("192.168.5.10", "192.168.5.1", 40000 + n, 53, question) for n in range(3)]
    vectors = []
    for snaplen in (65535, 96):
        capture = tmp_path / f"{snaplen}.pcap"
        capture.write_bytes(make_custom_pcap(packets, snaplen=snaplen))
        rows = rows_from_capture(extract_capture(capture))
        assert len(rows.dns) == 3 and len(rows.sessions) == 4
        first = [rows.session_of(flow) for flow in rows.flows]
        vectors.append((sorted(schema.to_vector("flow", flow_features(f, s)).tobytes() for f, s in zip(rows.flows, first)),
                        {k: schema.to_vector("source", v) for k, v in source_features(rows.flows, rows.sessions, rows.dns, 60).items()},
                        {k: schema.to_vector("destination", v) for k, v in destination_features(rows.flows, rows.sessions, 60).items()},
                        {k: schema.to_vector("dns", v) for k, v in domain_features(rows.dns, 60).items()}))
    assert vectors[0] == vectors[1]
    assert set(vectors[0][3]) == {"example.test"}


def test_database_rows_and_an_offline_capture_give_the_same_vectors(tmp_path, monkeypatch):
    packets = [p for n in range(9) for p in _conversation(50300 + n, 80, b"GET /%d HTTP/1.1\r\nHost: h.test\r\n\r\n" % n,
                                                          b"HTTP/1.1 200 OK\r\nContent-Length: 900\r\n\r\n" + b"x" * 900)]
    data = make_custom_pcap(packets)
    evidence_id, _inv, run_id = _seed_run(tmp_path, monkeypatch, data)
    pcap_analysis_parse_capture(evidence_id, run_id=run_id)
    with get_sync_session() as session:
        flows, sessions = ([{c.name: getattr(row, c.name) for c in model.__table__.columns} for row in
                            session.execute(select(model).where(model.run_id == run_id).order_by(model.id)).scalars()]
                           for model in (PcapFlows, TcpSessions))
    in_database = _all_vectors(flows, [next(s for s in sessions if s["flow_id"] == f["id"]) for f in flows], [])
    capture = tmp_path / "offline.pcap"
    capture.write_bytes(data)
    rows = rows_from_capture(extract_capture(capture))
    assert in_database == _all_vectors(rows.flows, [rows.session_of(f) for f in rows.flows], [])
    assert len(in_database["flow"]) == 9


# ── the contract, and the rules shared with the live detections ──────

def test_the_vector_follows_the_schema_and_bad_input_is_refused():
    f = flow_features(_flow(), _session())
    vector = schema.to_vector("flow", f)
    assert vector.typecode == "f" and len(vector) == len(schema.names("flow"))
    assert vector[schema.names("flow").index("bytes_per_packet_in")] == 450
    with pytest.raises(ValueError, match="share_syn"):
        schema.to_vector("flow", {k: v for k, v in f.items() if k != "share_syn"})
    with pytest.raises(ValueError, match="bytes_per_second"):
        schema.to_vector("flow", {**f, "bytes_per_second": float("nan")})


def test_the_schema_hash_changes_with_names_order_and_version(monkeypatch):
    before = schema.schema_hash("dns")
    assert before == schema.schema_hash("dns") != schema.schema_hash("flow")
    monkeypatch.setattr(schema, "VERSION", schema.VERSION + 1)
    assert schema.schema_hash("dns") != before


def test_failed_attempts_mean_the_same_in_python_and_in_the_database(tmp_path, monkeypatch):
    evidence_id, _inv, run_id = _seed_run(tmp_path, monkeypatch, make_custom_pcap([]))
    cases = list(product(("open", "established", "closed", "reset", "half_open", "incomplete"), (None, 0, 7), (True, False)))
    rows = [{"state": state, "client_isn": isn, "handshake_complete": done} for state, isn, done in cases]
    with get_sync_session() as session:
        session.add_all(TcpSessions(run_id=run_id, evidence_id=evidence_id, src_ip=HOST, dst_ip=SERVER, src_port=n, dst_port=1,
                                    first_seen=T0, last_seen=T0, **row) for n, row in enumerate(rows))
        session.flush()
        in_database = set(session.execute(select(TcpSessions.src_port).where(TcpSessions.run_id == run_id, FAILED_ATTEMPT)).scalars())
        session.execute(delete(TcpSessions).where(TcpSessions.run_id == run_id))
        session.commit()
    assert {n for n, row in enumerate(rows) if is_failed_attempt(row)} == in_database
    assert in_database


def test_call_regularity_needs_enough_calls_and_a_real_period():
    assert call_regularity([n * 10.0 for n in range(8)]) == (10, 0)
    assert call_regularity([n * 10.0 for n in range(7)]) is None
    assert call_regularity([n * 1.0 for n in range(50)]) is None
