"""What an analyst must see: HTTP from short captures, true direction, no double counting, readable views."""

import hashlib
import struct
from datetime import datetime, timezone

import pytest
from sqlalchemy import select

from core.database import get_sync_session
from services.pcap_views import HTTP_VIEWS
from models.pcap_analysis import PcapAnalysisRuns, PcapArtifacts, PcapFlows, TcpSessions
from tests.test_pcap_forensics import _client, _conversation, _read_auth, _seed_run
from tests.test_pcap_pipeline import build_custom_tcp_packet, make_custom_pcap
from workers.pcap_pipeline import parse_http_head, parse_http_messages, pcap_analysis_parse_capture


def test_cut_off_http_heads_are_reported_without_guessing():
    cut = parse_http_head(b"GET /report.pdf HTTP/1.1\r\nHost: files.test\r\nUser-Ag")
    assert (cut["method"], cut["uri"], cut["headers"]) == ("GET", "/report.pdf", {"host": "files.test"})
    assert cut["headers_truncated"] and not cut["uri_truncated"]
    long_uri = parse_http_head(b"GET /a/very/long/pa")
    assert long_uri["uri"] == "/a/very/long/pa" and long_uri["uri_truncated"]
    assert parse_http_head(b"HTTP/1.1 404 Not Found\r\nServ")["status_code"] == 404
    assert parse_http_head(b"GET lost words in a payload") is None
    assert [m["uri"] for m in parse_http_messages(b"GET /x HTTP/1.1\r\nHost: h")] == ["/x"]


def _artifacts(run_id):
    with get_sync_session() as session:
        return session.execute(
            select(PcapArtifacts).where(PcapArtifacts.run_id == run_id).order_by(PcapArtifacts.id)
        ).scalars().all()


def test_a_128_byte_capture_still_lists_every_request_and_pairs_responses(tmp_path, monkeypatch):
    client, server = "192.168.5.10", "203.0.113.7"
    body = b"x" * 900
    packets, cseq, sseq = [], 101, 901
    packets.append(build_custom_tcp_packet(client, server, 50500, 8080, 100, 0, 0x02))
    packets.append(build_custom_tcp_packet(server, client, 8080, 50500, 900, 101, 0x12))
    for number in range(3):
        request = b"GET /item/%d HTTP/1.1\r\nHost: h.test\r\nUser-Agent: %s\r\n\r\n" % (number, b"a" * 200)
        response = b"HTTP/1.1 200 OK\r\nContent-Length: 900\r\nContent-Type: application/zip\r\n\r\n" + body
        packets.append(build_custom_tcp_packet(client, server, 50500, 8080, cseq, sseq, 0x18, request))
        packets.append(build_custom_tcp_packet(server, client, 8080, 50500, sseq, cseq, 0x18, response))
        cseq, sseq = cseq + len(request), sseq + len(response)
    ev_id, _inv, run_id = _seed_run(tmp_path, monkeypatch, make_custom_pcap(packets, snaplen=128))

    pcap_analysis_parse_capture(ev_id, run_id=run_id)

    artifacts = _artifacts(run_id)
    requests = [a for a in artifacts if a.artifact_type == "http_request"]
    responses = [a for a in artifacts if a.artifact_type == "http_response"]
    assert [a.metadata_json["uri"] for a in requests] == ["/item/0", "/item/1", "/item/2"]
    assert [a.metadata_json["transaction_index"] for a in responses] == [0, 1, 2]
    assert all(a.storage_key is None and a.metadata_json["body_missing"] for a in responses)
    assert not [a for a in artifacts if a.artifact_type == "http_file"]  # nothing is invented
    with get_sync_session() as session:
        run = session.execute(select(PcapAnalysisRuns).where(PcapAnalysisRuns.run_id == run_id)).scalar_one()
        tcp = session.execute(select(TcpSessions).where(TcpSessions.run_id == run_id)).scalar_one()
    assert run.result_limits is None  # truncation is not reported as discarded out-of-order data
    assert tcp.ooo_bytes == 0 and tcp.missing_bytes > 2000 and tcp.reassembly_quality < 0.5
    assert run.capture_summary["payload_bytes_captured"] < run.capture_summary["payload_bytes_on_wire"] / 3


def test_transactions_after_a_lost_segment_are_still_read(tmp_path, monkeypatch):
    packets = _conversation(50600, 80, b"GET /a HTTP/1.1\r\n\r\n", b"")
    first = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
    later = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"
    for seq, data in ((901, first), (901 + len(first) + 500, later)):
        packets.append(build_custom_tcp_packet("203.0.113.7", "192.168.5.10", 80, 50600, seq, 120, 0x18, data))
    ev_id, _inv, run_id = _seed_run(tmp_path, monkeypatch, make_custom_pcap(packets))
    pcap_analysis_parse_capture(ev_id, run_id=run_id)
    statuses = [a.metadata_json["status_code"] for a in _artifacts(run_id) if a.artifact_type == "http_response"]
    assert statuses == [200, 403]


def test_flow_direction_follows_whoever_opened_the_connection(tmp_path, monkeypatch):
    # "10.0.0.1" sorts before the client; the service must still be the destination.
    packets = [
        build_custom_tcp_packet("192.168.1.9", "10.0.0.1", 49198, 3000, 1, 0, 0x02),
        build_custom_tcp_packet("10.0.0.1", "192.168.1.9", 3000, 49198, 9, 2, 0x12),
        build_custom_tcp_packet("10.0.0.2", "192.168.1.9", 5432, 49200, 1, 1, 0x18, b"joined mid-stream"),
    ]
    ev_id, _inv, run_id = _seed_run(tmp_path, monkeypatch, make_custom_pcap(packets))
    pcap_analysis_parse_capture(ev_id, run_id=run_id)
    with get_sync_session() as session:
        flows = session.execute(select(PcapFlows).where(PcapFlows.run_id == run_id)).scalars().all()
    assert sorted((str(f.src_ip), f.dst_port) for f in flows) == [("192.168.1.9", 3000), ("192.168.1.9", 5432)]


def _cooked_capture(frames):
    """Linux cooked v2 capture: frames are (interface_index, microseconds, ip_packet)."""
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 276)
    for interface, micros, ip in frames:
        sll2 = struct.pack("!HHIHBB8s", 0x0800, 0, interface, 1, 0, 6, b"\x00" * 8)
        data = sll2 + ip
        out += struct.pack("<IIII", 1700000000, micros, len(data), len(data)) + data
    return out


def test_copies_from_multiple_interfaces_are_removed_but_retransmissions_kept(tmp_path, monkeypatch):
    ip = build_custom_tcp_packet("172.18.0.2", "172.18.0.3", 41000, 8081, 5, 1, 0x18, b"payload")[14:]
    capture = _cooked_capture([(7, 0, ip), (9, 40, ip), (3, 90, ip), (7, 300_000, ip)])
    ev_id, _inv, run_id = _seed_run(tmp_path, monkeypatch, capture)
    result = pcap_analysis_parse_capture(ev_id, run_id=run_id)
    with get_sync_session() as session:
        run = session.execute(select(PcapAnalysisRuns).where(PcapAnalysisRuns.run_id == run_id)).scalar_one()
        flow = session.execute(select(PcapFlows).where(PcapFlows.run_id == run_id)).scalar_one()
    assert result["packet_count"] == 4
    assert run.capture_summary["duplicate_copies_removed"] == 2
    assert flow.packet_count + flow.reverse_packet_count == 2


def test_a_submitted_form_is_not_counted_as_a_rebuilt_file():
    stored = {"has_file": True, "detected_type": None, "content_type": "application/x-www-form-urlencoded"}
    view = {"response": None, "request": stored}
    assert not HTTP_VIEWS["files"](view)
    assert HTTP_VIEWS["files"]({"response": None, "request": {**stored, "detected_type": "application/zip"}})


@pytest.mark.asyncio
async def test_http_and_connection_views_group_filter_and_hide_local_noise(tmp_path, monkeypatch):
    archive = b"PK\x03\x04" + b"z" * 400
    packets = _conversation(
        50700, 8081, b"GET /d/a.zip HTTP/1.1\r\nHost: h.test\r\n\r\nGET /gone HTTP/1.1\r\nHost: h.test\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s" % (len(archive), archive)
        + b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
    )
    for port in range(51000, 51015):  # fifteen identical local UI connections, no reply
        packets.append(build_custom_tcp_packet("127.0.0.1", "127.0.0.1", port, 3000, 1, 0, 0x02))
    ev_id, inv_id, run_id = _seed_run(tmp_path, monkeypatch, make_custom_pcap(packets))
    pcap_analysis_parse_capture(ev_id, run_id=run_id)
    base = f"/api/v1/investigations/{inv_id}/analysis/{run_id}"

    async with _client(**_read_auth(monkeypatch)) as client:
        grouped = (await client.get(f"{base}/connections")).json()
        assert grouped["total"] == 1 and grouped["hidden_internal_flows"] == 15
        everything = (await client.get(f"{base}/connections", params={"include_internal": True})).json()
        noisy = next(i for i in everything["items"] if i["server_port"] == 3000)
        assert (noisy["connections"], noisy["unanswered"]) == (15, 15)

        exchanges = (await client.get(f"{base}/http")).json()
        assert [(e["method"], e["status"]) for e in exchanges["items"]] == [("GET", 200), ("GET", 404)]
        assert exchanges["counts"] == {"all": 2, "files": 1, "errors": 1, "unanswered": 0, "signatures": 0}
        files = (await client.get(f"{base}/http", params={"view": "files"})).json()["items"]
        assert files[0]["response"]["sha256"] == hashlib.sha256(archive).hexdigest()
        assert files[0]["client_ip"] == "192.168.5.10" and files[0]["server_port"] == 8081

        detail = (await client.get(base, params={"include_records": False})).json()
        assert detail["highlights"] == {
            "http_requests": 2, "local_http_requests": 0, "files_recovered": 1,
            "unanswered_connections": 0, "internal_flows": 15,
        }
        assert (await client.get(f"/api/v1/investigations/{inv_id + 1}/analysis/{run_id}/http")).status_code == 404


# ── Artifact carving edge cases ─────────────────────────────────────────────

def test_hostile_content_length_never_raises():
    for value in ("²", "9" * 5000):
        head = parse_http_head(b"HTTP/1.1 200 OK\r\nContent-Length: " + value.encode("latin-1") + b"\r\n\r\n")
        assert head["content_length"] is None
        stream = b"HTTP/1.1 200 OK\r\nContent-Length: " + value.encode("latin-1") + b"\r\n\r\nxx"
        assert parse_http_messages(stream)[0]["body"] == b""


def test_dns_answer_name_ending_in_a_pointer_is_skipped_correctly():
    from workers.pcap.artifacts import parse_dns_packet

    question = b"\x01a\x04test\x00\x00\x01\x00\x01"
    answer = b"\x03www\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x01\x02\x03\x04"
    packet = struct.pack("!HHHHHH", 7, 0x8180, 1, 1, 0, 0) + question + answer
    assert parse_dns_packet(packet)["answers"][0]["rdata"] == "1.2.3.4"


@pytest.mark.parametrize(
    "payload",
    [
        b"G" * 4000,  # label length 0x47 is not a legal DNS length
        b"\x00" * 12 + b"\x40" + b"a" * 64 + b"\x00\x00\x01\x00\x01",  # 64-byte label
        struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + (b"\x3f" + b"a" * 63) * 5 + b"\x00\x00\x01\x00\x01",  # name over 253
        struct.pack("!HHHHHH", 1, 0x0100, 0, 0, 0, 0) + b"\x03abc\x00\x00\x01\x00\x01",  # no question
    ],
    ids=["non-dns-bytes", "label-too-long", "name-too-long", "no-question"],
)
def test_bytes_on_port_53_that_are_not_dns_are_not_a_domain(payload):
    from workers.pcap.artifacts import parse_dns_packet

    assert parse_dns_packet(payload) is None


def test_a_well_formed_dns_query_is_still_parsed():
    from workers.pcap.artifacts import parse_dns_packet

    packet = struct.pack("!HHHHHH", 9, 0x0100, 1, 0, 0, 0) + b"\x07example\x03com\x00\x00\x1c\x00\x01"
    info = parse_dns_packet(packet)
    assert info["query_name"] == "example.com" and info["query_type"] == 28


def test_cut_supported_groups_keep_the_sni_and_ja3():
    from workers.pcap.artifacts import parse_tls_client_hello

    name = b"evil.test"
    sni = struct.pack("!HHHBH", 0, len(name) + 5, len(name) + 3, 0, len(name)) + name
    groups = struct.pack("!HH", 10, 5) + b"\x00\x04\x00\x1d\x00"  # odd: the packet ended mid-group
    exts = sni + groups
    body = b"\x03\x03" + b"\x00" * 32 + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00" + struct.pack("!H", len(exts)) + exts
    hello = b"\x01" + len(body).to_bytes(3, "big") + body
    info = parse_tls_client_hello(b"\x16\x03\x01" + struct.pack("!H", len(hello)) + hello)
    assert info["sni"] == "evil.test" and info["ja3_hash"]


def _frames(frames, gap_us=10):
    """Ethernet capture whose packets are gap_us apart, like a busy link."""
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for index, frame in enumerate(frames):
        at = index * gap_us
        out += struct.pack("<IIII", 1700000000 + at // 1_000_000, at % 1_000_000, len(frame), len(frame)) + frame
    return out


def _parse(tmp_path, monkeypatch, capture):
    ev_id, _inv, run_id = _seed_run(tmp_path, monkeypatch, capture)
    result = pcap_analysis_parse_capture(ev_id, run_id=run_id)
    with get_sync_session() as session:
        run = session.execute(select(PcapAnalysisRuns).where(PcapAnalysisRuns.run_id == run_id)).scalar_one()
        flows = session.execute(select(PcapFlows).where(PcapFlows.run_id == run_id)).scalars().all()
    return result, run, flows


def _ipv4(protocol, body, ident, fragment_field, src="10.0.0.1", dst="10.0.0.2"):
    import socket
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), ident, fragment_field, 64, protocol, 0,
                     socket.inet_aton(src), socket.inet_aton(dst))
    return b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00" + ip + body


def test_duplicate_acks_in_a_burst_are_all_counted(tmp_path, monkeypatch):
    ack = build_custom_tcp_packet("10.0.0.1", "10.0.0.2", 40000, 80, 1, 5000, 0x10)
    result, _run, flows = _parse(tmp_path, monkeypatch, _frames([ack] * 10, gap_us=20))
    assert result["packet_count"] == 10
    assert [f.packet_count for f in flows] == [10]


def test_every_fragment_of_a_datagram_counts_in_the_flow_of_its_first_fragment(tmp_path, monkeypatch):
    datagram = struct.pack("!HHHH", 5000, 53, 8 + 5900, 0) + b"A" * 5900
    frames = [
        _ipv4(17, datagram[i:i + 1480], 777, (i // 1480 * 185) | (0x2000 if i + 1480 < len(datagram) else 0))
        for i in range(0, len(datagram), 1480)
    ]
    _result, _run, flows = _parse(tmp_path, monkeypatch, _frames(frames))
    assert [(f.src_port, f.dst_port, f.packet_count, f.fragment_count) for f in flows] == [(5000, 53, 4, 4)]


def test_packets_of_kinds_the_parser_does_not_read_are_counted_not_hidden(tmp_path, monkeypatch):
    arp = b"\xff" * 6 + b"\x00\x11\x22\x33\x44\x55" + b"\x08\x06" + b"\x00" * 28
    esp = _ipv4(50, b"\x00" * 40, 1, 0)
    udp = _ipv4(17, struct.pack("!HHHH", 1, 2, 8, 0), 4, 0)
    _result, run, _flows = _parse(tmp_path, monkeypatch, _frames([arp, esp, udp]))
    assert run.capture_summary["packets_not_decoded"] == 2
    assert run.capture_summary["packets_in_file"] == 3
    assert run.capture_summary["packets_analysed"] == 1


def test_a_first_fragment_reports_its_own_payload_not_the_whole_datagram(tmp_path, monkeypatch):
    from workers.pcap.capture import iter_capture_packets

    datagram = struct.pack("!HHHH", 5000, 53, 8 + 5900, 0) + b"A" * 5900
    first = _ipv4(17, datagram[:1480], 777, 0x2000)
    path = tmp_path / "frag.pcap"
    path.write_bytes(_frames([first]))
    (packet,) = list(iter_capture_packets(path))
    assert packet["wire_payload_len"] == len(packet["payload"]) == 1472


def test_packets_the_host_dropped_are_carried_into_the_parse_summary(tmp_path, monkeypatch):
    ack = build_custom_tcp_packet("10.0.0.1", "10.0.0.2", 40000, 80, 1, 5000, 0x10)
    ev_id, _inv, run_id = _seed_run(tmp_path, monkeypatch, _frames([ack]))
    with get_sync_session() as session:
        from models.investigation_evidence import InvestigationEvidence
        session.get(InvestigationEvidence, ev_id).capture_dropped_packets = 12
        session.commit()
    pcap_analysis_parse_capture(ev_id, run_id=run_id)
    with get_sync_session() as session:
        run = session.execute(select(PcapAnalysisRuns).where(PcapAnalysisRuns.run_id == run_id)).scalar_one()
    assert run.capture_summary["host_dropped_packets"] == 12


def test_a_stream_of_start_lines_without_a_blank_line_parses_in_linear_time():
    import time

    from workers.pcap.artifacts import parse_http_messages

    started = time.monotonic()
    parse_http_messages(b"GET / HTTP/1.1\r\n" * 300_000)  # 4.8 MB; each start line used to rescan 64 KB
    assert time.monotonic() - started < 3
