"""Program and server name beside each connection; files uploaded over plain HTTP listed by name."""

import hashlib
import struct
import time
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from core.config import settings
from core.database import get_sync_session
from core.storage import get_storage_backend
from models.investigation import AgentInvestigation
from models.metric import MetricSnapshot
from models.node import MonitoredNode
from models.pcap_analysis import PcapArtifacts
from tests.test_pcap_forensics import _client, _conversation, _read_auth, _seed_run
from tests.test_pcap_pipeline import build_custom_tcp_packet, build_custom_udp_packet, make_custom_pcap
from workers.hash_reputation import rebuilt_files
from workers.pcap import detections
from workers.pcap_pipeline import (
    pcap_analysis_extract_iocs, pcap_analysis_match_cve, pcap_analysis_parse_capture, pcap_analysis_score_severity,
)

CLIENT, SERVER = "192.168.5.10", "203.0.113.7"  # the addresses _conversation uses
CAPTURED_AT = datetime.fromtimestamp(1700000000, timezone.utc)  # make_custom_pcap's first packet, on the host's clock
OK = b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n"


def _run_capture(tmp_path, monkeypatch, *conversations):
    packets = [packet for conversation in conversations for packet in conversation]
    evidence_id, investigation_id, run_id = _seed_run(tmp_path, monkeypatch, make_custom_pcap(packets))
    pcap_analysis_parse_capture(evidence_id, run_id=run_id)
    return evidence_id, investigation_id, run_id


def _artifacts(run_id):
    with get_sync_session() as session:
        rows = session.execute(select(PcapArtifacts).where(PcapArtifacts.run_id == run_id).order_by(PcapArtifacts.id))
        return rows.scalars().all()


def _uploads(run_id):
    return [a for a in _artifacts(run_id) if (a.metadata_json or {}).get("direction") == "upload"]


def _form(boundary: bytes, *parts: tuple[bytes, bytes]) -> bytes:
    """A multipart/form-data body; each part is (disposition parameters, content)."""
    body = b"".join(b"--%s\r\nContent-Disposition: form-data; %s\r\n\r\n%s\r\n" % (boundary, head, content)
                    for head, content in parts)
    return body + b"--%s--\r\n" % boundary


def _post(body: bytes, content_type: bytes, path: bytes = b"/upload", method: bytes = b"POST") -> bytes:
    return b"%s %s HTTP/1.1\r\nHost: drop.example.test\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n%s" % (
        method, path, content_type, len(body), body)


# Bytes that would break a parser that treats the body as text: NUL, bare CR and LF, a boundary look-alike.
SECRET = b"%PDF-1.7\n\x00\r\n\r\n--XyZ-not-the-end\r\n\xff\xfe end\r\n"


def test_each_file_in_a_form_upload_is_listed_by_name_with_its_own_hash(tmp_path, monkeypatch):
    body = _form(b"XyZ", (b'name="note"', b"just a text field"),
                 (b'name="doc"; filename="../../secret plans.pdf"\r\nContent-Type: application/pdf', SECRET),
                 (b'name="more"; filename="r\xc3\xa9sum\xc3\xa9.txt"', b"hello"))
    _ev, _inv, run_id = _run_capture(tmp_path, monkeypatch,
                                     _conversation(50100, 80, _post(body, b"multipart/form-data; boundary=XyZ"), OK))

    files = _uploads(run_id)
    assert [f.filename for f in files] == ["secret plans.pdf", "résumé.txt"]  # no path, and the text field is not a file
    pdf = files[0]
    assert pdf.artifact_type == "http_file"
    assert pdf.sha256 == hashlib.sha256(SECRET).hexdigest()
    assert pdf.size_bytes == len(SECRET)
    assert get_storage_backend().read_artifact(pdf.storage_key) == SECRET
    assert pdf.source_uri == "http://drop.example.test/upload"
    assert pdf.is_complete


def test_a_raw_put_is_a_named_upload_and_an_api_call_is_not(tmp_path, monkeypatch):
    notes = b"meeting notes"
    api = b'{"name":"x"}'
    _ev, _inv, run_id = _run_capture(
        tmp_path, monkeypatch,
        _conversation(50101, 80, _post(notes, b"text/plain", b"/files/notes%20v2.txt", b"PUT"), OK),
        _conversation(50102, 80, _post(api, b"application/json", b"/api/users/5", b"PUT"), OK),
        _conversation(50103, 80, _post(api, b"application/json"), OK),
    )

    assert [(f.filename, f.size_bytes) for f in _uploads(run_id)] == [("notes v2.txt", len(notes))]


def test_a_broken_or_hostile_form_does_not_break_the_analysis(tmp_path, monkeypatch):
    cut = b'--XyZ\r\nContent-Disposition: form-data; name="f"; filename="half.bin"\r\n\r\npartial'  # no closing boundary
    many = _form(b"XyZ", *[(b'name="f"; filename="%d.bin"' % index, b"x") for index in range(500)])
    _ev, _inv, run_id = _run_capture(
        tmp_path, monkeypatch,
        _conversation(50104, 80, _post(cut, b"multipart/form-data; boundary=XyZ"), OK),
        _conversation(50105, 80, _post(b"no parts here", b"multipart/form-data"), OK),  # no boundary parameter
        _conversation(50106, 80, _post(many, b"multipart/form-data; boundary=XyZ"), OK, split=1400),
    )

    files = _uploads(run_id)
    half = next(f for f in files if f.filename == "half.bin")
    assert not half.is_complete
    assert len(files) == 1 + 100  # one form cannot add more than 100 files


def test_uploaded_files_are_never_sent_to_outside_lookup_services(tmp_path, monkeypatch):
    secret = b"\x7fELF quarterly numbers"
    body = _form(b"XyZ", (b'name="f"; filename="numbers.bin"', secret))
    evidence_id, _inv, run_id = _run_capture(
        tmp_path, monkeypatch, _conversation(50107, 80, _post(body, b"multipart/form-data; boundary=XyZ"), OK))

    assert [f.filename for f in _uploads(run_id)] == ["numbers.bin"]
    with get_sync_session() as session:
        assert rebuilt_files(session, run_id) == []  # MalwareBazaar and VirusTotal

    asked = []
    monkeypatch.setattr(settings, "OTX_API_KEY", "k" * 40)
    monkeypatch.setattr(settings, "PCAP_THREAT_FEEDS_ENABLED", False)
    monkeypatch.setattr(detections, "_lookup_otx", lambda value, key: asked.append(value) or None)
    pcap_analysis_extract_iocs(evidence_id, run_id=run_id)
    detections.pcap_analysis_enrich_iocs({"evidence_id": evidence_id, "run_id": run_id}, run_id=run_id)
    assert hashlib.sha256(secret).hexdigest() not in asked


@pytest.mark.asyncio
async def test_http_view_lists_uploaded_files_beside_the_real_response(tmp_path, monkeypatch):
    body = _form(b"XyZ", (b'name="f"; filename="payroll.xlsx"', b"PK\x03\x04 numbers"))
    _ev, inv_id, run_id = _run_capture(
        tmp_path, monkeypatch, _conversation(50108, 80, _post(body, b"multipart/form-data; boundary=XyZ"), OK))

    async with _client(**_read_auth(monkeypatch)) as client:
        url = f"/api/v1/investigations/{inv_id}/analysis/{run_id}/http"
        found = (await client.get(url, params={"view": "files", "q": "payroll"})).json()

    assert found["total"] == 1
    exchange = found["items"][0]
    assert exchange["status"] == 201 and exchange["response"]["artifact_type"] == "http_response"
    assert [u["filename"] for u in exchange["uploads"]] == ["payroll.xlsx"]


def _hello(name: str) -> bytes:
    """A TLS ClientHello that names its server."""
    host = name.encode()
    sni = struct.pack("!HBH", len(host) + 3, 0, len(host)) + host
    extensions = struct.pack("!HH", 0, len(sni)) + sni
    hello = (b"\x03\x03" + bytes(32) + b"\x00" + struct.pack("!HH", 2, 0x1301) + b"\x01\x00"
             + struct.pack("!H", len(extensions)) + extensions)
    handshake = b"\x01" + len(hello).to_bytes(3, "big") + hello
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def _sample(investigation_id: int, at: datetime, *sockets: dict, clock_offset: float = 0.0) -> None:
    """One telemetry reading of the host's open connections, stamped on the server's clock."""
    with get_sync_session() as session:
        node = session.get(MonitoredNode, session.get(AgentInvestigation, investigation_id).node_id)
        node.clock_offset_seconds = clock_offset
        session.add(MetricSnapshot(node_id=node.id, category="connections", collected_at=at,
                                   data={"data": {"sockets": list(sockets)}}))
        session.commit()


def _socket(local, local_port, remote, remote_port, process, pid) -> dict:
    return {"local_address": local, "local_port": local_port, "remote_address": remote, "remote_port": remote_port,
            "type": "tcp", "state": "ESTABLISHED", "process": process, "pid": pid}


@pytest.mark.asyncio
async def test_connections_name_the_program_and_the_server(tmp_path, monkeypatch):
    _ev, inv_id, run_id = _run_capture(
        tmp_path, monkeypatch,
        _conversation(50200, 443, _hello("api.example.test"), b""),
        _conversation(50201, 8080, b"GET / HTTP/1.1\r\nHost: files.example.test:8080\r\n\r\n", OK),
    )
    offset = 34_000.0  # the host's clock runs this far ahead of the server's
    seen = CAPTURED_AT - timedelta(seconds=offset)
    _sample(inv_id, seen,
            _socket(CLIENT, 50200, SERVER, 443, "node", 42),         # the host opened it
            _socket(SERVER, 8080, CLIENT, 50201, "nginx", 7),        # the host accepted it
            clock_offset=offset)
    _sample(inv_id, seen + timedelta(hours=3),                       # the same ports, hours later
            _socket(CLIENT, 50200, SERVER, 443, "imposter", 99), clock_offset=offset)

    async with _client(**_read_auth(monkeypatch)) as client:
        url = f"/api/v1/investigations/{inv_id}/analysis/{run_id}/connections"
        rows = {row["server_port"]: row for row in (await client.get(url)).json()["items"]}

    assert rows[443]["server_names"] == ["api.example.test"]
    assert rows[443]["client_programs"] == [{"name": "node", "pid": 42}]
    assert rows[443]["server_programs"] == []
    assert rows[8080]["server_names"] == ["files.example.test"]
    assert rows[8080]["client_programs"] == []
    assert rows[8080]["server_programs"] == [{"name": "nginx", "pid": 7}]


@pytest.mark.asyncio
async def test_a_connection_nothing_is_known_about_has_empty_names(tmp_path, monkeypatch):
    _ev, inv_id, run_id = _run_capture(tmp_path, monkeypatch, _conversation(50202, 9999, b"raw bytes", b""))

    async with _client(**_read_auth(monkeypatch)) as client:
        url = f"/api/v1/investigations/{inv_id}/analysis/{run_id}/connections"
        row = (await client.get(url)).json()["items"][0]

    assert (row["server_names"], row["client_programs"], row["server_programs"]) == ([], [], [])


@pytest.mark.asyncio
async def test_a_busy_host_does_not_break_the_connections_list(tmp_path, monkeypatch):
    """A database query takes 32,767 values at most; a busy host's samples hold more ports than that."""
    _ev, inv_id, run_id = _run_capture(tmp_path, monkeypatch, _conversation(50203, 443, _hello("busy.example.test"), b""))
    others = [_socket(CLIENT, port, SERVER, 9000, "worker", 1) for port in range(1024, 21024)]
    _sample(inv_id, CAPTURED_AT, *others, _socket(CLIENT, 50203, SERVER, 443, "node", 42))

    async with _client(**_read_auth(monkeypatch)) as client:
        response = await client.get(f"/api/v1/investigations/{inv_id}/analysis/{run_id}/connections")

    assert response.status_code == 200
    assert response.json()["items"][0]["client_programs"] == [{"name": "node", "pid": 42}]


def _hashes_sent_out(evidence_id, run_id, monkeypatch) -> set[str]:
    """Every file hash this run would hand to an outside lookup service."""
    asked = []
    monkeypatch.setattr(settings, "OTX_API_KEY", "k" * 40)
    monkeypatch.setattr(settings, "PCAP_THREAT_FEEDS_ENABLED", False)
    monkeypatch.setattr(detections, "_lookup_otx", lambda value, key: asked.append(value) or None)
    pcap_analysis_extract_iocs(evidence_id, run_id=run_id)
    detections.pcap_analysis_enrich_iocs({"evidence_id": evidence_id, "run_id": run_id}, run_id=run_id)
    with get_sync_session() as session:
        return set(asked) | {row.sha256 for row in rebuilt_files(session, run_id)}


@pytest.mark.parametrize("method,path,content_type", [
    (b"POST", b"/records/42", b"application/x-www-form-urlencoded"),  # what `curl --data-binary @file` sends
    (b"PATCH", b"/records/42", b"text/csv"),
    (b"PUT", b"/records/42", b"text/csv"),
])
def test_no_request_body_hash_is_sent_out_even_when_it_is_not_listed_as_a_file(
        tmp_path, monkeypatch, method, path, content_type):
    private = b"name,salary\nAsha,90000\n"
    evidence_id, _inv, run_id = _run_capture(
        tmp_path, monkeypatch, _conversation(50300, 80, _post(private, content_type, path, method), OK))

    assert hashlib.sha256(private).hexdigest() not in _hashes_sent_out(evidence_id, run_id, monkeypatch)


def test_an_uploaded_file_that_is_also_downloaded_is_still_not_sent_out(tmp_path, monkeypatch):
    tool = b"\x7fELF private build"
    download = (b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\n\r\n%s"
                % (len(tool), tool))
    evidence_id, _inv, run_id = _run_capture(
        tmp_path, monkeypatch,
        _conversation(50301, 80, _post(tool, b"application/octet-stream", b"/f/tool.bin", b"PUT"), OK),
        _conversation(50302, 80, b"GET /f/tool.bin HTTP/1.1\r\nHost: drop.example.test\r\n\r\n", download),
    )

    assert hashlib.sha256(tool).hexdigest() not in _hashes_sent_out(evidence_id, run_id, monkeypatch)


@pytest.mark.parametrize("request_bytes", [
    _post(b"x", b"multipart/form-data; boundary*=a; boundary*0=b"),
    b"POST /u HTTP/1.1\r\nHost: h.test\r\nContent-Disposition: attachment; filename*=a; filename*0=b\r\n"
    b"Content-Length: 1\r\n\r\nx",
    _post(_form(b"XyZ", (b'name="f"; filename*=a; filename*0=b', b"x")), b"multipart/form-data; boundary=XyZ"),
    b"GET / HTTP/1.1\r\nHost: [\r\n\r\n",
    b"GET / HTTP/1.1\r\nHost: [abc\r\n\r\n",
])
@pytest.mark.asyncio
async def test_a_hostile_header_fails_neither_the_analysis_nor_the_connections_list(tmp_path, monkeypatch, request_bytes):
    evidence_id, inv_id, run_id = _run_capture(tmp_path, monkeypatch, _conversation(50303, 80, request_bytes, OK))
    for stage in (pcap_analysis_extract_iocs, pcap_analysis_match_cve, pcap_analysis_score_severity):
        stage(evidence_id, run_id=run_id)

    async with _client(**_read_auth(monkeypatch)) as client:
        response = await client.get(f"/api/v1/investigations/{inv_id}/analysis/{run_id}/connections")

    assert response.status_code == 200


def test_an_oversized_form_part_header_is_skipped_quickly(tmp_path, monkeypatch):
    bloated = b"--XyZ\r\n" + b"a:\r\n" * 400_000 + b"\r\nz\r\n"  # half a minute or more, read line by line
    body = bloated + _form(b"XyZ", (b'name="f"; filename="kept.bin"', b"x"))
    request = _post(body, b"multipart/form-data; boundary=XyZ")
    segments = [build_custom_tcp_packet(CLIENT, SERVER, 50304, 80, 101 + at, 901, 0x18, request[at:at + 60_000])
                for at in range(0, len(request), 60_000)]
    started = time.monotonic()
    _ev, _inv, run_id = _run_capture(tmp_path, monkeypatch, _conversation(50304, 80, b"", OK), segments)

    assert [f.filename for f in _uploads(run_id)] == ["kept.bin"]
    assert time.monotonic() - started < 8


@pytest.mark.asyncio
async def test_a_udp_connection_is_not_given_a_tcp_socket_s_program(tmp_path, monkeypatch):
    query = build_custom_udp_packet(CLIENT, SERVER, 50305, 443, b"not tcp")
    _ev, inv_id, run_id = _run_capture(tmp_path, monkeypatch, [query])
    _sample(inv_id, CAPTURED_AT, _socket(CLIENT, 50305, SERVER, 443, "other-program", 5))

    async with _client(**_read_auth(monkeypatch)) as client:
        row = (await client.get(f"/api/v1/investigations/{inv_id}/analysis/{run_id}/connections")).json()["items"][0]

    assert row["protocol"] == "udp" and row["client_programs"] == []
