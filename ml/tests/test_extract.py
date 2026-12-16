"""The production parser must work offline, without a database, and give the flows the live analysis gives."""

import subprocess
import sys

import ml  # noqa: F401  (puts backend/ on the path)
from ml.intake.verify import REPO
from tests.test_pcap_pipeline import build_custom_tcp_packet, build_custom_udp_packet, make_custom_pcap
from workers.pcap.extract import extract_capture, flow_columns


def test_a_capture_becomes_flows_sessions_and_dns_in_memory(tmp_path):
    client, server = "192.168.5.10", "203.0.113.7"
    capture = tmp_path / "c.pcap"
    capture.write_bytes(make_custom_pcap([
        build_custom_tcp_packet(client, server, 50500, 80, 100, 0, 0x02),
        build_custom_tcp_packet(server, client, 80, 50500, 900, 101, 0x12),
        build_custom_udp_packet(client, "192.168.5.1", 40000, 53, b"query"),
    ]))

    found = extract_capture(capture)

    assert found.packet_count == 3
    tcp = next(flow_columns(f) for f in found.flows.values() if f["protocol"] == "tcp")
    assert (tcp["src_ip"], tcp["dst_port"], tcp["bidirectional"]) == (client, 80, True)
    assert len(found.sessions) == 1
    assert [payload for _key, payload in found.udp_dns] == [b"query"]


def test_the_parser_loads_without_the_database():
    code = "import sys, ml, workers.pcap.extract; print('core.database' in sys.modules)"
    result = subprocess.run([sys.executable, "-c", code], cwd=REPO, capture_output=True, text=True, check=True)
    assert result.stdout.strip() == "False"
