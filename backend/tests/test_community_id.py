"""Community ID v1 (the flow hash Zeek, Suricata, Arkime and Wireshark share), so a flow here can be found in those tools."""
import pytest

from workers.pcap.community_id import community_id

# Published in the Community ID specification (corelight/community-id-spec).
TCP = ("128.232.110.120", 34855, "66.35.250.204", 80, "tcp")
UDP = ("192.168.1.52", 54585, "8.8.8.8", 53, "udp")


def test_matches_the_published_vectors():
    assert community_id(*TCP) == "1:LQU9qZlK+B5F3KDmev6m5PMibrg="
    assert community_id(*UDP) == "1:d/FP5EW3wiY1vCndhwleRRKHowQ="


def test_both_directions_give_the_same_id():
    a, b = TCP[:2], TCP[2:4]
    assert community_id(*a, *b, "tcp") == community_id(*b, *a, "tcp")


def test_equal_addresses_are_ordered_by_port_and_ipv6_works():
    assert community_id("::1", 5000, "::1", 80, "tcp") == community_id("::1", 80, "::1", 5000, "tcp")
    assert community_id("2001:db8::1", 1, "2001:db8::2", 2, "udp").startswith("1:")


@pytest.mark.parametrize("args", [("10.0.0.1", None, "10.0.0.2", None, "icmp"), ("10.0.0.1", 1, "10.0.0.2", 2, "gre"),
                                  ("not-an-ip", 1, "10.0.0.2", 2, "tcp"), ("10.0.0.1", 1, "::2", 2, "tcp")])
def test_flows_without_a_single_standard_id_get_none(args):
    assert community_id(*args) is None  # ICMP flows here merge every type and code between two hosts


def test_a_parsed_capture_stores_the_id_on_its_flow(tmp_path, monkeypatch):
    from sqlalchemy import select
    from core.database import get_sync_session
    from models.pcap_analysis import PcapFlows
    from tests.test_pcap_forensics import _seed_run
    from tests.test_pcap_pipeline import build_custom_udp_packet, make_custom_pcap
    from workers.pcap_pipeline import pcap_analysis_parse_capture

    packet = build_custom_udp_packet("192.168.5.10", "192.168.5.1", 40000, 9999, b"hello")
    evidence_id, _inv, run_id = _seed_run(tmp_path, monkeypatch, make_custom_pcap([packet]))
    pcap_analysis_parse_capture(evidence_id, run_id=run_id)
    with get_sync_session() as session:
        flow = session.execute(select(PcapFlows).where(PcapFlows.run_id == run_id)).scalar_one()
        assert flow.community_id == community_id("192.168.5.10", 40000, "192.168.5.1", 9999, "udp")
