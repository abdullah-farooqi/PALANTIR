"""Packets the native decoder cannot read are counted by kind, so "not decoded" explains itself."""

import struct
from pathlib import Path

import pytest

from workers.pcap.capture import iter_capture_packets
from tests.test_pcap_pipeline import build_custom_tcp_packet, make_custom_pcap

ETH = b"\x02\x00\x00\x00\x00\x01\x02\x00\x00\x00\x00\x02"


def _ethernet(eth_type: int, payload: bytes) -> bytes:
    return ETH + struct.pack("!H", eth_type) + payload


def _ipv4(proto: int, payload: bytes = b"\0" * 8) -> bytes:
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0, 64, proto, 0,
                         bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2]))
    return header + payload


FRAMES = {
    "arp": _ethernet(0x0806, b"\0" * 28),
    "gre": _ethernet(0x0800, _ipv4(47)),
    "ipip": _ethernet(0x0800, _ipv4(4)),
    "ipsec": _ethernet(0x0800, _ipv4(50)),
    "sctp": _ethernet(0x0800, _ipv4(132)),
    "mpls": _ethernet(0x8847, b"\0" * 8),
    "pppoe": _ethernet(0x8864, b"\0" * 8),
    "l2_control": ETH + struct.pack("!H", 38) + b"\x42\x42\x03" + b"\0" * 35,  # spanning tree: 802.3 length, LLC
    "other": _ethernet(0x1234, b"\0" * 8),
}


def _count(tmp_path: Path, frames: list[bytes]) -> dict[str, int]:
    path = tmp_path / "skipped.pcap"
    path.write_bytes(make_custom_pcap(frames))
    stats: dict[str, int] = {}
    list(iter_capture_packets(path, stats))
    return stats


def test_each_kind_of_undecodable_packet_is_counted_under_its_own_name(tmp_path):
    names = list(FRAMES)
    stats = _count(tmp_path, [FRAMES[name] for name in names])

    assert stats["not_decoded"] == len(names)
    assert {name: stats.get(f"skipped_{name}") for name in names} == {name: 1 for name in names}


def test_decodable_packets_are_not_counted_as_skipped(tmp_path):
    tcp = build_custom_tcp_packet("10.0.0.1", "10.0.0.2", 40000, 80, seq=1, ack=0, flags=0x02, win=1000)
    stats = _count(tmp_path, [tcp, FRAMES["arp"]])

    assert stats == {"not_decoded": 1, "skipped_arp": 1}


@pytest.mark.parametrize("blob", [b"", b"\x00", b"\xff" * 13, b"\xff" * 14 + b"\x08\x00"])
def test_truncated_frames_are_still_counted_and_never_raise(tmp_path, blob):
    stats = _count(tmp_path, [blob])

    assert stats["not_decoded"] == 1 and stats.get("skipped_other", 0) == 1
