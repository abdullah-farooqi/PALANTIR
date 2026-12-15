"""Community ID v1: the same flow hash Zeek, Suricata, Arkime and Wireshark print, so analysts can pivot between tools."""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import struct

_PROTOCOLS = {"tcp": 6, "udp": 17}  # shortcut: ICMP flows here merge all types and codes, so they have no single ID; add them if flows start keeping type/code


def community_id(src_ip: str, src_port: int | None, dst_ip: str, dst_port: int | None, protocol: str, seed: int = 0) -> str | None:
    number = _PROTOCOLS.get(protocol)
    if number is None or src_port is None or dst_port is None:
        return None
    try:
        left, right = ipaddress.ip_address(str(src_ip)), ipaddress.ip_address(str(dst_ip))
    except ValueError:
        return None
    if left.version != right.version:
        return None
    if (left.packed, src_port) > (right.packed, dst_port):
        left, right, src_port, dst_port = right, left, dst_port, src_port
    digest = hashlib.sha1(struct.pack("!H", seed) + left.packed + right.packed + struct.pack("!BBHH", number, 0, src_port, dst_port)).digest()
    return "1:" + base64.b64encode(digest).decode()
