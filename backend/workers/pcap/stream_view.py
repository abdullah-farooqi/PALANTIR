"""One TCP connection read back out of a stored capture: what each side sent, in capture order.

Shown for an analyst to read, never executed or rendered as markup. The address and ports are checked before they reach
tshark's display filter, tshark runs in the same sandbox as the dissector, and the amount returned is capped.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
from pathlib import Path
from typing import Any

from workers.pcap.dissect import run_tshark

DEFAULT_MAX_BYTES = 64 * 1024
_MAX_OUTPUT_BYTES = 16 * 1024 * 1024
_FIELDS = ("frame.time_epoch", "ip.src", "ipv6.src", "tcp.srcport", "tcp.analysis.retransmission", "tcp.payload")


def _endpoint(value: tuple[str, int]) -> tuple[str, int]:
    address, port = value
    if not isinstance(port, int) or not 0 < port < 65536:
        raise ValueError("port out of range")
    return str(ipaddress.ip_address(address)), port


def follow(capture: Path, client: tuple[str, int], server: tuple[str, int], *, max_bytes: int = DEFAULT_MAX_BYTES, timeout: float = 30.0) -> dict[str, Any]:
    """Segments {direction, size, started_at, data_b64} for one connection. Retransmitted copies are skipped; the cut at max_bytes is reported."""
    (client_ip, client_port), (server_ip, server_port) = _endpoint(client), _endpoint(server)
    family = "ipv6" if ":" in client_ip else "ip"
    display = f"{family}.addr == {client_ip} && {family}.addr == {server_ip} && tcp.port == {client_port} && tcp.port == {server_port} && tcp.len > 0"
    done = run_tshark(capture, ["-Y", display, "-T", "fields", *(a for f in _FIELDS for a in ("-e", f))], timeout)

    segments: list[dict[str, Any]] = []
    total = shown = retransmitted = 0
    for line in done.stdout[:_MAX_OUTPUT_BYTES].decode("utf-8", "replace").splitlines():
        seen_at, v4, v6, sport, retransmission, payload = (line.split("\t") + [""] * len(_FIELDS))[:len(_FIELDS)]
        if retransmission:
            retransmitted += 1
            continue
        try:
            data = binascii.unhexlify(payload.replace(":", ""))
        except (binascii.Error, ValueError):
            continue
        total += len(data)
        keep = data[:max(0, max_bytes - shown)]
        shown += len(keep)
        if not keep:
            continue
        direction = "client" if (v4 or v6) == client_ip and sport == str(client_port) else "server"
        if segments and segments[-1]["direction"] == direction:
            segments[-1]["_data"] += keep
        else:
            segments.append({"direction": direction, "started_at": float(seen_at) if seen_at else None, "_data": keep})
    for segment in segments:
        data = segment.pop("_data")
        segment["size"], segment["data_b64"] = len(data), base64.b64encode(data).decode("ascii")
    return {"segments": segments, "total_bytes": total, "shown_bytes": shown, "truncated": shown < total, "retransmissions_skipped": retransmitted}
