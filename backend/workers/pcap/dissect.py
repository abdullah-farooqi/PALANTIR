"""What tshark can read that the hand-written parser cannot: TLS server side, QUIC.

The packet pass in capture.py/flows.py stays the source of flows, sessions and HTTP. This
adds artifacts from one extra tshark pass. It runs on hostile traffic, so it is read from stdin
by an unprivileged user with an empty home directory (no plugins, no Lua) and a hard time limit.
"""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

_FIELDS = (
    "frame.time_epoch", "ip.src", "ipv6.src", "ip.dst", "ipv6.dst",
    "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport", "quic.long.packet_type",
    "tls.handshake.type", "tls.handshake.version", "tls.handshake.ciphersuite",
    "tls.handshake.ja3s", "tls.handshake.ja3s_full", "tls.handshake.ja3", "tls.handshake.ja3_full",
    "tls.handshake.extensions_server_name",
    "x509ce.dNSName", "x509af.serialNumber",
)
_FILTER = "tls.handshake.type==2 || tls.handshake.type==11 || (quic && tls.handshake.type==1)"
_MAX_OUTPUT_BYTES = 64 * 1024 * 1024
_NOBODY = 65534


def version() -> str | None:
    """The tshark version line, or None when tshark is not installed."""
    binary = shutil.which("tshark")
    if not binary:
        return None
    try:
        out = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    return out.splitlines()[0].strip() if out else None


def _first(value: str) -> str:
    return value.split("|")[0] if value else ""


def _rows(text: str) -> list[dict[str, str]]:
    return [dict(zip(_FIELDS, line.split("\t"))) for line in text.splitlines() if line]


def dissect(capture: Path, timeout: float) -> list[dict[str, Any]]:
    """Artifacts as {type, proto, src, dst, sport, dport, metadata, size, protocol}. Raises on tshark failure."""
    binary = shutil.which("tshark")
    if not binary:
        raise RuntimeError("tshark is not installed")
    command = [binary, "-n", "-r", "-", "-Y", _FILTER, "-T", "fields", "-E", "aggregator=|", *(a for f in _FIELDS for a in ("-e", f))]
    drop = {"user": _NOBODY, "group": _NOBODY} if os.geteuid() == 0 else {}
    with tempfile.TemporaryDirectory(prefix="palantir_tshark_") as home, capture.open("rb") as stdin:
        os.chmod(home, 0o700 if not drop else 0o755)
        env = {"PATH": os.environ.get("PATH", ""), "HOME": home, "XDG_CONFIG_HOME": home, "TMPDIR": home}
        done = subprocess.run(command, stdin=stdin, capture_output=True, timeout=timeout, env=env, cwd=home, **drop)
    if done.returncode != 0 and not done.stdout:
        lines = done.stderr.decode("utf-8", "replace").strip().splitlines()
        raise RuntimeError(lines[-1][:300] if lines else f"tshark exited with status {done.returncode}")
    return list(_artifacts(_rows(done.stdout[:_MAX_OUTPUT_BYTES].decode("utf-8", "replace"))))


def _artifacts(rows: list[dict[str, str]]):
    for row in rows:
        quic = bool(row["quic.long.packet_type"])
        udp = bool(row["udp.srcport"])
        where = {
            "proto": "udp" if udp else "tcp",
            "src": row["ip.src"] or row["ipv6.src"], "dst": row["ip.dst"] or row["ipv6.dst"],
            "sport": int(row["udp.srcport"] or row["tcp.srcport"] or 0),
            "dport": int(row["udp.dstport"] or row["tcp.dstport"] or 0),
        }
        if not where["src"] or not where["dst"]:
            continue
        types = set(row["tls.handshake.type"].split("|"))
        seen_at = row["frame.time_epoch"]
        protocol = "quic" if quic else "tls"
        if "1" in types and quic:  # TCP ClientHellos are already read from the rebuilt stream
            sni, ja3 = _first(row["tls.handshake.extensions_server_name"]), _first(row["tls.handshake.ja3"])
            yield {**where, "type": "tls_client_hello", "protocol": protocol, "size": 0,
                   "metadata": {"sni": sni, "ja3_hash": ja3, "ja3_string": _first(row["tls.handshake.ja3_full"]),
                                "seen_at": seen_at, "transport": "quic"}}
            if ja3:
                yield {**where, "type": "tls_ja3", "protocol": protocol, "size": len(ja3),
                       "metadata": {"ja3_hash": ja3, "ja3_string": _first(row["tls.handshake.ja3_full"]), "transport": "quic"}}
        if "2" in types:
            ja3s = _first(row["tls.handshake.ja3s"])
            yield {**where, "type": "tls_server_hello", "protocol": protocol, "size": 0,
                   "metadata": {"tls_version": _first(row["tls.handshake.version"]),
                                "cipher_suite": _first(row["tls.handshake.ciphersuite"]),
                                "ja3s_hash": ja3s, "seen_at": seen_at}}
            if ja3s:
                yield {**where, "type": "tls_ja3s", "protocol": protocol, "size": len(ja3s),
                       "metadata": {"ja3s_hash": ja3s, "ja3s_string": _first(row["tls.handshake.ja3s_full"])}}
        if "11" in types:
            names = [n for n in row["x509ce.dNSName"].split("|") if n]
            # shortcut: the first serial in the chain is the server's own certificate; no issuer, subject or dates.
            yield {**where, "type": "tls_certificate", "protocol": protocol, "size": 0,
                   "metadata": {"dns_names": names[:50], "serial": _first(row["x509af.serialNumber"]), "seen_at": seen_at}}
