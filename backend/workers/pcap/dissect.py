"""What tshark can read that the hand-written parser cannot: TLS server side, QUIC, JA4, SSH fingerprints and cleartext logins.

The packet pass in capture.py/flows.py stays the source of flows, sessions and HTTP. This
adds artifacts from one extra tshark pass. It runs on hostile traffic, so it is read from stdin
by an unprivileged user with an empty home directory (no plugins, no Lua) and a hard time limit.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import logging
import os
import re
import shutil
import subprocess
import tempfile
import threading
from pathlib import Path
from collections import OrderedDict
from typing import Any

from workers.pcap import certs, windows_auth
from workers.pcap.fields import MAX_NAME as _MAX_NAME, first as _first, text as _text

logger = logging.getLogger(__name__)

_FIELDS = (
    "frame.time_epoch", "ip.src", "ipv6.src", "ip.dst", "ipv6.dst",
    "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport", "quic.long.packet_type",
    "tls.handshake.type", "tls.handshake.version", "tls.handshake.ciphersuite",
    "tls.handshake.ja3s", "tls.handshake.ja3s_full", "tls.handshake.ja3", "tls.handshake.ja3_full",
    "tls.handshake.extensions_server_name",
    "x509ce.dNSName", "x509af.serialNumber", "tls.handshake.certificate",
    "tcp.stream", "tls.handshake.ja4", "tls.handshake.extensions_alpn_str",
    "ssh.protocol", "ssh.kex.hassh", "ssh.kex.hasshserver",
    "ftp.request.command", "ftp.request.arg", "smtp.req.command", "smtp.req.parameter", "smtp.auth.username", "smtp.auth.password",
    "pop.request.command", "pop.request.parameter", "imap.request", "imap.request.command", "telnet.data",
    "arp.opcode", "arp.src.hw_mac", "arp.src.proto_ipv4", "dhcp.option.dhcp", "dhcp.option.dhcp_server_id", "dhcp.ip.your",
    "ntlmssp.messagetype", "ntlmssp.auth.username", "ntlmssp.auth.domain", "ntlmssp.auth.hostname", "smb2.cmd", "smb2.flags.response",
    "smb2.nt_status", "smb2.msg_id", "smb2.tree", "kerberos.msg_type", "kerberos.CNameString", "kerberos.SNameString", "kerberos.ENCTYPE", "kerberos.error_code",
)
# Some of these fields carry passwords (PASS, AUTH, LOGIN). They are read only to learn that one was sent and are never stored.
_FILTER = ("tls.handshake.type==1 || tls.handshake.type==2 || tls.handshake.type==11 || ssh.protocol || ssh.kex.hassh || ssh.kex.hasshserver"
           " || ftp.request || smtp.req || smtp.auth.username || smtp.auth.password || pop.request || imap.request || telnet.data"
           " || arp || dhcp.option.dhcp"
           " || ntlmssp.messagetype == 3 || smb2.cmd == 1 || smb2.cmd == 3 || kerberos.msg_type")
_MAX_TABLE = 2000  # distinct ARP bindings, and DHCP servers, kept per run: a flood of spoofed addresses cannot grow memory
_MAC = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
_NO_MAC = {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}
_DHCP_KIND = {"2": "offers", "5": "acks", "6": "naks"}  # what a server sends; discovers and requests come from clients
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


def _rows(text: str) -> list[dict[str, str]]:
    return [dict(zip(_FIELDS, line.split("\t"))) for line in text.splitlines() if line]


def run_tshark(capture: Path, args: list[str], timeout: float, max_output: int) -> subprocess.CompletedProcess:
    """tshark over one capture on stdin, as an unprivileged user in an empty home. Raises RuntimeError when tshark is missing or fails with no output.

    At most max_output bytes of its output are ever held: past that, tshark is stopped and the rest is never read.
    """
    binary = shutil.which("tshark")
    if not binary:
        raise RuntimeError("tshark is not installed")
    drop = {"user": _NOBODY, "group": _NOBODY} if os.geteuid() == 0 else {}
    expired: list[bool] = []
    with tempfile.TemporaryDirectory(prefix="palantir_tshark_") as home, capture.open("rb") as stdin, \
            tempfile.TemporaryFile() as errors:
        os.chmod(home, 0o700 if not drop else 0o755)
        env = {"PATH": os.environ.get("PATH", ""), "HOME": home, "XDG_CONFIG_HOME": home, "TMPDIR": home}
        with subprocess.Popen([binary, "-n", "-r", "-", *args], stdin=stdin, stdout=subprocess.PIPE, stderr=errors,
                              env=env, cwd=home, **drop) as proc:
            timer = threading.Timer(timeout, lambda: (expired.append(True), proc.kill()))
            timer.start()
            try:
                out = proc.stdout.read(max_output)
                if len(out) >= max_output:
                    proc.kill()
                proc.wait()
            finally:
                timer.cancel()
        errors.seek(0)
        err = errors.read(64 * 1024)
    if expired:
        raise subprocess.TimeoutExpired(proc.args, timeout, output=out)
    if proc.returncode != 0 and not out:
        lines = err.decode("utf-8", "replace").strip().splitlines()
        raise RuntimeError(lines[-1][:300] if lines else f"tshark exited with status {proc.returncode}")
    return subprocess.CompletedProcess(proc.args, proc.returncode, out, err)


def dissect(capture: Path, timeout: float) -> list[dict[str, Any]]:
    """Artifacts as {type, proto, src, dst, sport, dport, metadata, size, protocol}. Raises on tshark failure."""
    done = run_tshark(capture, ["-Y", _FILTER, "-T", "fields", "-E", "aggregator=|", *(a for f in _FIELDS for a in ("-e", f))],
                      timeout, _MAX_OUTPUT_BYTES)
    return list(_artifacts(_rows(done.stdout.decode("utf-8", "replace"))))


_IMAP_LOGIN = re.compile(r'^\S+\s+LOGIN\s+("(?:[^"\\]|\\.)*"|\S+)\s+\S', re.IGNORECASE)


def _unquote(token: str) -> str:
    return re.sub(r"\\(.)", r"\1", token[1:-1]) if token.startswith('"') and token.endswith('"') and len(token) >= 2 else token


def _b64_text(value: str) -> bytes:
    try:
        return base64.b64decode(value.strip(), validate=True)
    except (binascii.Error, ValueError):
        return b""


def _login(where: dict[str, Any], protocol: str, username: str, mechanism: str, seen_at: str, password_sent: bool | None) -> dict[str, Any] | None:
    username = _text(username)
    if not username:
        return None
    return {**where, "type": "cleartext_login", "protocol": protocol, "size": 0,
            "metadata": {"protocol": protocol, "username": username, "mechanism": mechanism, "password_sent": password_sent,
                         "server": where["dst"], "port": where["dport"], "seen_at": seen_at}}


class _Logins:
    """Pairs the packets of one connection into logins (USER then PASS, a telnet prompt then typed text).

    Only the user name is kept. A password field is looked at for its existence and then dropped.
    """

    def __init__(self) -> None:
        self.user: dict[Any, str] = {}
        self.telnet: dict[Any, dict[str, Any]] = {}

    def feed(self, row: dict[str, str], where: dict[str, Any], seen_at: str, from_server: bool):
        stream = row["tcp.stream"] or (where["src"], where["dst"], where["sport"], where["dport"])
        ftp, arg = row["ftp.request.command"].upper(), row["ftp.request.arg"]
        pop, pop_arg = row["pop.request.command"].upper(), row["pop.request.parameter"]
        smtp, smtp_arg = row["smtp.req.command"].upper(), row["smtp.req.parameter"]
        for command, value, protocol in ((ftp, arg, "ftp"), (pop, pop_arg, "pop3")):
            if command == "USER":
                self.user[(stream, protocol)] = value
            elif command == "PASS" and (stream, protocol) in self.user:
                if not (protocol == "ftp" and self.user[(stream, protocol)].lower() in {"anonymous", "ftp"}):  # a public login holds no secret
                    yield _login(where, protocol, self.user.pop((stream, protocol)), "USER/PASS", seen_at, True)
        if smtp == "AUTH" and smtp_arg.upper().startswith("PLAIN ") and len(smtp_arg) < 1024:
            parts = _b64_text(smtp_arg[6:]).split(b"\0")
            name = parts[1] if len(parts) > 1 and parts[1] else parts[0]
            yield _login(where, "smtp", name.decode("utf-8", "replace"), "AUTH PLAIN", seen_at, len(parts) > 2)
        if row["smtp.auth.username"] and len(row["smtp.auth.username"]) < 1024:
            yield _login(where, "smtp", _b64_text(row["smtp.auth.username"]).decode("utf-8", "replace"), "AUTH LOGIN", seen_at,
                         bool(row["smtp.auth.password"]) or None)
        if row["imap.request.command"].upper() == "LOGIN":
            match = _IMAP_LOGIN.match(row["imap.request"][:2048])
            if match:  # the user name may be quoted, with spaces or escaped quotes; whatever follows it is the password
                yield _login(where, "imap", _unquote(match.group(1)), "LOGIN", seen_at, True)
        if row["telnet.data"]:
            yield from self._telnet(stream, row["telnet.data"], where, seen_at, from_server)

    def _telnet(self, stream: Any, data: str, where: dict[str, Any], seen_at: str, from_server: bool):
        state = self.telnet.setdefault(stream, {"stage": "idle", "typed": ""})
        text = data.replace("\\r\\n", "\n").replace("|", "").lower()
        if from_server:
            if text.rstrip().endswith(("login:", "username:", "user name:", "user:")) and state["stage"] == "idle":
                state.update(stage="user", typed="")
            elif "password:" in text and state["stage"] == "named":
                state["stage"] = "password"
            return
        if state["stage"] not in ("user", "password"):
            return
        for char in data.split("|"):
            if char in ("\\r", "\\n", "\\r\\n", "\\r\\0"):
                if state["stage"] == "user" and state["typed"]:
                    state.update(stage="named", name=state["typed"])
                elif state["stage"] == "password":
                    state["stage"] = "idle"
                    yield _login(where, "telnet", state.pop("name", ""), "login prompt", seen_at, True)
            elif state["stage"] == "user" and len(char) == 1 and len(state["typed"]) < _MAX_NAME:
                state["typed"] += char


class _Streams:
    """The server name each TCP stream asked for, so the certificate that comes back can be checked against it.

    The newest streams are kept: the certificate follows its hello within moments, so a flood of new streams can only push out old ones."""

    def __init__(self) -> None:
        self.names: OrderedDict[str, str] = OrderedDict()
        self.limit = _MAX_TABLE

    def remember(self, stream: str, name: str) -> None:
        if not (stream and name):
            return
        self.names[stream] = name
        self.names.move_to_end(stream)
        if len(self.names) > self.limit:
            self.names.popitem(last=False)

    def lookup(self, stream: str) -> str:
        return self.names.get(stream, "")


class _Tables:
    """ARP senders and DHCP servers, one row each however many packets: a flood must not become a flood of artifacts."""

    def __init__(self) -> None:
        self.arp: dict[tuple[str, str], dict[str, Any]] = {}
        self.dhcp: dict[str, dict[str, Any]] = {}

    def feed(self, row: dict[str, str]) -> None:
        seen_at = row["frame.time_epoch"]
        if row["arp.opcode"]:
            ip, mac = ipaddress.ip_address(row["arp.src.proto_ipv4"]), row["arp.src.hw_mac"].lower()
            if ip.version != 4 or ip.is_unspecified or not _MAC.match(mac) or mac in _NO_MAC:  # a probe, or no real sender
                return
            entry = self.arp.get((str(ip), mac))
            if entry is None:
                if len(self.arp) >= _MAX_TABLE:
                    return
                entry = self.arp[(str(ip), mac)] = {"ip": str(ip), "mac": mac, "packets": 0, "requests": 0, "replies": 0, "first_seen": seen_at}
            entry["packets"] += 1
            entry["requests"] += row["arp.opcode"] == "1"
            entry["replies"] += row["arp.opcode"] == "2"
            entry["last_seen"] = seen_at
        kind = _DHCP_KIND.get(_first(row["dhcp.option.dhcp"]))
        if kind:
            source = row["ip.src"] or row["ipv6.src"]
            server = str(ipaddress.ip_address(_first(row["dhcp.option.dhcp_server_id"]) or source))
            entry = self.dhcp.get(server)
            if entry is None:
                if len(self.dhcp) >= _MAX_TABLE:
                    return
                entry = self.dhcp[server] = {"server_id": server, "source_ip": source, "offers": 0, "acks": 0, "naks": 0,
                                             "offered": [], "first_seen": seen_at}
            entry[kind] += 1
            offered = _first(row["dhcp.ip.your"])
            if offered and offered not in entry["offered"] and len(entry["offered"]) < 5:
                entry["offered"].append(_text(offered))
            entry["last_seen"] = seen_at

    def artifacts(self):
        for entry in self.arp.values():
            yield {"proto": "arp", "src": entry["ip"], "dst": entry["ip"], "sport": 0, "dport": 0, "type": "arp_binding",
                   "protocol": "arp", "size": 0, "metadata": dict(entry)}
        for entry in self.dhcp.values():
            yield {"proto": "udp", "src": entry["source_ip"] or entry["server_id"], "dst": "255.255.255.255", "sport": 67, "dport": 68,
                   "type": "dhcp_server", "protocol": "dhcp", "size": 0, "metadata": dict(entry)}


def _artifacts(rows: list[dict[str, str]]):
    logins, tables, windows, streams = _Logins(), _Tables(), windows_auth.WindowsAuth(), _Streams()
    for row in rows:
        try:
            tables.feed(row)
            windows.feed(row)
            if "1" in row["tls.handshake.type"].split("|"):
                streams.remember(row["tcp.stream"], _text(_first(row["tls.handshake.extensions_server_name"])).lower())
            yield from _row_artifacts(row, logins, streams)
        except (ValueError, KeyError, IndexError):  # one odd row never costs the rest
            continue
    yield from tables.artifacts()
    yield from windows.artifacts()


def _row_artifacts(row: dict[str, str], logins: _Logins, streams: _Streams):
    quic = bool(row["quic.long.packet_type"])
    udp = bool(row["udp.srcport"])
    where = {
        "proto": "udp" if udp else "tcp",
        "src": row["ip.src"] or row["ipv6.src"], "dst": row["ip.dst"] or row["ipv6.dst"],
        "sport": int(row["udp.srcport"] or row["tcp.srcport"] or 0),
        "dport": int(row["udp.dstport"] or row["tcp.dstport"] or 0),
    }
    if not where["src"] or not where["dst"]:
        return
    types = set(row["tls.handshake.type"].split("|"))
    seen_at = row["frame.time_epoch"]
    protocol = "quic" if quic else "tls"
    if "1" in types and row["tls.handshake.ja4"]:  # the client hello itself is read from the rebuilt stream (TCP) or below (QUIC)
        yield {**where, "type": "tls_ja4", "protocol": protocol, "size": 0,
               "metadata": {"ja4": _first(row["tls.handshake.ja4"]), "alpn": [a for a in row["tls.handshake.extensions_alpn_str"].split("|") if a][:16],
                            "sni": _first(row["tls.handshake.extensions_server_name"]), "transport": "quic" if quic else "tcp", "seen_at": seen_at}}
    # tshark only dissects these on their standard ports, so the side on the low port is the server.
    from_server = where["sport"] < 1024 <= where["dport"]
    for field in ("ssh.protocol", "ssh.kex.hassh", "ssh.kex.hasshserver"):
        if row[field]:
            meta = {"role": "server" if field == "ssh.kex.hasshserver" or (field != "ssh.kex.hassh" and from_server) else "client", "seen_at": seen_at}
            meta["banner" if field == "ssh.protocol" else "hassh"] = _text(_first(row[field]))
            yield {**where, "type": "ssh_hassh", "protocol": "ssh", "size": 0, "metadata": meta}
    for item in logins.feed(row, where, seen_at, from_server):
        if item:
            yield item
    if quic and "1" in types:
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
        # the serial and names tshark printed are the first certificate's, which is the leaf; the parsed fields below replace them when readable.
        meta = {"dns_names": names[:certs.MAX_NAMES], "serial": _first(row["x509af.serialNumber"]), "seen_at": seen_at,
                "server": where["src"], "sni": streams.lookup(row["tcp.stream"])}
        parsed = certs.parse_chain(row["tls.handshake.certificate"])
        if parsed:
            meta.update(parsed, dns_names=parsed["sans"])
        yield {**where, "type": "tls_certificate", "protocol": protocol, "size": 0, "metadata": meta}
