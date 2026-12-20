"""tshark's TLS and QUIC fields become artifacts; the field list and separator match tshark's real output."""

from workers.pcap import dissect

BLANK = dict.fromkeys(dissect._FIELDS, "")


def row(**fields):
    return {**BLANK, "ipv6.src": "2606:4700::1", "ipv6.dst": "fd00::5", "tcp.srcport": "443", "tcp.dstport": "33004", **fields}


def test_a_server_flight_gives_server_hello_ja3s_and_certificate():
    items = list(dissect._artifacts([row(**{
        "tls.handshake.type": "2|11|14", "tls.handshake.ciphersuite": "0xcca9", "tls.handshake.ja3s": "ab" * 16,
        "tls.handshake.ja3s_full": "771,52393,0-23", "x509ce.dNSName": "example.com|*.example.com",
        "x509af.serialNumber": "7728",
    })]))

    assert [i["type"] for i in items] == ["tls_server_hello", "tls_ja3s", "tls_certificate"]
    assert items[1]["metadata"]["ja3s_string"] == "771,52393,0-23"  # commas inside a value survive
    assert items[2]["metadata"]["dns_names"] == ["example.com", "*.example.com"]
    assert items[0]["dport"] == 33004 and items[0]["proto"] == "tcp"


def test_only_quic_client_hellos_are_taken_from_tshark_because_tcp_ones_are_read_from_the_stream():
    quic = row(**{"udp.srcport": "45295", "udp.dstport": "443", "tcp.srcport": "", "tcp.dstport": "", "quic.long.packet_type": "0",
                  "tls.handshake.type": "1", "tls.handshake.extensions_server_name": "cloudflare-quic.com",
                  "tls.handshake.ja3": "cd" * 16, "tls.handshake.ja3_full": "771,4866,0"})
    tcp = row(**{"tls.handshake.type": "1", "tls.handshake.extensions_server_name": "example.com"})

    items = list(dissect._artifacts([quic, tcp]))

    assert [(i["type"], i["protocol"], i["proto"]) for i in items] == [("tls_client_hello", "quic", "udp"), ("tls_ja3", "quic", "udp")]
    assert items[0]["metadata"]["sni"] == "cloudflare-quic.com"


def test_rows_without_addresses_are_skipped():
    assert list(dissect._artifacts([row(**{"ipv6.src": "", "tls.handshake.type": "2"})])) == []


# ── Phase 2a: cleartext logins, SSH fingerprints, JA4 ───────────────────────────────────────────────

import base64
import json


def tcp_row(stream, server_port, *, from_server=False, **fields):
    ports = {"tcp.srcport": str(server_port), "tcp.dstport": "40000"} if from_server else {"tcp.srcport": "40000", "tcp.dstport": str(server_port)}
    src, dst = ("10.9.0.9", "10.9.0.5") if from_server else ("10.9.0.5", "10.9.0.9")
    return {**BLANK, "ip.src": src, "ip.dst": dst, "tcp.stream": str(stream), "frame.time_epoch": "1700000000.5", **ports, **fields}


def logins(rows):
    return [i for i in dissect._artifacts(rows) if i["type"] == "cleartext_login"]


def test_an_ftp_login_is_recorded_with_the_user_and_never_the_password():
    rows = [tcp_row(1, 21, **{"ftp.request.command": "USER", "ftp.request.arg": "alice"}),
            tcp_row(1, 21, **{"ftp.request.command": "PASS", "ftp.request.arg": "s3cret!"})]

    (found,) = logins(rows)

    assert found["metadata"]["protocol"] == "ftp" and found["metadata"]["username"] == "alice"
    assert found["dst"] == "10.9.0.9" and found["dport"] == 21 and found["metadata"]["password_sent"] is True
    assert "s3cret" not in json.dumps(list(dissect._artifacts(rows)))


def test_a_pass_with_no_user_and_a_user_without_a_pass_are_not_logins():
    assert logins([tcp_row(1, 21, **{"ftp.request.command": "PASS", "ftp.request.arg": "x"})]) == []
    assert logins([tcp_row(2, 21, **{"ftp.request.command": "USER", "ftp.request.arg": "bob"})]) == []


def test_two_ftp_sessions_never_borrow_each_others_user():
    rows = [tcp_row(1, 21, **{"ftp.request.command": "USER", "ftp.request.arg": "alice"}),
            tcp_row(2, 21, **{"ftp.request.command": "PASS", "ftp.request.arg": "x"})]
    assert logins(rows) == []


def test_smtp_auth_login_and_auth_plain_give_the_user_without_the_password():
    plain = base64.b64encode(b"\0bob\0hunter2").decode()
    rows = [tcp_row(3, 25, **{"smtp.req.command": "AUTH", "smtp.req.parameter": "LOGIN"}),
            tcp_row(3, 25, **{"smtp.auth.username": base64.b64encode(b"carol@example.com").decode()}),
            tcp_row(3, 25, **{"smtp.auth.password": base64.b64encode(b"topsecret").decode()}),
            tcp_row(4, 587, **{"smtp.req.command": "AUTH", "smtp.req.parameter": f"PLAIN {plain}"})]

    found = logins(rows)

    assert [(i["metadata"]["protocol"], i["metadata"]["username"]) for i in found] == [("smtp", "carol@example.com"), ("smtp", "bob")]
    dump = json.dumps(list(dissect._artifacts(rows)))
    assert "topsecret" not in dump and "hunter2" not in dump and plain not in dump


def test_pop3_and_imap_logins_are_recorded_without_the_password():
    rows = [tcp_row(5, 110, **{"pop.request.command": "USER", "pop.request.parameter": "carol"}),
            tcp_row(5, 110, **{"pop.request.command": "PASS", "pop.request.parameter": "letmein"}),
            tcp_row(6, 143, **{"imap.request": "a001 LOGIN dave p4ssw0rd", "imap.request.command": "LOGIN"}),
            tcp_row(7, 993, **{"imap.request": "a1 NOOP", "imap.request.command": "NOOP"})]

    found = logins(rows)

    assert [(i["metadata"]["protocol"], i["metadata"]["username"]) for i in found] == [("pop3", "carol"), ("imap", "dave")]
    assert "letmein" not in json.dumps(list(dissect._artifacts(rows))) and "p4ssw0rd" not in json.dumps(list(dissect._artifacts(rows)))


def test_an_imap_user_name_in_quotes_keeps_its_spaces_and_escapes():
    rows = [tcp_row(6, 143, **{"imap.request": 'a1 LOGIN "quoted user" p4ss', "imap.request.command": "LOGIN"}),
            tcp_row(7, 143, **{"imap.request": 'a2 LOGIN "say \\"hi\\"" p4ss', "imap.request.command": "LOGIN"}),
            tcp_row(8, 143, **{"imap.request": "a3 LOGIN onlyuser", "imap.request.command": "LOGIN"})]

    assert [i["metadata"]["username"] for i in logins(rows)] == ["quoted user", 'say "hi"']


def test_a_telnet_login_is_read_from_the_prompts_and_the_typed_characters():
    def server(text):
        return tcp_row(8, 23, from_server=True, **{"telnet.data": text})

    def typed(*chars):
        return [tcp_row(8, 23, **{"telnet.data": c}) for c in chars]

    rows = [server("\\r\\n|login: "), *typed("e", "v", "e", "\\r"), server("Password: "), *typed("h", "u", "n", "\\r"), server("\\r\\n|Welcome\\r\\n|$ ")]

    (found,) = logins(rows)

    assert found["metadata"]["protocol"] == "telnet" and found["metadata"]["username"] == "eve" and found["metadata"]["password_sent"] is True
    assert "hun" not in json.dumps(list(dissect._artifacts(rows)))


def test_telnet_without_a_login_prompt_records_nothing():
    rows = [tcp_row(9, 23, **{"telnet.data": "l"}), tcp_row(9, 23, **{"telnet.data": "s"}), tcp_row(9, 23, **{"telnet.data": "\\r"})]
    assert logins(rows) == []


def test_ssh_banners_and_hassh_fingerprints_are_recorded_per_direction():
    rows = [tcp_row(10, 22, **{"ssh.protocol": "SSH-2.0-OpenSSH_9.2p1 Debian-2"}),
            tcp_row(10, 22, from_server=True, **{"ssh.protocol": "SSH-2.0-OpenSSH_8.4"}),
            tcp_row(10, 22, **{"ssh.kex.hassh": "a" * 32}),
            tcp_row(10, 22, from_server=True, **{"ssh.kex.hasshserver": "b" * 32})]

    found = [i for i in dissect._artifacts(rows) if i["type"] == "ssh_hassh"]

    assert [(i["metadata"]["role"], i["metadata"].get("banner"), i["metadata"].get("hassh")) for i in found] == [
        ("client", "SSH-2.0-OpenSSH_9.2p1 Debian-2", None), ("server", "SSH-2.0-OpenSSH_8.4", None),
        ("client", None, "a" * 32), ("server", None, "b" * 32)]


def test_tls_ja4_and_alpn_are_recorded_for_tcp_client_hellos_too_without_a_second_client_hello():
    tcp = tcp_row(11, 443, **{"tls.handshake.type": "1", "tls.handshake.ja4": "t13d1516h2_8daaf6152771_02713d6af862",
                              "tls.handshake.extensions_alpn_str": "h2|http/1.1", "tls.handshake.extensions_server_name": "example.com"})

    items = list(dissect._artifacts([tcp]))

    assert [i["type"] for i in items] == ["tls_ja4"]  # the client hello itself comes from the rebuilt stream
    assert items[0]["metadata"] == {"ja4": "t13d1516h2_8daaf6152771_02713d6af862", "alpn": ["h2", "http/1.1"], "sni": "example.com",
                                    "transport": "tcp", "seen_at": "1700000000.5"}


def test_hostile_rows_are_skipped_and_never_raise():
    rows = [tcp_row(1, 21, **{"tcp.dstport": "notaport", "ftp.request.command": "USER", "ftp.request.arg": "x"}),
            tcp_row("abc", 25, **{"smtp.auth.username": "!!!notbase64!!!"}),
            tcp_row(2, 25, **{"smtp.req.command": "AUTH", "smtp.req.parameter": "PLAIN " + "A" * 100_000}),
            tcp_row(3, 23, **{"telnet.data": "\\x"}),
            tcp_row(4, 21, **{"ftp.request.command": "USER", "ftp.request.arg": "u" * 100_000}), tcp_row(4, 21, **{"ftp.request.command": "PASS"})]

    items = list(dissect._artifacts(rows))

    assert all(len(str(i["metadata"].get("username", ""))) <= 128 for i in items)


# ── the real tshark, on a crafted capture: proves the field names above exist and mean what the code assumes ──

import shutil

import pytest

scapy = pytest.importorskip("scapy.all")


def _tcp_session(client_port, server_port, turns):
    from scapy.all import IP, TCP, Ether, Raw

    c, s, packets, cseq, sseq = "10.9.0.5", "10.9.0.9", [], 1000, 6000

    def make(src, dst, sp, dp, seq, ack, flags, data=b""):
        return Ether() / IP(src=src, dst=dst) / TCP(sport=sp, dport=dp, seq=seq, ack=ack, flags=flags) / Raw(data)

    packets += [make(c, s, client_port, server_port, cseq, 0, "S"), make(s, c, server_port, client_port, sseq, cseq + 1, "SA"),
                make(c, s, client_port, server_port, cseq + 1, sseq + 1, "A")]
    cseq, sseq = cseq + 1, sseq + 1
    for who, data in turns:
        if who == "c":
            packets.append(make(c, s, client_port, server_port, cseq, sseq, "PA", data)); cseq += len(data)
        else:
            packets.append(make(s, c, server_port, client_port, sseq, cseq, "PA", data)); sseq += len(data)
    return packets


@pytest.mark.skipif(not shutil.which("tshark"), reason="tshark is not installed")
def test_real_tshark_finds_the_logins_banners_and_no_password_reaches_the_artifacts(tmp_path):
    from scapy.all import wrpcap

    plain = base64.b64encode(b"\0bob\0hunter2")
    packets = (
        _tcp_session(40001, 21, [("s", b"220 FTP\r\n"), ("c", b"USER alice\r\n"), ("s", b"331 pw\r\n"), ("c", b"PASS s3cret!\r\n"), ("s", b"230 ok\r\n")])
        + _tcp_session(40002, 25, [("s", b"220 mail\r\n"), ("c", b"EHLO c\r\n"), ("s", b"250 AUTH PLAIN\r\n"), ("c", b"AUTH PLAIN " + plain + b"\r\n")])
        + _tcp_session(40003, 25, [("s", b"220 mail\r\n"), ("c", b"AUTH LOGIN\r\n"), ("s", b"334 VXNlcm5hbWU6\r\n"),
                                   ("c", base64.b64encode(b"carol@example.com") + b"\r\n"), ("s", b"334 UGFzc3dvcmQ6\r\n"),
                                   ("c", base64.b64encode(b"topsecret") + b"\r\n")])
        + _tcp_session(40004, 110, [("s", b"+OK\r\n"), ("c", b"USER dan\r\n"), ("s", b"+OK\r\n"), ("c", b"PASS letmein\r\n")])
        + _tcp_session(40005, 143, [("s", b"* OK\r\n"), ("c", b"a001 LOGIN erin p4ssw0rd\r\n")])
        + _tcp_session(40006, 23, [("s", b"\r\nlogin: "), ("c", b"f"), ("c", b"r"), ("c", b"o"), ("c", b"\r\x00"), ("s", b"Password: "),
                                   ("c", b"x"), ("c", b"y"), ("c", b"\r\x00")])
        + _tcp_session(40007, 22, [("c", b"SSH-2.0-OpenSSH_9.2p1 Debian-2\r\n"), ("s", b"SSH-2.0-OpenSSH_8.4\r\n")])
    )
    capture = tmp_path / "logins.pcap"
    wrpcap(str(capture), packets)

    items = dissect.dissect(capture, 60)

    found = sorted((i["metadata"]["protocol"], i["metadata"]["username"]) for i in items if i["type"] == "cleartext_login")
    assert found == [("ftp", "alice"), ("imap", "erin"), ("pop3", "dan"), ("smtp", "bob"), ("smtp", "carol@example.com"), ("telnet", "fro")]
    banners = sorted(i["metadata"]["banner"] for i in items if i["type"] == "ssh_hassh")
    assert banners == ["SSH-2.0-OpenSSH_8.4", "SSH-2.0-OpenSSH_9.2p1 Debian-2"]
    stored = json.dumps(items)
    for secret in ("s3cret", "hunter2", "topsecret", "letmein", "p4ssw0rd", plain.decode()):
        assert secret not in stored


# ── Phase 2b: ARP bindings and DHCP servers ─────────────────────────────────────────────────────────

def arp_row(opcode, ip, mac, at="1700000000.5"):
    return {**BLANK, "frame.time_epoch": at, "arp.opcode": str(opcode), "arp.src.proto_ipv4": ip, "arp.src.hw_mac": mac}


def dhcp_row(kind, server, src_ip=None, offered="10.0.0.50", at="1700000000.5"):
    return {**BLANK, "frame.time_epoch": at, "ip.src": src_ip or server, "ip.dst": "255.255.255.255", "udp.srcport": "67", "udp.dstport": "68",
            "dhcp.option.dhcp": str(kind), "dhcp.option.dhcp_server_id": server, "dhcp.ip.your": offered}


def of_type(rows, kind):
    return [i for i in dissect._artifacts(rows) if i["type"] == kind]


def test_arp_packets_become_one_binding_per_address_and_mac_with_counts():
    rows = [arp_row(2, "10.0.0.1", "aa:aa:aa:aa:aa:01", "100.0"), arp_row(1, "10.0.0.1", "aa:aa:aa:aa:aa:01", "105.0"),
            arp_row(2, "10.0.0.1", "aa:aa:aa:aa:aa:01", "110.0"), arp_row(2, "10.0.0.1", "bb:bb:bb:bb:bb:02", "111.0"),
            arp_row(1, "10.0.0.7", "cc:cc:cc:cc:cc:03")]

    found = {(i["metadata"]["ip"], i["metadata"]["mac"]): i["metadata"] for i in of_type(rows, "arp_binding")}

    assert set(found) == {("10.0.0.1", "aa:aa:aa:aa:aa:01"), ("10.0.0.1", "bb:bb:bb:bb:bb:02"), ("10.0.0.7", "cc:cc:cc:cc:cc:03")}
    first = found[("10.0.0.1", "aa:aa:aa:aa:aa:01")]
    assert (first["packets"], first["replies"], first["requests"], first["first_seen"], first["last_seen"]) == (3, 2, 1, "100.0", "110.0")


def test_arp_probes_and_blank_or_broadcast_senders_are_not_bindings():
    rows = [arp_row(1, "0.0.0.0", "aa:aa:aa:aa:aa:01"), arp_row(2, "10.0.0.1", "00:00:00:00:00:00"),
            arp_row(2, "10.0.0.2", "ff:ff:ff:ff:ff:ff"), arp_row(2, "", "aa:aa:aa:aa:aa:01"), arp_row(2, "10.0.0.3", "")]
    assert of_type(rows, "arp_binding") == []


def test_dhcp_offers_and_acks_are_recorded_per_server_and_requests_are_ignored():
    rows = [dhcp_row(2, "10.0.0.1"), dhcp_row(5, "10.0.0.1", offered="10.0.0.50"), dhcp_row(2, "10.0.0.250", src_ip="10.0.0.99", offered="10.0.0.60"),
            dhcp_row(1, ""), dhcp_row(3, "")]

    found = {i["metadata"]["server_id"]: i["metadata"] for i in of_type(rows, "dhcp_server")}

    assert set(found) == {"10.0.0.1", "10.0.0.250"}
    assert (found["10.0.0.1"]["offers"], found["10.0.0.1"]["acks"], found["10.0.0.1"]["offered"]) == (1, 1, ["10.0.0.50"])
    assert found["10.0.0.250"]["source_ip"] == "10.0.0.99"  # the packet came from a different address than the server named itself


def test_the_arp_and_dhcp_tables_are_bounded_so_a_flood_cannot_grow_without_limit():
    rows = [arp_row(2, f"10.{n // 250}.{n % 250}.1", "aa:aa:aa:aa:aa:01") for n in range(20_000)]
    assert len(of_type(rows, "arp_binding")) <= dissect._MAX_TABLE
    rows = [dhcp_row(2, f"10.{n // 250}.{n % 250}.1") for n in range(5_000)]
    assert len(of_type(rows, "dhcp_server")) <= dissect._MAX_TABLE


def test_hostile_arp_and_dhcp_rows_never_raise():
    rows = [arp_row("x", "not an ip", "zz"), arp_row(2, "1" * 5000, "m" * 5000), dhcp_row("q", "\x00" * 100), dhcp_row(2, "|||", offered="a|b|c|d|e|f|g|h"),
            {**BLANK, "arp.opcode": "2"}]
    list(dissect._artifacts(rows))


@pytest.mark.skipif(not shutil.which("tshark"), reason="tshark is not installed")
def test_real_tshark_reads_arp_senders_and_dhcp_servers(tmp_path):
    from scapy.all import ARP, BOOTP, DHCP, IP, UDP, Ether, wrpcap

    def offer(server, src_ip, src_mac, yiaddr):
        return (Ether(src=src_mac, dst="ff:ff:ff:ff:ff:ff") / IP(src=src_ip, dst="255.255.255.255") / UDP(sport=67, dport=68)
                / BOOTP(op=2, yiaddr=yiaddr, chaddr=b"\x08\x00\x27\x11\x22\x33") / DHCP(options=[("message-type", "offer"), ("server_id", server), "end"]))

    packets = [
        Ether(src="aa:aa:aa:aa:aa:01", dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, hwsrc="aa:aa:aa:aa:aa:01", psrc="10.0.0.1", pdst="10.0.0.9"),
        Ether(src="aa:aa:aa:aa:aa:01", dst="08:00:27:00:00:09") / ARP(op=2, hwsrc="aa:aa:aa:aa:aa:01", psrc="10.0.0.1", hwdst="08:00:27:00:00:09", pdst="10.0.0.9"),
        Ether(src="bb:bb:bb:bb:bb:02", dst="08:00:27:00:00:09") / ARP(op=2, hwsrc="bb:bb:bb:bb:bb:02", psrc="10.0.0.1", hwdst="08:00:27:00:00:09", pdst="10.0.0.9"),
        Ether(src="cc:cc:cc:cc:cc:03", dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, hwsrc="cc:cc:cc:cc:cc:03", psrc="0.0.0.0", pdst="10.0.0.77"),  # a probe
        offer("10.0.0.1", "10.0.0.1", "aa:aa:aa:aa:aa:01", "10.0.0.50"),
        offer("10.0.0.250", "10.0.0.250", "dd:dd:dd:dd:dd:04", "10.0.0.60"),
    ]
    capture = tmp_path / "l2.pcap"
    wrpcap(str(capture), packets)

    items = dissect.dissect(capture, 60)

    arp = sorted((i["metadata"]["ip"], i["metadata"]["mac"], i["metadata"]["packets"]) for i in items if i["type"] == "arp_binding")
    assert arp == [("10.0.0.1", "aa:aa:aa:aa:aa:01", 2), ("10.0.0.1", "bb:bb:bb:bb:bb:02", 1)]  # the 0.0.0.0 probe is not a binding
    dhcp = {i["metadata"]["server_id"]: i["metadata"]["offered"] for i in items if i["type"] == "dhcp_server"}
    assert dhcp == {"10.0.0.1": ["10.0.0.50"], "10.0.0.250": ["10.0.0.60"]}


@pytest.mark.skipif(not shutil.which("tshark"), reason="tshark is not installed")
def test_tshark_output_is_cut_at_the_cap_while_it_is_read(tmp_path):
    from scapy.all import wrpcap

    capture = tmp_path / "many.pcap"
    wrpcap(str(capture), _tcp_session(40010, 21, [("c", b"USER a\r\n")] * 200))
    whole = dissect.run_tshark(capture, ["-T", "fields", "-e", "frame.number"], 60, max_output=1 << 20)
    assert len(whole.stdout) > 500
    cut = dissect.run_tshark(capture, ["-T", "fields", "-e", "frame.number"], 60, max_output=100)
    assert cut.stdout == whole.stdout[:100]
