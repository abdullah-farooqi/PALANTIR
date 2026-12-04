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
