"""The server certificate in a TLS handshake: who it names, who issued it, when it is valid, how strong it is.

Certificates are read at the time of the capture, never the time of the analysis, so an old capture is not full of "expired" findings."""

import shutil

import pytest

from models.pcap_analysis import PcapArtifacts
from tests import l7synth
from tests.test_pcap_detections import _score
from workers.pcap import certs, dissect

BLANK = dict.fromkeys(dissect._FIELDS, "")
CAPTURED = "1700000000.5"  # 2023-11-14


def hexed(*ders):
    return "|".join(d.hex() for d in ders)


def cert_row(chain, *, stream="7", server="203.0.113.9", client="10.0.0.5", at=CAPTURED):
    return {**BLANK, "frame.time_epoch": at, "ip.src": server, "ip.dst": client, "tcp.srcport": "443", "tcp.dstport": "50123",
            "tcp.stream": stream, "tls.handshake.type": "11", "tls.handshake.certificate": chain, "x509af.serialNumber": "1234abcd"}


def hello_row(sni, *, stream="7", server="203.0.113.9", client="10.0.0.5"):
    return {**BLANK, "frame.time_epoch": "1700000000.0", "ip.src": client, "ip.dst": server, "tcp.srcport": "50123", "tcp.dstport": "443",
            "tcp.stream": stream, "tls.handshake.type": "1", "tls.handshake.extensions_server_name": sni}


# ── reading one certificate ─────────────────────────────────────────────

def test_a_leaf_certificate_gives_names_issuer_dates_key_and_signature():
    leaf = l7synth.make_cert("www.example.com", ("www.example.com", "example.com"), issuer="Example CA", valid_from="2023-06-01", valid_to="2024-06-01")
    ca = l7synth.make_cert("Example CA", None, ca=True, key="ec")

    info = certs.parse_chain(hexed(leaf, ca))

    assert info["subject"] == "www.example.com" and info["issuer"] == "Example CA"
    assert info["sans"] == ["www.example.com", "example.com"]
    assert (info["not_before"], info["not_after"]) == ("2023-06-01T00:00:00Z", "2024-06-01T00:00:00Z")
    assert (info["key_type"], info["key_bits"], info["signature_hash"]) == ("RSA", 2048, "sha256")
    assert (info["self_signed"], info["is_ca"], info["chain_length"], info["serial"]) == (False, False, 2, "1234abcd")


def test_a_certificate_whose_issuer_is_its_subject_is_self_signed():
    assert certs.parse_chain(hexed(l7synth.make_cert("router.lan", ("router.lan",))))["self_signed"] is True


def test_weak_keys_and_signatures_are_reported_as_they_are():
    weak = certs.parse_chain(hexed(l7synth.make_cert(key="rsa1024", hash_name="sha1")))
    ec = certs.parse_chain(hexed(l7synth.make_cert(key="ec")))

    assert (weak["key_type"], weak["key_bits"], weak["signature_hash"]) == ("RSA", 1024, "sha1")
    assert (ec["key_type"], ec["key_bits"]) == ("EC", 256)


@pytest.mark.parametrize("hostile", ["", "zz", "abc", "30", "3082ffff" + "00" * 8, "|||", "30" * 70_000, "00" * 100, "|" + "ab" * 40])
def test_hostile_or_broken_certificates_give_nothing_and_never_raise(hostile):
    assert certs.parse_chain(hostile) is None


def test_a_broken_leaf_is_not_replaced_by_a_good_certificate_behind_it():
    good = l7synth.make_cert()
    assert certs.parse_chain("3003020100|" + good.hex()) is None  # the leaf is what the server proved; the chain behind it is not


def test_a_very_long_chain_is_counted_but_only_the_leaf_is_read():
    leaf = l7synth.make_cert()
    assert certs.parse_chain(hexed(*([leaf] * 40)))["chain_length"] == 40


# ── the artifact ────────────────────────────────────────────────────────

def test_the_certificate_artifact_carries_the_parsed_fields_and_the_name_the_client_asked_for():
    chain = hexed(l7synth.make_cert("api.example.com", ("api.example.com",)))

    [artifact] = [i for i in dissect._artifacts([hello_row("API.Example.com"), cert_row(chain)]) if i["type"] == "tls_certificate"]

    meta = artifact["metadata"]
    assert (meta["subject"], meta["sni"], meta["server"], meta["dns_names"]) == ("api.example.com", "api.example.com", "203.0.113.9", ["api.example.com"])
    assert meta["serial"] == "1234abcd" and meta["seen_at"] == CAPTURED


def test_an_unreadable_certificate_still_gives_the_names_and_serial_tshark_found():
    row = cert_row("3003020100")
    row["x509ce.dNSName"] = "legacy.example.com"

    [artifact] = [i for i in dissect._artifacts([row]) if i["type"] == "tls_certificate"]

    assert artifact["metadata"]["dns_names"] == ["legacy.example.com"] and "subject" not in artifact["metadata"]


def test_the_name_table_is_bounded_and_keeps_the_newest_streams_so_a_flood_cannot_blind_the_check():
    streams = dissect._Streams()

    for n in range(streams.limit + 500):
        streams.remember(str(n), f"h{n}.example.com")

    assert len(streams.names) == streams.limit
    assert streams.lookup("0") == "" and streams.lookup(str(streams.limit + 499)) == f"h{streams.limit + 499}.example.com"


# ── detections ──────────────────────────────────────────────────────────

def cert_artifact(ev, run, *, server="203.0.113.9", sni="www.example.com", subject="www.example.com", sans=("www.example.com",), issuer="Example CA",
                  not_before="2023-06-01T00:00:00Z", not_after="2024-06-01T00:00:00Z", seen_at=CAPTURED, self_signed=False, key_type="RSA",
                  key_bits=2048, signature_hash="sha256", serial="1"):
    return PcapArtifacts(run_id=run, evidence_id=ev, artifact_type="tls_certificate", source_protocol="tls", is_complete=True,
                         metadata_json={"server": server, "sni": sni, "subject": subject, "dns_names": list(sans), "issuer": issuer, "not_before": not_before,
                                        "not_after": not_after, "seen_at": seen_at, "self_signed": self_signed, "key_type": key_type, "key_bits": key_bits,
                                        "signature_hash": signature_hash, "serial": serial, "chain_length": 2})


def found(tmp_path, monkeypatch, *artifacts):
    _run, (score, categories) = _score(tmp_path, monkeypatch, lambda ev, run: [cert_artifact(ev, run, **kw) for kw in artifacts])
    return score, categories


def test_a_healthy_certificate_for_the_name_asked_is_silent(tmp_path, monkeypatch):
    assert found(tmp_path, monkeypatch, {})[1] == []


def test_a_certificate_that_had_run_out_when_it_was_seen_is_a_low_lead_that_adds_no_points(tmp_path, monkeypatch):
    score, categories = found(tmp_path, monkeypatch, {"not_after": "2023-01-01T00:00:00Z"})  # seen 2023-11-14
    assert categories == [("expired_certificate", "low")]


def test_a_certificate_that_was_still_valid_when_seen_is_not_expired_even_if_it_is_old_today(tmp_path, monkeypatch):
    assert found(tmp_path, monkeypatch, {"not_after": "2023-12-01T00:00:00Z"})[1] == []


def test_a_certificate_not_yet_valid_when_seen_is_reported_as_such(tmp_path, monkeypatch):
    score, categories = found(tmp_path, monkeypatch, {"not_before": "2024-01-01T00:00:00Z", "not_after": "2025-01-01T00:00:00Z"})
    assert categories == [("expired_certificate", "low")]


def test_a_self_signed_certificate_is_a_low_lead(tmp_path, monkeypatch):
    assert found(tmp_path, monkeypatch, {"self_signed": True, "issuer": "www.example.com"})[1] == [("self_signed_certificate", "low")]


def test_a_certificate_for_another_name_than_the_one_asked_is_medium_and_explained(tmp_path, monkeypatch):
    score, categories = found(tmp_path, monkeypatch, {"sni": "bank.example.org", "sans": ("www.example.com",), "subject": "www.example.com"})
    assert categories == [("certificate_name_mismatch", "medium")]
    title = score.top_risk_factors[0]["title"]
    assert "bank.example.org" in title and "www.example.com" in title and "intercept" in title


@pytest.mark.parametrize("sni,sans", [("a.example.com", ("*.example.com",)), ("EXAMPLE.com.", ("example.com",)), ("203.0.113.9", ("www.example.com",)), ("", ("x.test",))])
def test_wildcards_case_trailing_dots_ip_addresses_and_unknown_names_are_not_mismatches(tmp_path, monkeypatch, sni, sans):
    assert found(tmp_path, monkeypatch, {"sni": sni, "sans": sans})[1] == []


@pytest.mark.parametrize("sni", ["a.b.example.com", "example.com"])
def test_a_wildcard_covers_exactly_one_label(tmp_path, monkeypatch, sni):
    assert found(tmp_path, monkeypatch, {"sni": sni, "sans": ("*.example.com",)})[1] == [("certificate_name_mismatch", "medium")]


def test_with_no_alternative_names_the_common_name_is_used(tmp_path, monkeypatch):
    assert found(tmp_path, monkeypatch, {"sni": "www.example.com", "sans": (), "subject": "www.example.com"})[1] == []


def test_a_small_key_or_an_old_signature_is_a_low_lead(tmp_path, monkeypatch):
    assert found(tmp_path, monkeypatch, {"key_bits": 1024})[1] == [("weak_certificate", "low")]
    assert found(tmp_path, monkeypatch, {"signature_hash": "sha1"})[1] == [("weak_certificate", "low")]
    assert found(tmp_path, monkeypatch, {"key_type": "EC", "key_bits": 256})[1] == []


def test_the_same_certificate_seen_in_many_connections_is_one_finding(tmp_path, monkeypatch):
    assert found(tmp_path, monkeypatch, *[{"not_after": "2023-01-01T00:00:00Z"}] * 30)[1] == [("expired_certificate", "low")]


# ── real tshark ─────────────────────────────────────────────────────────

@pytest.mark.skipif(not shutil.which("tshark"), reason="tshark is not installed")
def test_real_tshark_hands_over_the_certificate_and_the_name_the_client_asked_for(tmp_path):
    from scapy.all import wrpcap
    good = l7synth.make_cert("www.example.com", ("www.example.com",), issuer="Example CA", valid_from="2023-01-01", valid_to="2030-01-01")
    liar = l7synth.make_cert("other.example.net", ("other.example.net",), issuer="Example CA", valid_from="2023-01-01", valid_to="2030-01-01")
    packets = (l7synth.tcp_flow("10.0.0.5", "203.0.113.9", 50001, 443, [("c", l7synth.tls_client_hello_record("www.example.com")), ("s", l7synth.tls_certificate_record(good))])
               + l7synth.tcp_flow("10.0.0.5", "203.0.113.10", 50002, 443, [("c", l7synth.tls_client_hello_record("bank.example.org")), ("s", l7synth.tls_certificate_record(liar))])
               + l7synth.tcp_flow("10.0.0.5", "203.0.113.11", 50003, 443, [("c", l7synth.tls_client_hello_record("broken.example.org")), ("s", l7synth.tls_certificate_record(b"\x30\x03\x02\x01\x00"))]))
    capture = tmp_path / "tls.pcap"
    wrpcap(str(capture), packets)

    items = dissect.dissect(capture, 60)

    by_server = {i["metadata"]["server"]: i["metadata"] for i in items if i["type"] == "tls_certificate"}
    assert (by_server["203.0.113.9"]["subject"], by_server["203.0.113.9"]["sni"], by_server["203.0.113.9"]["issuer"]) == ("www.example.com", "www.example.com", "Example CA")
    assert (by_server["203.0.113.10"]["subject"], by_server["203.0.113.10"]["sni"]) == ("other.example.net", "bank.example.org")
    assert "subject" not in by_server.get("203.0.113.11", {})  # a certificate tshark and cryptography both refuse is still listed, without the details


def test_a_record_with_no_capture_time_still_gets_the_checks_that_need_none(tmp_path, monkeypatch):
    assert found(tmp_path, monkeypatch, {"seen_at": None, "self_signed": True})[1] == [("self_signed_certificate", "low")]


def test_a_worker_without_the_cryptography_library_still_starts_and_says_certificates_were_not_read():
    # An image built before the dependency was added must not crash every Celery process at import.
    import subprocess, sys
    from pathlib import Path
    code = ("import sys; sys.modules['cryptography'] = None\n"
            "from workers.pcap import certs, dissect\n"
            "assert certs.AVAILABLE is False\n"
            "assert certs.parse_chain('3003020100') is None\n"
            "print('ok')")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=Path(__file__).resolve().parents[1])
    assert out.returncode == 0 and out.stdout.strip() == "ok", out.stderr[-400:]
