"""The stream view re-reads one connection from the stored capture and shows what each side sent, in capture order."""

import base64
import shutil

import pytest

pytest.importorskip("scapy.all")
pytestmark = pytest.mark.skipif(not shutil.which("tshark"), reason="tshark is not installed")

from workers.pcap import stream_view  # noqa: E402
from tests.test_pcap_dissect import _tcp_session  # noqa: E402

CLIENT, SERVER = ("10.9.0.5", 40100), ("10.9.0.9", 80)


def _write(tmp_path, packets):
    from scapy.all import wrpcap

    path = tmp_path / "s.pcap"
    wrpcap(str(path), packets)
    return path


def _text(segment):
    return base64.b64decode(segment["data_b64"])


def test_each_side_is_its_own_segment_in_capture_order(tmp_path):
    capture = _write(tmp_path, _tcp_session(40100, 80, [("c", b"GET / HTTP/1.1\r\n\r\n"), ("s", b"HTTP/1.1 200 OK\r\n\r\n"), ("s", b"hello")]))

    view = stream_view.follow(capture, CLIENT, SERVER)

    assert [(s["direction"], _text(s)) for s in view["segments"]] == [
        ("client", b"GET / HTTP/1.1\r\n\r\n"), ("server", b"HTTP/1.1 200 OK\r\n\r\nhello")]  # same-direction packets are joined
    assert (view["total_bytes"], view["shown_bytes"], view["truncated"]) == (42, 42, False)


def test_other_connections_in_the_same_capture_are_left_out(tmp_path):
    capture = _write(tmp_path, _tcp_session(40100, 80, [("c", b"mine")]) + _tcp_session(40101, 80, [("c", b"theirs")]))

    view = stream_view.follow(capture, CLIENT, SERVER)

    assert [_text(s) for s in view["segments"]] == [b"mine"]


def test_a_long_stream_is_cut_at_the_limit_and_says_so(tmp_path):
    capture = _write(tmp_path, _tcp_session(40100, 80, [("s", b"A" * 1000), ("s", b"B" * 1000)]))

    view = stream_view.follow(capture, CLIENT, SERVER, max_bytes=1500)

    assert (view["total_bytes"], view["shown_bytes"], view["truncated"]) == (2000, 1500, True)
    assert len(_text(view["segments"][0])) == 1500


def test_an_address_that_is_not_an_address_is_refused_before_tshark_runs(tmp_path):
    capture = _write(tmp_path, _tcp_session(40100, 80, [("c", b"x")]))

    with pytest.raises(ValueError):
        stream_view.follow(capture, ("10.0.0.1 || frame", 1), SERVER)
    with pytest.raises(ValueError):
        stream_view.follow(capture, CLIENT, ("10.9.0.9", 70000))


def test_a_connection_that_is_not_in_the_capture_is_an_empty_view_not_an_error(tmp_path):
    capture = _write(tmp_path, _tcp_session(40100, 80, [("c", b"x")]))

    view = stream_view.follow(capture, ("10.9.0.5", 1), SERVER)

    assert view["segments"] == [] and view["total_bytes"] == 0
