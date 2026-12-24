import hashlib
import json
import io
import os
import struct
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pcap import PCapError, PCapManager, build_bpf_filter, validate_user_filter
from trim import Trimmer, iter_records, merge_connections, read_header

NOW = time.time()


def pcap_bytes(packets, link=101):
    """packets: (unix time, raw IP packet)."""
    data = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, link)
    for stamp, packet in packets:
        data += struct.pack("<IIII", int(stamp), int(stamp % 1 * 1_000_000), len(packet), len(packet)) + packet
    return data


def tcp(payload=b"", *, seq=1, flags=0x18, sport=40000, dport=80, src=(10, 0, 0, 1), dst=(93, 184, 216, 34)):
    segment = struct.pack("!HHIIBBHHH", sport, dport, seq, 0, 0x50, flags, 65535, 0, 0) + payload
    return struct.pack("!BBHHHBBH4B4B", 0x45, 0, 20 + len(segment), 1, 0, 64, 6, 0, *src, *dst) + segment


def reply(payload=b"", *, seq=1, flags=0x18, sport=40000, dport=80):
    return tcp(payload, seq=seq, flags=flags, sport=dport, dport=sport, src=(93, 184, 216, 34), dst=(10, 0, 0, 1))


def kept_payloads(data):
    stream = io.BytesIO(data)
    _header, endian, _scale, _link = read_header(stream)
    return [packet[40:] for *_rest, packet in iter_records(stream, endian)]


def run_trim(trimmer, packets):
    out = io.BytesIO()
    report = trimmer.trim(io.BytesIO(pcap_bytes(packets)), out)
    return out.getvalue(), report


def test_trim_keeps_the_start_of_a_connection_and_counts_what_it_dropped():
    packets = [(NOW, tcp(flags=0x02, seq=0))]
    packets += [(NOW, tcp(bytes([65 + i]) * 1000, seq=1 + i * 1000)) for i in range(5)]
    packets += [(NOW, tcp(flags=0x11, seq=5001))]

    data, report = run_trim(Trimmer(encrypted_limit=500, plain_limit=2000), packets)

    # SYN, the two packets inside the allowance, and the FIN that shows how it ended.
    assert [p[:1] for p in kept_payloads(data)] == [b"", b"A", b"B", b""]
    [cut] = report["connections"]
    assert cut["client_ip"] == "10.0.0.1" and cut["server_port"] == 80
    assert cut["client_bytes"] == 5000  # the real amount sent survives the trim
    assert cut["dropped_packets"] == 3
    assert report["packets_seen"] == 7 and report["packets_kept"] == 4


def test_trim_allowance_carries_over_to_the_next_segment():
    trimmer = Trimmer(plain_limit=1000)
    run_trim(trimmer, [(NOW, tcp(b"a" * 1000, seq=1))])

    data, report = run_trim(trimmer, [(NOW + 60, tcp(b"b" * 1000, seq=1001))])

    assert kept_payloads(data) == []
    assert report["connections"][0]["client_bytes"] == 1000


def test_trim_gives_encrypted_traffic_a_smaller_allowance():
    hello = b"\x16\x03\x01" + b"x" * 97
    packets = [(NOW, tcp(hello, seq=1, dport=443))]
    packets += [(NOW, tcp(b"\x17\x03\x03" + b"y" * 97, seq=101 + i * 100, dport=443)) for i in range(4)]

    data, _report = run_trim(Trimmer(encrypted_limit=200, plain_limit=100_000), packets)

    assert len(kept_payloads(data)) == 2


def test_copies_and_retransmits_do_not_use_up_the_allowance():
    first, second = tcp(b"a" * 600, seq=1), tcp(b"b" * 600, seq=601)

    data, report = run_trim(Trimmer(plain_limit=1000), [(NOW, first), (NOW, first), (NOW, first), (NOW, second)])

    assert len(kept_payloads(data)) == 4  # the second block was still inside the allowance
    assert report["connections"] == []


def test_copies_seen_on_a_second_interface_are_removed_but_retransmits_are_kept():
    def cooked(packet, interface):
        return struct.pack("!HHIHBB8s", 0x0800, 0, interface, 1, 0, 6, b"\0" * 8) + packet

    packet = tcp(b"hello", seq=1)
    out = io.BytesIO()
    report = Trimmer().trim(io.BytesIO(pcap_bytes(
        [(NOW, cooked(packet, 2)), (NOW + 0.001, cooked(packet, 3)), (NOW + 0.3, cooked(packet, 2))], link=276)), out)

    assert (report["packets_kept"], report["copies_removed"]) == (2, 1)


def test_a_new_connection_on_reused_ports_gets_a_new_allowance_without_losing_the_old_summary():
    packets = [
        (NOW, tcp(flags=0x02, seq=100)), (NOW, tcp(b"a" * 900, seq=101)), (NOW, tcp(b"b" * 900, seq=1001)),
        (NOW + 1, tcp(flags=0x02, seq=500000)), (NOW + 1, tcp(b"c" * 900, seq=500001)),
    ]

    data, report = run_trim(Trimmer(plain_limit=500), packets)

    assert [p[:1] for p in kept_payloads(data)] == [b"", b"a", b"", b"c"]
    assert [row["client_bytes"] for row in report["connections"]] == [1800]


def test_trim_attributes_bytes_to_the_side_that_sent_them():
    packets = [(NOW, tcp(flags=0x02, seq=0)), (NOW, tcp(b"q" * 10, seq=1)),
               (NOW, reply(b"r" * 900, seq=1)), (NOW, reply(b"s" * 900, seq=901))]

    _data, report = run_trim(Trimmer(plain_limit=500), packets)

    assert (report["connections"][0]["client_bytes"], report["connections"][0]["server_bytes"]) == (10, 1800)


def test_merged_summaries_add_up_per_connection():
    row = {"proto": "tcp", "client_ip": "a", "client_port": 1, "server_ip": "b", "server_port": 2,
           "first_seen": 10, "last_seen": 20, "client_bytes": 5, "server_bytes": 6,
           "dropped_packets": 1, "dropped_bytes": 7}

    merged, total = merge_connections([[row], [{**row, "first_seen": 30, "last_seen": 40}]], 10)

    assert total == 1
    assert (merged[0]["first_seen"], merged[0]["last_seen"], merged[0]["client_bytes"]) == (10, 40, 10)


# ── capture manager ──────────────────────────────────────────────────────────

def manager_for(path: Path, **overrides) -> PCapManager:
    config = {
        "enabled": False, "interface": "any", "snaplen": 262144, "rotation_seconds": 60,
        "max_size_mb": 50, "filter_exclude": "port 20000 or port 8000", "storage_dir": path,
        "compression": "none", "history_seconds": 3600, "full_seconds": 300,
    }
    config.update(overrides)
    manager = PCapManager(**config)
    manager._prepare_storage()
    return manager


def add_segment(manager, age_seconds, packets=None, index=0, link=101):
    """A closed one-minute segment that ended ``age_seconds`` ago."""
    finished = time.time() - age_seconds
    started = finished - 60
    name = f"capture_{datetime.fromtimestamp(started, timezone.utc):%Y%m%dT%H%M%SZ}_{index:012x}.pcap"
    prefix = manager.ring_dir / name
    prefix.write_bytes(pcap_bytes(packets or [(started + 1, tcp(b"data", seq=1 + index, sport=41000 + index))], link))
    manager._register_closed_files(prefix, datetime.fromtimestamp(started, timezone.utc),
                                   finished_at=datetime.fromtimestamp(finished, timezone.utc))
    return name


def snapshot_of(manager, window=None):
    with manager._ring_lock:
        ids = manager._build_bundles(window)
    manager._pin("a" * 32, ids, datetime.now(timezone.utc) + timedelta(hours=1))
    return manager.files("a" * 32)


def test_bpf_filter_excludes_configured_expression_without_ssh_default():
    assert build_bpf_filter("port 20000 or port 8000") == "not (port 20000 or port 8000)"
    assert build_bpf_filter("") == ""


def test_tcpdump_splits_large_segments_without_overwriting_them(tmp_path):
    command = manager_for(tmp_path, max_size_mb=10)._build_tcpdump_command(tmp_path / "capture.pcap")

    assert command[command.index("-C") + 1] == "10"
    assert "-W" not in command  # a ring inside one segment would silently overwrite a burst
    assert command[command.index("-Z") + 1] == "root"


@pytest.mark.parametrize(
    ("field", "value"),
    [("snaplen", 32), ("rotation_seconds", 1), ("max_size_mb", 0), ("compression", "zip"),
     ("history_seconds", 10), ("full_seconds", 7200)],
)
def test_invalid_capture_configuration_is_rejected(tmp_path, field, value):
    with pytest.raises(ValueError):
        manager_for(tmp_path, **{field: value})


@pytest.mark.linux_only
def test_captures_are_readable_only_by_the_collector(tmp_path):
    manager = manager_for(tmp_path / "pcap", compression="gzip")
    add_segment(manager, 10)
    manager.maintain()
    snapshot_of(manager)

    for path in [manager.storage_dir, *manager.storage_dir.rglob("*")]:
        assert path.stat().st_mode & 0o007 == 0, path
    written = [p for p in manager.storage_dir.rglob("*.gz")]
    assert written and all(p.stat().st_mode & 0o077 == 0 for p in written)


def test_old_segments_are_removed_by_age_not_by_count(tmp_path):
    manager = manager_for(tmp_path, history_seconds=600, full_seconds=120)
    names = [add_segment(manager, age, index=n) for n, age in enumerate((900, 500, 400, 300, 200, 100, 0))]

    manager.maintain()

    assert sorted(manager._segments) == sorted(names[1:])


def test_only_segments_past_the_full_window_are_trimmed(tmp_path):
    manager = manager_for(tmp_path, compression="gzip")
    old = add_segment(manager, 600, index=1)
    new = add_segment(manager, 10, index=2)

    manager.maintain()

    assert manager._segments[old]["trimmed"] and manager._segments[old]["trim"]["packets_seen"] == 1
    assert not manager._segments[new]["trimmed"] and manager._segments[new]["compressed"]
    history = manager.status()["history"]
    assert history["segments"] == 2 and history["trimmed_segments"] == 1


def test_disk_limit_trims_before_it_deletes_and_deletes_the_oldest_first(tmp_path):
    manager = manager_for(tmp_path, max_total_bytes=3 * 1024 * 1024)
    manager._trimmer = Trimmer(plain_limit=100_000)

    def bulk(index):
        return [(NOW - 100 + index, tcp(b"x" * 60000, seq=1 + n * 60000, sport=42000 + index)) for n in range(40)]

    names = [add_segment(manager, 100 - n * 10, bulk(n), index=n) for n in range(3)]  # about 7 MB, all recent

    manager.maintain()

    assert manager._history()["stored_bytes"] <= manager.max_total_bytes
    assert sorted(manager._segments) == sorted(names)  # trimming was enough
    assert manager._segments[names[0]]["trimmed"] and not manager._segments[names[-1]]["trimmed"]

    manager.max_total_bytes = manager._segments[names[-1]]["stored_bytes"]
    manager.maintain()

    assert list(manager._segments) == [names[-1]]
    assert manager.status()["history"]["removed_for_space"] == 2


def test_the_newest_segment_survives_a_limit_smaller_than_itself(tmp_path):
    # A flood makes one minute bigger than the whole limit: the freshest evidence must not be what is thrown away.
    manager = manager_for(tmp_path, max_total_bytes=3 * 1024 * 1024)
    manager._trimmer = Trimmer(plain_limit=100_000)
    packets = [(NOW - 50, tcp(b"x" * 60000, seq=1 + n * 60000, sport=42000)) for n in range(40)]
    names = [add_segment(manager, 100 - n * 10, packets, index=n) for n in range(2)]

    manager.max_total_bytes = 1024  # far below even one segment
    manager.maintain()

    assert list(manager._segments) == [names[-1]]
    assert manager.status()["history"]["segments"] == 1


def test_a_clock_jump_during_recording_does_not_stretch_the_segment(tmp_path):
    manager = manager_for(tmp_path)
    prefix = manager.ring_dir / "capture_20261203T211720Z_000000000001.pcap"
    prefix.write_bytes(pcap_bytes([(NOW - 9.5 * 3600, tcp(b"x"))]))
    # The recorder started 60 s ago, but the clock has since jumped 9.5 h forward.
    manager._register_closed_files(prefix, datetime.now(timezone.utc) - timedelta(hours=9.5),
                                   started_mono=time.monotonic() - 60)

    assert 59 <= manager.status()["history"]["covered_seconds"] <= 61


def test_a_recorder_crash_stays_visible_after_the_restart_clears_the_error(tmp_path):
    manager = manager_for(tmp_path)
    manager._last_exit = {"at": "2026-12-04T10:00:00+00:00", "detail": "tcpdump exited unexpectedly with status -9"}
    manager._set_current((type("P", (), {"pid": 1, "poll": lambda self: None})(), tmp_path / "x", datetime.now(timezone.utc)))

    status = manager.status()
    assert status["last_error"] is None and "status -9" in status["last_exit"]["detail"]


def test_kernel_drops_and_the_exit_reason_come_from_tcpdumps_stderr(tmp_path):
    manager = manager_for(tmp_path)
    prefix = manager.ring_dir / "capture_20261204T070000Z_000000000002.pcap"
    prefix.write_bytes(pcap_bytes([(NOW - 30, tcp(b"x"))]))
    manager._stderr_path(prefix).write_text(
        "tcpdump: listening on any\n1200 packets captured\n1300 packets received by filter\n100 packets dropped by kernel\n")

    _report, dropped = manager._recorder_report(prefix)
    manager._register_closed_files(prefix, datetime.now(timezone.utc) - timedelta(seconds=60), dropped=dropped)

    assert manager.status()["history"]["dropped_packets"] == 100
    assert [f["dropped_packets"] for f in snapshot_of(manager)] == [100]
    assert not manager._stderr_path(prefix).exists()


def test_coverage_does_not_count_the_time_capture_was_off(tmp_path):
    manager = manager_for(tmp_path)
    add_segment(manager, 1800, index=1)
    add_segment(manager, 0, index=2)

    assert 118 <= manager.status()["history"]["covered_seconds"] <= 122


def test_snapshot_merges_segments_into_one_file_per_layer(tmp_path):
    manager = manager_for(tmp_path, compression="gzip")
    for index, age in enumerate((900, 840, 100, 40)):
        add_segment(manager, age, index=index)
    manager.maintain()

    files = snapshot_of(manager)

    assert [(f["packet_count"], f["trim"] is not None) for f in files] == [(2, True), (2, False)]
    for item in files:
        path, media_type = manager.file_path(item["file_id"])
        assert media_type == "application/gzip"
        assert item["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
        assert item["status"] == "ready" and item["hash_status"] == "complete"
    assert len(manager._segments) == 4  # the rolling history is untouched


def test_snapshot_window_takes_only_recent_history(tmp_path):
    manager = manager_for(tmp_path)
    for index, age in enumerate((1800, 900, 10)):
        add_segment(manager, age, index=index)

    [item] = snapshot_of(manager, window=600)

    assert item["packet_count"] == 1


def test_large_snapshots_are_split_and_overlapping_packets_written_once(tmp_path):
    manager = manager_for(tmp_path, bundle_bytes=200)
    shared = (NOW - 79, tcp(b"seen by both recorders", seq=7))  # while the second recorder was starting
    add_segment(manager, 78, [(NOW - 100, tcp(b"one", seq=1)), shared], index=1)
    add_segment(manager, 20, [shared, (NOW - 60, tcp(b"two", seq=40))], index=2)

    assert [f["packet_count"] for f in snapshot_of(manager)] == [2, 1]  # the shared packet is not repeated in the next file
    manager.release_snapshot("a" * 32)
    manager.bundle_bytes = 10_000
    assert [f["packet_count"] for f in snapshot_of(manager)] == [3]


def test_recorder_overlap_copies_stamped_microseconds_apart_are_written_once(tmp_path):
    manager = manager_for(tmp_path)
    packet = tcp(b"seen by both recorders", seq=7)
    add_segment(manager, 78, [(NOW - 79, packet)], index=1)
    add_segment(manager, 20, [(NOW - 79 + 0.000005, packet),  # the second recorder's copy
                              (NOW - 78.9, packet),  # a real retransmission of the same bytes
                              (NOW - 60, tcp(b"two", seq=40))], index=2)

    assert [f["packet_count"] for f in snapshot_of(manager)] == [3]


def test_overlap_copies_with_different_cooked_header_padding_are_written_once(tmp_path):
    manager = manager_for(tmp_path)
    packet = tcp(b"seen by both recorders", seq=7)

    def cooked(padding):  # Linux cooked v2: protocol, reserved, ifindex, hatype, type, addrlen 6, MAC + 2 unset bytes
        return struct.pack("!HHIHBB", 0x0800, 0, 3, 1, 4, 6) + b"\x08\x00\x27\x5d\x1a\x41" + padding + packet

    add_segment(manager, 78, [(NOW - 79, cooked(b"\x68\x00"))], index=1, link=276)
    add_segment(manager, 20, [(NOW - 79, cooked(b"\x00\x00")), (NOW - 60, cooked(b"\x00\x00"))], index=2, link=276)

    assert [f["packet_count"] for f in snapshot_of(manager)] == [2]


def test_twin_copies_several_files_apart_are_written_once(tmp_path):
    # Under load tcpdump splits files every fraction of a second, so the other recorder's copy is not in the next file.
    manager = manager_for(tmp_path)
    packet = tcp(b"seen by both recorders", seq=7)
    filler = lambda i, t: (t, tcp(b"x", seq=100 + i, sport=42000 + i))  # noqa: E731
    add_segment(manager, 80, [(NOW - 81, packet), filler(1, NOW - 80.5)], index=1)
    add_segment(manager, 79, [filler(2, NOW - 80), filler(3, NOW - 79.5)], index=2)
    add_segment(manager, 78, [filler(4, NOW - 79), (NOW - 81 + 0.000005, packet)], index=3)

    assert [f["packet_count"] for f in snapshot_of(manager)] == [5]


def test_identical_packets_inside_one_file_are_real_traffic_and_stay(tmp_path):
    manager = manager_for(tmp_path)
    duplicate_ack = tcp(b"", seq=7, flags=0x10)
    add_segment(manager, 80, [(NOW - 81 + i * 0.00002, duplicate_ack) for i in range(3)], index=1)

    assert [f["packet_count"] for f in snapshot_of(manager)] == [3]


def test_a_flood_of_identical_packets_in_one_file_is_all_kept_and_fast(tmp_path):
    manager = manager_for(tmp_path)
    flood = tcp(b"", seq=7, flags=0x10)
    started = time.monotonic()
    add_segment(manager, 80, [(NOW - 81 + i * 0.000001, flood) for i in range(20_000)], index=1)

    assert [f["packet_count"] for f in snapshot_of(manager)] == [20_000]
    assert time.monotonic() - started < 20  # a scan of every earlier copy per packet would take minutes


def test_sweeping_old_twin_entries_survives_a_twin_that_was_just_removed(tmp_path, monkeypatch):
    import pcap

    monkeypatch.setattr(pcap, "_PRUNE_EVERY", 1)
    manager = manager_for(tmp_path)
    packet = tcp(b"seen by both recorders", seq=7)
    add_segment(manager, 80, [(NOW - 81, packet)], index=1)
    add_segment(manager, 79, [(NOW - 81 + 0.000005, packet), (NOW - 70, tcp(b"later", seq=9))], index=2)

    assert [f["packet_count"] for f in snapshot_of(manager)] == [2]


def test_a_twin_in_the_next_evidence_file_is_dropped_too(tmp_path):
    manager = manager_for(tmp_path)
    packet = tcp(b"seen by both recorders", seq=7)
    add_segment(manager, 80, [(NOW - 81, packet)], index=1)
    add_segment(manager, 78, [(NOW - 81 + 0.000005, packet), (NOW - 80, tcp(b"two", seq=40))], index=2)
    manager._ordered_segments()[1]["trimmed"] = True  # a different layer: the bundle splits between the twins

    assert sum(f["packet_count"] for f in snapshot_of(manager)) == 2


def test_history_adopted_without_an_interface_joins_the_same_file(tmp_path):
    manager = manager_for(tmp_path)
    old = add_segment(manager, 100, index=1)
    del manager._segments[old]["interface"]  # recovered after a reinstall
    add_segment(manager, 40, index=2)

    assert [f["packet_count"] for f in snapshot_of(manager)] == [2]


def test_release_deletes_evidence_files_but_keeps_history(tmp_path):
    manager = manager_for(tmp_path)
    add_segment(manager, 10)
    [item] = snapshot_of(manager)

    assert manager.release_snapshot("a" * 32)

    assert not (tmp_path / item["filename"]).exists()
    assert len(manager._segments) == 1 and manager.files() == []


def test_pinned_evidence_outlives_the_history_and_a_restart(tmp_path):
    manager = manager_for(tmp_path, history_seconds=300, full_seconds=60)
    add_segment(manager, 250)
    [item] = snapshot_of(manager)
    manager.maintain(now=time.time() + 3600)
    assert manager._segments == {}

    restarted = manager_for(tmp_path, history_seconds=300, full_seconds=60)

    assert restarted.files("a" * 32)[0]["file_id"] == item["file_id"]
    assert restarted.file_path(item["file_id"])[0].is_file()


def test_expired_pins_delete_their_evidence_files(tmp_path):
    manager = manager_for(tmp_path)
    add_segment(manager, 10)
    [item] = snapshot_of(manager)
    manager._pins["a" * 32]["expires_at"] = datetime.now(timezone.utc).isoformat()

    assert manager.files() == []
    assert not (tmp_path / item["filename"]).exists()


def test_restart_adopts_captures_made_by_an_older_collector(tmp_path):
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    name = f"capture_{stamp}_0123456789ab.pcap"
    (tmp_path / name).write_bytes(pcap_bytes([(NOW, tcp(b"legacy"))]))
    (tmp_path / f"{name}.json").write_text("{}")
    manager = manager_for(tmp_path)

    manager._recover_storage()

    assert list(manager._segments) == [name]
    assert (manager.ring_dir / name).is_file() and not (tmp_path / name).exists()
    assert manager_for(tmp_path)._segments.keys() == {name}


def test_second_snapshot_is_refused_when_host_evidence_space_is_full(tmp_path, monkeypatch):
    manager = manager_for(tmp_path, max_pinned_bytes=10)
    add_segment(manager, 10)
    monkeypatch.setattr(manager, "status", lambda: {"running": True})
    monkeypatch.setattr(manager, "_rotated", type("Done", (), {
        "clear": lambda self: None, "wait": lambda self, timeout=None: True})())

    first = manager.snapshot()
    with pytest.raises(PCapError, match="space for evidence"):
        manager.snapshot()

    assert [f["file_id"] for f in manager.files()] == [first["files"][0]["file_id"]]


def test_snapshot_manifest_preserves_the_requested_trigger(tmp_path, monkeypatch):
    manager = manager_for(tmp_path)
    monkeypatch.setattr(manager, "status", lambda: {"running": True})
    monkeypatch.setattr(manager, "_rotated", type("Done", (), {
        "clear": lambda self: None, "wait": lambda self, timeout=None: True})())

    assert manager.snapshot(trigger_type="anomaly")["trigger_type"] == "anomaly"


def test_active_snapshot_count_is_bounded(tmp_path):
    manager = manager_for(tmp_path, max_active_snapshots=1)
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=5)
    assert manager._pin("a" * 32, [], expires_at)
    assert not manager._pin("b" * 32, [], expires_at)


@pytest.mark.parametrize("file_id", ["../secret.pcap", "/tmp/capture.pcap", "capture_bad.pcap"])
def test_file_lookup_rejects_untrusted_paths(tmp_path, file_id):
    with pytest.raises(FileNotFoundError):
        manager_for(tmp_path).file_path(file_id)


def test_history_segments_cannot_be_downloaded_directly(tmp_path):
    manager = manager_for(tmp_path)
    name = add_segment(manager, 10)
    with pytest.raises(FileNotFoundError):
        manager.file_path(name)


def test_unknown_snapshot_does_not_return_the_entire_file_list(tmp_path):
    manager = manager_for(tmp_path)
    add_segment(manager, 10)
    snapshot_of(manager)
    assert manager.files("f" * 32) == []


def test_copy_detection_memory_stays_bounded_when_every_packet_is_recent():
    def cooked(n):
        packet = tcp(b"x", seq=n, sport=1024 + n % 60000, src=(10, n >> 16 & 255, n >> 8 & 255, n & 255))
        return struct.pack("!HHIHBB8s", 0x0800, 0, 2, 1, 0, 6, b"\0" * 8) + packet

    packets = [cooked(n) for n in range(60_000)]
    capture = pcap_bytes([], link=276) + b"".join(
        struct.pack("<IIII", int(NOW), 0, len(p), len(p)) + p for p in packets)  # pcap_bytes is quadratic
    trimmer = Trimmer()
    started = time.monotonic()
    trimmer.trim(io.BytesIO(capture), io.BytesIO())

    assert len(trimmer._seen) <= 50_000
    assert time.monotonic() - started < 20  # rebuilding a full table on every packet took minutes


def test_snapshot_survives_history_recorded_on_another_interface(tmp_path):
    manager = manager_for(tmp_path)
    add_segment(manager, 100, index=1)
    manager.interface = "eth0"  # restarted with a different PCAP_INTERFACE; the old history is still retained
    add_segment(manager, 40, index=2, link=1)

    assert [f["interface"] for f in snapshot_of(manager)] == ["any", "eth0"]


def test_snapshot_survives_segments_trimmed_by_an_older_collector(tmp_path):
    manager = manager_for(tmp_path)
    old = add_segment(manager, 600, index=1)
    manager.maintain()
    del manager._segments[old]["trim"]["copies_removed"]

    [item] = snapshot_of(manager)

    assert item["trim"]["copies_removed"] == 0


def test_a_failed_alert_restart_still_returns_to_the_normal_snap_length(tmp_path):
    manager = manager_for(tmp_path, alert_snaplen=2048, snaplen=128)

    class Recorder:
        pid = 1

        def poll(self):
            return None

        def send_signal(self, _signal):
            pass

        def wait(self, timeout=None):
            pass

    spawned = []

    def spawn():  # the first recorder starts; every later start fails
        if spawned:
            return None
        spawned.append(1)
        return Recorder(), tmp_path / "x", datetime.now(timezone.utc), manager.snaplen, time.monotonic()

    reasons = iter(["alert_start"])
    manager._spawn = spawn
    manager._next_reason = lambda current: next(reasons, None) or (manager._stop_event.wait(5) and "stop")
    thread = threading.Thread(target=manager._run, daemon=True)
    thread.start()
    time.sleep(0.5)
    manager._stop_event.set()
    thread.join(5)

    assert manager._alert_until is not None


@pytest.mark.parametrize("master_url, expected", [
    # Only the agent's own calls to its master are left out; the rest of port 8001/80 stays visible.
    ("http://192.168.56.1:8001", "port 20000 or (host 192.168.56.1 and port 8001)"),
    ("https://[fd00::1]", "port 20000 or (host fd00::1 and port 443)"),
    ("", "port 20000 or port 8000"),
    ("https://master.lan:8443", "port 20000 or port 8000"),
    ("http://10.0.0.1:notaport", "port 20000 or port 8000"),
])
def test_default_capture_filter_leaves_out_only_the_agents_own_traffic(monkeypatch, master_url, expected):
    import agent_config

    monkeypatch.setenv("PALANTIR_MASTER_URL", master_url)
    monkeypatch.delenv("PALANTIR_COLLECTOR_PORT", raising=False)
    assert agent_config._default_pcap_exclude() == expected
    assert build_bpf_filter(expected) == f"not ({expected})"


def test_a_snapshot_is_not_held_up_by_the_whole_maintenance_backlog(tmp_path):
    manager = manager_for(tmp_path)
    for index in range(1, 4):
        add_segment(manager, 400 - index, index=index)

    class CountingLock:
        def __init__(self, inner):
            self.inner, self.holds = inner, 0

        def __enter__(self):
            self.holds += 1
            return self.inner.__enter__()

        def __exit__(self, *exc):
            return self.inner.__exit__(*exc)

    lock = manager._ring_lock = CountingLock(manager._ring_lock)
    rewritten = []
    manager._rewrite = lambda segment, *, trim: rewritten.append(segment["file_id"])
    manager.compression = "zstd"  # the test segments are stored uncompressed, so each one is due for a rewrite
    manager.maintain()

    assert len(rewritten) == 3
    assert lock.holds >= 3 + 2  # each rewrite holds the lock alone, so a snapshot can slip in between


# ── history settings ─────────────────────────────────────────────────────────

def test_history_settings_keep_everything_in_full_detail_and_say_where_they_came_from(tmp_path):
    manager = manager_for(tmp_path)
    assert manager.settings_source == "environment"
    manager.apply_history(history_seconds=900, max_total_bytes=500 * 1024 * 1024)
    assert (manager.history_seconds, manager.full_seconds, manager.max_total_bytes) == (900, 900, 500 * 1024 * 1024)
    assert manager.max_pinned_bytes == 500 * 1024 * 1024  # follows the total unless it was set apart
    status = manager.status()
    assert status["settings_source"] == "saved" and status["history"]["target_seconds"] == 900


def test_history_settings_refuse_what_the_host_cannot_honour(tmp_path, monkeypatch):
    manager = manager_for(tmp_path)
    with pytest.raises(ValueError, match="between 1 minute and 7 days"):
        manager.apply_history(history_seconds=30, max_total_bytes=300 * 1024 * 1024)
    with pytest.raises(ValueError, match="at least 1 MB"):
        manager.apply_history(history_seconds=900, max_total_bytes=1000)
    monkeypatch.setattr("pcap.shutil.disk_usage", lambda _path: type("U", (), {"total": 10**10, "used": 9 * 10**9, "free": 10**9})())
    with pytest.raises(ValueError, match="80% of the free disk"):
        manager.apply_history(history_seconds=900, max_total_bytes=2 * 10**9)
    assert (manager.history_seconds, manager.max_total_bytes) == (3600, 300 * 1024 * 1024)  # a refusal changes nothing


def test_saved_history_settings_survive_a_restart_and_a_damaged_file_is_ignored(tmp_path, monkeypatch):
    from routes import capture as routes

    path = tmp_path / "pcap-settings.json"
    monkeypatch.setattr(routes, "_SETTINGS_FILE", path)
    assert routes._saved_settings() == {}
    path.write_text('{"history_seconds": 1800, "max_total_mb": 400}')
    assert routes._saved_settings() == {"history_seconds": 1800, "max_total_mb": 400}
    for bad in ('{"history_seconds": 5, "max_total_mb": 400}', "not json", '{"history_seconds": 900}'):
        path.write_text(bad)
        assert routes._saved_settings() == {}


@pytest.mark.linux_only
def test_the_saved_settings_file_is_private_to_the_collector(tmp_path, monkeypatch):
    from routes import capture as routes

    path = tmp_path / "state" / "pcap-settings.json"
    monkeypatch.setattr(routes, "_SETTINGS_FILE", path)
    routes._save_settings(history_seconds=1800, max_total_mb=400)
    assert (path.stat().st_mode & 0o777) == 0o600 and (path.parent.stat().st_mode & 0o777) == 0o700
    path.chmod(0o644)  # a file left loose by an older version is tightened the next time it is saved
    routes._save_settings(history_seconds=900)
    assert (path.stat().st_mode & 0o777) == 0o600 and routes._saved_settings() == {"history_seconds": 900, "max_total_mb": 400}


# ── a filter chosen by the person, on top of the one the collector keeps for itself ─────────────

@pytest.mark.parametrize("expression", [
    "tcp port 443", "host 10.0.0.5 and not port 22", "(udp port 53) or (tcp port 80)", "net 192.168.0.0/16",
    "ip6 and tcp[tcpflags] & tcp-syn != 0", "vlan 100 and ether host aa:bb:cc:dd:ee:ff",
])
def test_ordinary_filters_pass_the_character_check(expression):
    assert validate_user_filter(expression, compile_check=False) == expression


@pytest.mark.parametrize("expression", [
    "port 22; reboot", "port 22 `id`", "port $(id)", "port 22\nport 80", "port 22 && echo x > /etc/y".replace("&&", ";"),
    "'port 22'", '"port 22"', "-w /tmp/x", "port 22 \\ x", "a" * 513, "port 22\x00",
])
def test_filters_that_could_carry_a_command_or_an_option_are_refused(expression):
    with pytest.raises(ValueError):
        validate_user_filter(expression, compile_check=False)


def test_a_blank_filter_means_none_and_whitespace_is_tidied():
    assert validate_user_filter("   ", compile_check=False) == ""
    assert validate_user_filter("  tcp   port  80 ", compile_check=False) == "tcp port 80"


def test_the_person_filter_is_and_ed_with_the_collector_exclusion():
    assert build_bpf_filter("port 20000", "tcp port 443") == "(tcp port 443) and not (port 20000)"
    assert build_bpf_filter("", "tcp port 443") == "(tcp port 443)"
    assert build_bpf_filter("port 20000", "") == "not (port 20000)"
    assert build_bpf_filter("", "") == ""


def test_the_next_tcpdump_uses_the_filter_and_a_double_dash_keeps_it_from_being_an_option(tmp_path):
    manager = manager_for(tmp_path, user_filter="tcp port 443")

    command = manager._build_tcpdump_command(tmp_path / "capture.pcap")

    assert command[-2:] == ["--", "(tcp port 443) and not (port 20000 or port 8000)"]


def test_applying_a_filter_is_reported_as_pending_until_a_tcpdump_that_uses_it_has_started(tmp_path, monkeypatch):
    manager = manager_for(tmp_path)
    monkeypatch.setattr("pcap.validate_user_filter", lambda expression, **_: expression)

    manager.apply_filter("tcp port 443")
    status = manager.status()

    assert status["user_filter"] == "tcp port 443"
    assert status["filter"] == "(tcp port 443) and not (port 20000 or port 8000)"
    assert status["running_filter"] is None  # nothing is recording yet, so nothing is using it


def test_a_filter_tcpdump_cannot_compile_is_refused_with_its_own_message(tmp_path, monkeypatch):
    import subprocess as sp

    class Failed:
        returncode, stderr = 1, "tcpdump: syntax error\n"

    monkeypatch.setattr("pcap.shutil.which", lambda _name: "/usr/sbin/tcpdump")
    monkeypatch.setattr("pcap.subprocess.run", lambda *_a, **_k: Failed())

    with pytest.raises(ValueError, match="syntax error"):
        validate_user_filter("tcp prot 80", interface="lo")


def test_the_saved_filter_is_kept_beside_the_history_settings_and_a_bad_one_is_dropped(tmp_path, monkeypatch):
    from routes import capture as routes

    path = tmp_path / "pcap-settings.json"
    monkeypatch.setattr(routes, "_SETTINGS_FILE", path)
    path.write_text('{"history_seconds": 1800, "max_total_mb": 400, "user_filter": "tcp port 443"}')
    assert routes._saved_user_filter() == "tcp port 443"
    assert routes._saved_settings() == {"history_seconds": 1800, "max_total_mb": 400}
    for bad in ('{"user_filter": "port 22; reboot"}', '{"user_filter": 5}', "not json"):
        path.write_text(bad)
        assert routes._saved_user_filter() == ""


def test_the_filter_route_applies_saves_and_leaves_history_settings_alone(tmp_path, monkeypatch):
    from routes import capture as routes

    path = tmp_path / "pcap-settings.json"
    path.write_text('{"history_seconds": 1800, "max_total_mb": 400}')
    monkeypatch.setattr(routes, "_SETTINGS_FILE", path)
    monkeypatch.setattr(routes.agent_config, "AGENT_TOKEN", "t")
    manager = manager_for(tmp_path)
    monkeypatch.setattr(routes, "_PCAP_MANAGER", manager)
    monkeypatch.setattr("pcap.validate_user_filter", lambda expression, **_: " ".join(expression.split()))

    reply = routes.capture_filter(routes._FilterSettings(filter="tcp  port 443"), "t")

    assert reply["user_filter"] == "tcp port 443"
    assert json.loads(path.read_text()) == {"history_seconds": 1800, "max_total_mb": 400, "user_filter": "tcp port 443"}
    routes.capture_settings(routes._HistorySettings(history_seconds=900, max_total_mb=300), "t")
    assert json.loads(path.read_text())["user_filter"] == "tcp port 443"  # saving history keeps the filter


def test_a_refused_filter_changes_nothing_and_needs_the_token(tmp_path, monkeypatch):
    from fastapi import HTTPException
    from routes import capture as routes

    monkeypatch.setattr(routes, "_SETTINGS_FILE", tmp_path / "pcap-settings.json")
    monkeypatch.setattr(routes.agent_config, "AGENT_TOKEN", "t")
    manager = manager_for(tmp_path, user_filter="tcp port 80")
    monkeypatch.setattr(routes, "_PCAP_MANAGER", manager)

    with pytest.raises(HTTPException) as refused:
        routes.capture_filter(routes._FilterSettings(filter="port 22; reboot"), "t")
    with pytest.raises(HTTPException) as no_token:
        routes.capture_filter(routes._FilterSettings(filter="tcp port 80"), None)

    assert refused.value.status_code == 422 and no_token.value.status_code == 403
    assert manager.user_filter == "tcp port 80" and not (tmp_path / "pcap-settings.json").exists()


@pytest.mark.skipif(not __import__("shutil").which("tcpdump"), reason="tcpdump is not installed")
@pytest.mark.parametrize("interface", ["any", "eth0"])
def test_real_tcpdump_accepts_a_good_filter_and_refuses_a_bad_one_without_opening_the_interface(interface):
    assert validate_user_filter("tcp port 443 and host 10.0.0.5", interface=interface) == "tcp port 443 and host 10.0.0.5"
    with pytest.raises(ValueError, match="syntax error"):
        validate_user_filter("tcp prot 80", interface=interface)


# ── host disk ────────────────────────────────────────────────────────────────

def test_evidence_waiting_to_be_fetched_counts_against_the_total_limit(tmp_path):
    manager = manager_for(tmp_path, max_total_bytes=8 * 1024 * 1024)
    manager._trimmer = Trimmer(plain_limit=100_000)

    def bulk(index):
        return [(NOW - 100 + index, tcp(b"x" * 60000, seq=1 + n * 60000, sport=42000 + index)) for n in range(40)]

    names = [add_segment(manager, 100 - n * 10, bulk(n), index=n) for n in range(3)]  # about 7 MB, under the limit
    snapshot_of(manager)  # pins a merged copy of all of it

    manager.maintain()

    assert list(manager._segments) == [names[-1]]  # history gave way; the newest minute and the evidence stay
    assert manager.files("a" * 32)


def _disk(free):
    return type("Usage", (), {"total": 100 * 2**30, "used": 0, "free": free})()


def test_capture_pauses_below_the_free_disk_floor_and_resumes_when_space_returns(tmp_path, monkeypatch):
    import pcap

    manager = manager_for(tmp_path)
    free = {"bytes": 50 * 2**30}
    monkeypatch.setattr(pcap.shutil, "disk_usage", lambda _path: _disk(free["bytes"]))
    monkeypatch.setattr(pcap, "_DISK_RETRY_SECONDS", 0.2)
    spawned = []

    def spawn():
        spawned.append(object())
        process = type("Recorder", (), {"pid": 1, "returncode": None, "poll": lambda self: None})()
        return process, manager.ring_dir / f"capture_x_{len(spawned)}.pcap", datetime.now(timezone.utc), 262144, time.monotonic()

    monkeypatch.setattr(manager, "_spawn", spawn)
    monkeypatch.setattr(manager, "_stop_process", lambda _process: None)
    monkeypatch.setattr(manager, "_register_closed_files", lambda *args, **kwargs: None)
    worker = threading.Thread(target=manager._run, daemon=True)
    worker.start()
    try:
        time.sleep(0.5)
        free["bytes"] = 10 * 2**20  # the host's disk fills up
        time.sleep(1.5)
        assert len(spawned) == 1
        status = manager.status()
        assert status["running"] is False and "free" in status["last_error"]

        free["bytes"] = 50 * 2**30
        deadline = time.monotonic() + 5
        while len(spawned) < 2 and time.monotonic() < deadline:
            time.sleep(0.05)
        assert len(spawned) == 2
    finally:
        manager._stop_event.set()
        worker.join(timeout=5)


def test_a_full_disk_does_not_erase_the_history_already_recorded(tmp_path, monkeypatch):
    import pcap

    manager = manager_for(tmp_path)
    names = [add_segment(manager, 300 - n * 60, index=n) for n in range(3)]
    monkeypatch.setattr(pcap.shutil, "disk_usage", lambda _path: _disk(10 * 2**20))

    manager.maintain()

    # Capture pauses on a full disk; what is recorded may be the only trace of whoever filled it.
    assert sorted(manager._segments) == sorted(names)
