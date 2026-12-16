import gzip
import json
import struct
import subprocess
from pathlib import Path

import pytest

from ml.intake import verify

START = 1_700_000_000


def udp_frame(n: int) -> bytes:
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 32, n, 0, 64, 17, 0, bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2]))
    return b"\0" * 12 + b"\x08\x00" + ip + struct.pack("!HHHH", 40000 + n, 53, 12, 0) + b"data"


def classic(frames: list[bytes], linktype: int = 1, start: int = START) -> bytes:
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, linktype)
    for n, frame in enumerate(frames):
        out += struct.pack("<IIII", start + n, 0, len(frame), len(frame)) + frame
    return out


def pcapng(frames: list[bytes]) -> bytes:
    def block(kind: int, body: bytes) -> bytes:
        size = len(body) + 12
        return struct.pack("<II", kind, size) + body + struct.pack("<I", size)

    out = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)) + block(1, struct.pack("<HHI", 1, 0, 65535))
    for n, frame in enumerate(frames):
        stamp = (START + n) * 1_000_000
        head = struct.pack("<IIIII", 0, stamp >> 32, stamp & 0xFFFFFFFF, len(frame), len(frame))
        out += block(6, head + frame + b"\0" * (-len(frame) % 4))
    return out


FRAMES = [udp_frame(n) for n in range(3)]


@pytest.fixture
def check(tmp_path):
    def run(data: bytes, name: str = "a.pcap", **options):
        path = tmp_path / name
        path.write_bytes(data)
        options = {"dataset": "ds-0001", "source": "public"} | options
        return verify.register_capture(path, tmp_path / "register.jsonl", **options)
    return run


def rows(tmp_path: Path) -> list[dict]:
    return [json.loads(line) for line in (tmp_path / "register.jsonl").read_text().splitlines()]


@pytest.mark.parametrize("name,data", [
    ("a.pcap", classic(FRAMES)), ("a.pcapng", pcapng(FRAMES)), ("a.pcap.gz", gzip.compress(classic(FRAMES))),
])
def test_good_capture_is_accepted_and_left_unchanged(check, tmp_path, name, data):
    entry, is_new = check(data, name)
    assert is_new and (entry["status"], entry["reason"]) == ("accepted", None)
    assert (entry["packets"], entry["link_type"]) == (3, "Ethernet")
    assert entry["first_packet"] == "2023-11-14T22:13:20+00:00" and entry["last_packet"] == "2023-11-14T22:13:22+00:00"
    assert (tmp_path / name).read_bytes() == data
    assert rows(tmp_path) == [entry]


@pytest.mark.parametrize("data,reason", [
    (b"", "empty"),
    (b"this is a text file, not a capture", "not_a_capture"),
    (classic(FRAMES)[:10], "unreadable"),
    (classic(FRAMES)[:-5], "cut_off"),
    (classic(FRAMES)[:-70], "cut_off"),
    (pcapng(FRAMES)[:-5], "cut_off"),
    (classic(FRAMES, linktype=105), "unsupported_link_type"),
    (classic([]), "no_usable_packets"),
    (classic([b"\0" * 60]), "no_usable_packets"),
    (classic(FRAMES, start=100), "bad_time_range"),
])
def test_bad_capture_is_quarantined_with_its_reason(check, data, reason):
    entry, _ = check(data)
    assert (entry["status"], entry["reason"]) == ("quarantined", reason)


def test_damaged_gzip_is_quarantined_instead_of_crashing(check):
    entry, _ = check(gzip.compress(classic(FRAMES))[:-12], "a.pcap.gz")
    assert (entry["status"], entry["reason"]) == ("quarantined", "unreadable")


def test_file_over_the_size_limit_is_quarantined(check, monkeypatch):
    monkeypatch.setattr(verify, "MAX_FILE_BYTES", 50)
    assert check(classic(FRAMES))[0]["reason"] == "too_large"


def test_same_content_is_registered_once_even_under_another_name(check, tmp_path):
    first, _ = check(classic(FRAMES))
    again, is_new = check(classic(FRAMES), "copy.pcap")
    assert not is_new and again == first and len(rows(tmp_path)) == 1


def test_company_data_needs_an_agreement_and_datasets_a_neutral_id(check):
    with pytest.raises(ValueError, match="agreement"):
        check(classic(FRAMES), source="company")
    with pytest.raises(ValueError, match="ds-0001"):
        check(classic(FRAMES), dataset="some-company")
    assert check(classic(FRAMES), source="company", agreement="agr-1")[0]["agreement"] == "agr-1"


def test_command_reports_a_bad_file_through_its_exit_code(tmp_path, capsys):
    good, bad = tmp_path / "good.pcap", tmp_path / "bad.pcap"
    good.write_bytes(classic(FRAMES))
    bad.write_bytes(b"nope")
    common = ["--dataset", "ds-0001", "--source", "public", "--register", str(tmp_path / "r.jsonl")]
    assert verify.main([str(good), *common]) == 0
    assert verify.main([str(good), str(bad), *common]) == 1
    assert "not_a_capture" in capsys.readouterr().out


def test_register_is_refused_inside_the_public_repository():
    with pytest.raises(SystemExit):
        verify.main(["x.pcap", "--dataset", "ds-0001", "--source", "public", "--register", str(verify.REPO / "r.jsonl")])


def test_no_data_or_model_file_is_tracked_by_git():
    tracked = subprocess.run(["git", "ls-files"], cwd=verify.REPO, capture_output=True, text=True, check=True).stdout.split("\n")
    banned = (".pcap", ".pcapng", ".pcap.gz", ".pcap.zst", ".bz2", ".parquet", ".onnx", ".binetflow")
    assert [name for name in tracked if name.lower().endswith(banned)] == []
