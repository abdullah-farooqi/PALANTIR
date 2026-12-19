import json
import os
import struct
import subprocess
import sys

import polars as pl
import pytest

from ml.intake.pseudonymize import Pseudonymizer
from ml.intake.verify import REPO, register_capture
from ml.pipeline import reparse
from ml_features import schema
from ml_features.entity import source_features
from ml_features.rows import rows_from_capture
from tests.test_pcap_pipeline import build_custom_tcp_packet, build_custom_udp_packet
from workers.pcap import limits
from workers.pcap.extract import extract_capture

KEY = "k" * 32
CODES = Pseudonymizer(KEY)
START = 1_700_000_000
A, B, OUTSIDE, SILENT = "10.0.0.1", "10.0.0.2", "203.0.113.9", "10.0.0.77"


def question(number: int) -> bytes:
    return number.to_bytes(2, "big") + b"\x01\x00\x00\x01" + b"\x00" * 6 + b"\x04n%03d\x07example\x04test\x00\x00\x01\x00\x01" % number


def syn(at: float, src: str, dst: str, sport: int = 50000, dport: int = 80) -> tuple[float, bytes]:
    return at, build_custom_tcp_packet(src, dst, sport, dport, 100, 0, 0x02)


def pcap(packets: list[tuple[float, bytes]]) -> bytes:
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for at, frame in packets:
        out += struct.pack("<IIII", START + int(at), round(at % 1 * 1e6), len(frame), len(frame)) + frame
    return out


@pytest.fixture
def build(tmp_path, monkeypatch):
    monkeypatch.setenv("ML_PSEUDONYM_KEY", KEY)

    def run(packets, *options: str, sizes: tuple[int, ...] = (60,)):
        path = tmp_path / "c.pcap"
        if packets is not None:
            path.write_bytes(pcap(packets))
            register_capture(path, tmp_path / "register.jsonl", dataset="ds-0001", source="public")
        code = reparse.main(["--dataset", "ds-0001", "--home", "10.0.0.0/8", "--register", str(tmp_path / "register.jsonl"),
                             "--out", str(tmp_path / "out"), "--windows", *map(str, sizes), *options])
        return code, lambda kind, size=60: pl.read_parquet(tmp_path / "out" / "ds-0001" / kind / f"w{size}" / "*.parquet"), tmp_path
    return run


def test_each_window_becomes_rows_with_codes_for_names(build):
    code, table, _ = build([syn(0, A, OUTSIDE), syn(61, A, OUTSIDE, 50001), syn(62, A, B, 50002), syn(125, A, B, 50003)])
    assert code == 0
    source = table("source").filter(pl.col("host") == CODES.address(A)).sort("window_start")
    assert source["entity"].to_list() == [CODES.address(A)] * 2 and source["flows"].to_list() == [1, 2]
    assert [t.timestamp() - START for t in source["window_start"]] == [0, 60]  # the last, unfinished minute is left out
    assert tuple(source.columns[-len(schema.names("source")):]) == schema.names("source")
    assert set(source.schema[name] for name in schema.names("source")) == {pl.Float32}
    flows = table("flow")
    assert len(flows) == 3 and set(flows["src"]) == {CODES.address(A)} and set(flows["dst_port"]) == {80}


def test_a_row_is_what_the_live_code_calculates_for_the_same_packets(build, tmp_path):
    packets = [syn(n * 3 + 0.5, A, OUTSIDE, 50000 + n, 80 + n % 2) for n in range(20)]
    _, table, _ = build([*packets, syn(60.5, A, OUTSIDE)])
    alone = tmp_path / "alone.pcap"
    alone.write_bytes(pcap(packets))
    rows = rows_from_capture(extract_capture(alone))
    expected = schema.to_vector("source", source_features(rows.flows, rows.sessions, rows.dns, 60)[A])
    assert table("source").select(schema.names("source")).row(0) == tuple(expected)


def test_a_host_sees_only_its_own_traffic(build):
    asks = [(n, build_custom_udp_packet(client, OUTSIDE, 40000 + n, 53, question(n))) for n, client in enumerate((A, A, B))]
    _, table, _ = build([*asks, syn(3, A, SILENT), syn(4, OUTSIDE, B), syn(61, A, B)])
    domains = {row["host"]: row["queries"] for row in table("dns").iter_rows(named=True)}
    assert domains == {CODES.address(A): 2, CODES.address(B): 1}  # a collector on B never saw what A asked
    seen = set(table("source").select("host", "entity").iter_rows())
    assert (CODES.address(A), CODES.address(A)) in seen
    assert CODES.address(SILENT) not in {host for host, _ in seen}  # it never sent a packet, so no collector runs there
    assert CODES.address(OUTSIDE) not in {host for host, _ in seen}


def test_the_caller_is_described_in_the_view_of_the_host_it_called(build):
    _, table, _ = build([syn(1, OUTSIDE, B), (2, build_custom_tcp_packet(B, OUTSIDE, 80, 50000, 1, 101, 0x12)), syn(61, A, B)])
    assert (CODES.address(B), CODES.address(OUTSIDE)) in set(table("source").select("host", "entity").iter_rows())


def test_a_window_that_reaches_a_parser_limit_is_split_until_nothing_is_lost(build, monkeypatch):
    monkeypatch.setattr(limits, "_MAX_ARTIFACTS_PER_RUN", 6)
    asks = [(n * 2.5, build_custom_udp_packet(A, OUTSIDE, 40000 + n, 53, question(n))) for n in range(8)]  # all in the first 20 s
    _, table, path = build([*asks, syn(61, A, B)])
    dns = table("dns")
    assert dns["queries"].sum() == 8 and set(dns["window_seconds"]) == {15}
    report = json.loads(next(path.rglob("*.json")).read_text())
    assert report["sizes"]["60"]["windows_split"] == 2 and report["sizes"]["60"]["windows_lost"] == 0


def test_a_rerun_changes_nothing_and_new_settings_rebuild(build, monkeypatch):
    _, _, path = build([syn(0, A, B), syn(61, A, B)])
    files = {p: p.stat().st_mtime_ns for p in (path / "out").rglob("*") if p.is_file()}
    assert build(None)[0] == 0
    assert {p: p.stat().st_mtime_ns for p in (path / "out").rglob("*") if p.is_file()} == files
    monkeypatch.setattr(schema, "VERSION", schema.VERSION + 1)
    build(None)
    assert all(p.stat().st_mtime_ns != before for p, before in files.items())


def test_saving_in_small_pieces_gives_the_same_tables_and_leaves_nothing_behind(build, monkeypatch):
    packets = [syn(n * 7, A if n % 3 else B, OUTSIDE, 50000 + n) for n in range(30)]
    _, table, path = build(packets)
    whole = {kind: table(kind) for kind in reparse.KEYS}
    (path / "out" / "ds-0001").rename(path / "first")
    largest = []
    real = reparse.refuse_raw_names
    monkeypatch.setattr(reparse, "refuse_raw_names", lambda piece: (largest.append(piece.height), real(piece)))
    monkeypatch.setattr(reparse, "ROWS_IN_MEMORY", 4)
    assert build(None)[0] == 0
    assert all(table(kind).equals(whole[kind]) for kind in whole) and max(largest) == 4
    names = lambda root: sorted(str(p.relative_to(root)) for p in root.rglob("*"))
    assert names(path / "out" / "ds-0001") == names(path / "first")


def test_rows_come_in_the_same_order_every_time(build, tmp_path):
    packets = [syn(n * 3, f"10.0.0.{n + 1}", f"10.0.1.{n + 1}", 50000 + n) for n in range(19)]
    packets += [syn(n * 3 + 1, f"10.0.1.{n + 1}", f"10.0.0.{n + 1}", 51000 + n) for n in range(19)]
    build([*sorted(packets), syn(61, A, B)])
    files = []
    for seed in ("1", "2"):  # Python orders sets differently in every process
        out = tmp_path / seed
        subprocess.run([sys.executable, "-m", "ml.pipeline.reparse", "--dataset", "ds-0001", "--register", str(tmp_path / "register.jsonl"),
                        "--out", str(out), "--windows", "60"], cwd=REPO, env={**os.environ, "PYTHONHASHSEED": seed}, check=True, capture_output=True)
        files.append([p.read_bytes() for p in sorted(out.rglob("*.parquet"))])
    assert len(files[0]) == 4 and files[0] == files[1]


def test_a_failed_build_leaves_no_table_and_no_pieces(build, monkeypatch, capsys):
    monkeypatch.setattr(reparse, "ROWS_IN_MEMORY", 4)
    calls = []

    def refuse_the_third(_piece):
        calls.append(1)
        if len(calls) == 3:
            raise ValueError("looks real")
    monkeypatch.setattr(reparse, "refuse_raw_names", refuse_the_third)
    code, _, path = build([syn(n * 7, A, OUTSIDE, 50000 + n) for n in range(30)])
    assert code == 1 and "looks real" in capsys.readouterr().out
    assert not [p for p in (path / "out").rglob("*") if p.is_file()]


def test_captures_can_be_built_side_by_side(build, tmp_path):
    other = tmp_path / "d.pcap"
    other.write_bytes(pcap([syn(0, B, A), syn(61, B, A)]))
    register_capture(other, tmp_path / "register.jsonl", dataset="ds-0001", source="public")
    code, table, _ = build([syn(0, A, B), syn(61, A, B)], "--jobs", "2")
    assert code == 0 and table("flow")["capture"].n_unique() == 2


def test_bad_input_is_refused_with_a_reason(build, capsys, monkeypatch):
    code, _, path = build([syn(0, A, B), syn(61, A, B)], "--home", "172.16.0.0/12")
    assert code == 1 and "home network" in capsys.readouterr().out
    (path / "c.pcap").write_bytes((path / "c.pcap").read_bytes() + b"x")
    assert build(None)[0] == 1 and "changed" in capsys.readouterr().out
    assert build([syn(0, A, B), syn(5, A, B)])[0] == 1 and "shorter" in capsys.readouterr().out
    jumbled = [syn(n if n % 2 else 120 - n, A, B, 50000 + n) for n in range(120)]
    assert build(jumbled)[0] == 1 and "time order" in capsys.readouterr().out
    assert not list((path / "out").rglob("*.tmp"))


def test_a_dataset_without_accepted_captures_is_an_error(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("ML_PSEUDONYM_KEY", KEY)
    (tmp_path / "register.jsonl").write_text("")
    with pytest.raises(SystemExit):
        reparse.main(["--dataset", "ds-0009", "--home", "10.0.0.0/8", "--register", str(tmp_path / "register.jsonl")])
    assert "ds-0009" in capsys.readouterr().err


def _binetflow_row(at: float, src: str, dst: str, sport: int, dport: int, label: str) -> str:
    import datetime
    import zoneinfo
    local = datetime.datetime.fromtimestamp(START + at, tz=datetime.timezone.utc).astimezone(zoneinfo.ZoneInfo("Europe/Prague"))
    return f"{local.strftime('%Y/%m/%d %H:%M:%S.%f')},1.0,tcp,{src},{sport},->,{dst},{dport},S_,0,0,4,240,120,flow={label}"


def test_labels_are_joined_from_the_binetflow_file(build, tmp_path):
    binetflow = tmp_path / "c.binetflow"
    binetflow.write_text(
        "StartTime,Dur,Proto,SrcAddr,Sport,Dir,DstAddr,Dport,State,sTos,dTos,TotPkts,TotBytes,SrcBytes,Label\n"
        + _binetflow_row(0, A, OUTSIDE, 50000, 80, "From-Botnet-V42-TCP-Established") + "\n"
        + _binetflow_row(5, A, B, 50001, 80, "From-Normal-V42-TCP-WEB") + "\n",
        encoding="utf-8",
    )
    # the anchor packet at t=61 only pushes the capture past 60s, so window 0 counts as complete and is kept
    anchor = syn(61, A, OUTSIDE, 59999)
    code, table, _ = build([syn(0, A, OUTSIDE), syn(5, A, B, 50001), anchor], "--labels", str(binetflow))
    assert code == 0
    flow = table("flow").filter(pl.col("dst_port") != 59999).sort("first_seen")
    assert flow["label"].to_list() == ["malicious", "normal"]
    assert flow["label_source"].to_list() == ["public_gt", "public_gt"]
    source = table("source").filter((pl.col("host") == CODES.address(A)) & (pl.col("entity") == CODES.address(A)))
    assert source["label"].to_list() == ["malicious"]  # A's own outbound flows in that window include the botnet one


def test_adding_labels_to_an_already_built_capture_forces_a_rebuild(build, tmp_path):
    # the anchor at t=61 only pushes the capture past 60s so window 0 counts as complete; built once, with no --labels
    anchor = syn(61, A, OUTSIDE, 59999)
    code, table, _ = build([syn(0, A, B), anchor])
    flow = table("flow").filter(pl.col("dst_port") != 59999)
    assert code == 0 and flow["label"].to_list() == ["unknown"]
    binetflow = tmp_path / "c.binetflow"
    binetflow.write_text(
        "StartTime,Dur,Proto,SrcAddr,Sport,Dir,DstAddr,Dport,State,sTos,dTos,TotPkts,TotBytes,SrcBytes,Label\n"
        + _binetflow_row(0, A, B, 50000, 80, "From-Botnet") + "\n",
        encoding="utf-8",
    )
    code, table, _ = build(None, "--labels", str(binetflow))  # same capture, same register: only --labels is new
    flow = table("flow").filter(pl.col("dst_port") != 59999)
    assert code == 0 and flow["label"].to_list() == ["malicious"]
