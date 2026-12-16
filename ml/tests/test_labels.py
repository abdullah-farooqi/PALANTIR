from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

import pytest

from ml.pipeline.labels import BinetflowIndex, reduce_categories

_CTU13_TZ = ZoneInfo("Europe/Prague")

START = datetime(2011, 8, 10, 9, 46, 53, tzinfo=timezone.utc)
A, B, C = "10.0.0.1", "10.0.0.2", "10.0.0.3"


def write(tmp_path, rows: list[str]):
    header = "StartTime,Dur,Proto,SrcAddr,Sport,Dir,DstAddr,Dport,State,sTos,dTos,TotPkts,TotBytes,SrcBytes,Label\n"
    path = tmp_path / "c.binetflow"
    path.write_text(header + "\n".join(rows) + "\n", encoding="utf-8")
    return BinetflowIndex.load(path)


def row(at: float, src: str, dst: str, sport: int, dport: int, proto: str, label: str, dur: float = 1.0) -> str:
    when = (START + timedelta(seconds=at)).astimezone(_CTU13_TZ).strftime("%Y/%m/%d %H:%M:%S.%f")
    return f"{when},{dur},{proto},{src},{sport},->,{dst},{dport},S_,0,0,4,240,120,flow={label}"


def test_botnet_label_becomes_malicious(tmp_path):
    index = write(tmp_path, [row(0, A, B, 50000, 80, "tcp", "From-Botnet-V42-TCP-Established")])
    assert index.category(A, B, 50000, 80, "tcp", START, START + timedelta(seconds=1)) == "malicious"


def test_normal_label_becomes_normal(tmp_path):
    index = write(tmp_path, [row(0, A, B, 50000, 80, "tcp", "From-Normal-V42-TCP-WEB")])
    assert index.category(A, B, 50000, 80, "tcp", START, START + timedelta(seconds=1)) == "normal"


def test_background_label_stays_background(tmp_path):
    index = write(tmp_path, [row(0, A, B, 50000, 80, "tcp", "Background-TCP-Attempt")])
    assert index.category(A, B, 50000, 80, "tcp", START, START + timedelta(seconds=1)) == "background"


def test_no_matching_record_is_unknown(tmp_path):
    index = write(tmp_path, [row(0, A, B, 50000, 80, "tcp", "Normal")])
    assert index.category(A, C, 50000, 80, "tcp", START, START + timedelta(seconds=1)) == "unknown"


def test_reversed_direction_still_matches(tmp_path):
    index = write(tmp_path, [row(0, A, B, 50000, 80, "tcp", "From-Botnet")])
    assert index.category(B, A, 80, 50000, "tcp", START, START + timedelta(seconds=1)) == "malicious"


def test_time_far_outside_every_candidate_is_unknown(tmp_path):
    index = write(tmp_path, [row(0, A, B, 50000, 80, "tcp", "From-Botnet", dur=1.0)])
    late = START + timedelta(seconds=120)
    assert index.category(A, B, 50000, 80, "tcp", late, late + timedelta(seconds=1)) == "unknown"


def test_largest_overlap_wins_among_several_candidates(tmp_path):
    index = write(tmp_path, [
        row(0, A, B, 50000, 80, "tcp", "Normal", dur=1.0),
        row(10, A, B, 50000, 80, "tcp", "From-Botnet", dur=5.0),
    ])
    assert index.category(A, B, 50000, 80, "tcp", START + timedelta(seconds=11), START + timedelta(seconds=14)) == "malicious"


def test_icmp_hex_type_code_is_not_mistaken_for_a_port(tmp_path):
    header = "StartTime,Dur,Proto,SrcAddr,Sport,Dir,DstAddr,Dport,State,sTos,dTos,TotPkts,TotBytes,SrcBytes,Label\n"
    when = START.astimezone(_CTU13_TZ).strftime("%Y/%m/%d %H:%M:%S.%f")
    path = tmp_path / "c.binetflow"
    path.write_text(f"{header}{when},0.1,icmp,{A},0x0303,->,{B},0x0000,ECO,0,0,2,120,60,flow=Background\n", encoding="utf-8")
    index = BinetflowIndex.load(path)
    assert index.category(A, B, None, None, "icmp", START, START + timedelta(seconds=1)) == "background"


@pytest.mark.parametrize("categories,expected", [
    (["normal", "background"], "normal"),
    (["background", "malicious", "normal"], "malicious"),
    (["unknown", "background"], "background"),
    (["unknown"], "unknown"),
    ([], "unknown"),
])
def test_reduce_categories_picks_the_worst_present(categories, expected):
    assert reduce_categories(categories) == expected
