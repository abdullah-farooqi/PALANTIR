"""YARA rules the operator supplies are run over the files rebuilt from a capture; nothing is bundled."""
import pytest
from sqlalchemy import select

pytest.importorskip("yara")  # the backend image carries it; a bare checkout may not

from core.config import settings
from core.database import get_sync_session
from core.storage import get_storage_backend
from models.pcap_analysis import PcapArtifacts, PcapDetections, PcapSeverityScores
from services import threat_feeds, yara_rules
from tests.test_pcap_forensics import _seed_run
from tests.test_pcap_pipeline import build_custom_udp_packet, make_custom_pcap
from workers.pcap_pipeline import pcap_analysis_parse_capture, pcap_analysis_score_severity

RULE = 'rule Demo_Marker : trojan { meta: description = "Demo marker" severity = "{sev}" strings: $a = "EVIL-MARKER-123" condition: $a }'


def _run(tmp_path, monkeypatch):
    packet = build_custom_udp_packet("192.168.5.10", "192.168.5.1", 40000, 9999, b"hello")
    evidence_id, _inv, run_id = _seed_run(tmp_path, monkeypatch, make_custom_pcap([packet]))
    pcap_analysis_parse_capture(evidence_id, run_id=run_id)
    return evidence_id, run_id


def _rules(files: dict[str, str]):
    folder = yara_rules.rules_dir()
    folder.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (folder / name).write_text(text)


def _file(evidence_id: int, run_id: str, name: str, body: bytes) -> str:
    key, digest = get_storage_backend().save_artifact(f"run-{run_id}", body, "bin")
    with get_sync_session() as session:
        session.add(PcapArtifacts(run_id=run_id, evidence_id=evidence_id, artifact_type="http_file", filename=name,
                                  storage_key=key, sha256=digest, size_bytes=len(body), is_complete=True))
        session.commit()
    return digest


def _findings(evidence_id: int, run_id: str) -> list[PcapDetections]:
    pcap_analysis_score_severity(evidence_id, run_id=run_id)
    with get_sync_session() as session:
        return list(session.execute(select(PcapDetections).where(
            PcapDetections.run_id == run_id, PcapDetections.category == "yara_match").order_by(PcapDetections.id)).scalars())


def test_a_file_that_matches_a_rule_is_reported_once_with_the_rule_and_the_file(tmp_path, monkeypatch):
    evidence_id, run_id = _run(tmp_path, monkeypatch)
    _rules({"demo.yar": RULE.replace("{sev}", "critical")})
    digest = _file(evidence_id, run_id, "invoice.exe", b"MZ....EVIL-MARKER-123....")
    _file(evidence_id, run_id, "invoice-again.exe", b"MZ....EVIL-MARKER-123....")  # the same file fetched twice
    _file(evidence_id, run_id, "clean.txt", b"nothing to see")

    [hit] = _findings(evidence_id, run_id)
    assert (hit.detection_type, hit.severity, hit.signature_id) == ("signature_alert", "critical", "Demo_Marker")
    assert "Demo marker" in hit.description and "invoice.exe" in hit.description
    assert hit.details["sha256"] == digest and hit.details["rule"] == "Demo_Marker" and hit.details["tags"] == ["trojan"]
    with get_sync_session() as session:
        assert session.execute(select(PcapSeverityScores.overall_severity).where(PcapSeverityScores.run_id == run_id)).scalar_one() == "critical"


def test_a_rule_without_a_severity_counts_as_high_and_a_made_up_one_is_ignored(tmp_path, monkeypatch):
    evidence_id, run_id = _run(tmp_path, monkeypatch)
    _rules({"a.yar": RULE.replace('severity = "{sev}"', "").replace("Demo_Marker", "NoSeverity"),
            "b.yar": RULE.replace("{sev}", "catastrophic").replace("Demo_Marker", "MadeUp")})
    _file(evidence_id, run_id, "x.bin", b"EVIL-MARKER-123")
    assert sorted((h.signature_id, h.severity) for h in _findings(evidence_id, run_id)) == [("MadeUp", "high"), ("NoSeverity", "high")]


def test_no_rules_means_no_findings_and_the_status_says_so(tmp_path, monkeypatch):
    evidence_id, run_id = _run(tmp_path, monkeypatch)
    _file(evidence_id, run_id, "x.bin", b"EVIL-MARKER-123")
    assert _findings(evidence_id, run_id) == []
    assert "no rules" in yara_rules.source_record()["covers"].lower()


def test_a_broken_rule_file_costs_only_that_file_and_is_named_in_the_status(tmp_path, monkeypatch):
    evidence_id, run_id = _run(tmp_path, monkeypatch)
    _rules({"broken.yar": "rule Oops { condition: $missing", "good.yar": RULE.replace("{sev}", "high")})
    _file(evidence_id, run_id, "x.bin", b"EVIL-MARKER-123")
    assert [h.signature_id for h in _findings(evidence_id, run_id)] == ["Demo_Marker"]
    record = yara_rules.source_record()
    assert "1 rule" in record["covers"] and "broken.yar" in record["covers"]


def test_files_past_the_cap_are_counted_not_silently_skipped(tmp_path, monkeypatch):
    monkeypatch.setattr(yara_rules, "MAX_FILES", 2)
    evidence_id, run_id = _run(tmp_path, monkeypatch)
    _rules({"demo.yar": RULE.replace("{sev}", "high")})
    for n in range(4):
        _file(evidence_id, run_id, f"f{n}.bin", f"EVIL-MARKER-123 {n}".encode())
    findings = _findings(evidence_id, run_id)
    assert [h.severity for h in findings].count("high") == 2
    assert any(h.severity == "info" and "2 more files" in h.description for h in findings)


@pytest.mark.asyncio
async def test_the_artifacts_list_names_the_rules_that_matched_each_file(tmp_path, monkeypatch):
    from tests.test_pcap_forensics import _client, _read_auth, _seed_run as seed

    packet = build_custom_udp_packet("192.168.5.10", "192.168.5.1", 40000, 9999, b"hello")
    evidence_id, inv_id, run_id = seed(tmp_path, monkeypatch, make_custom_pcap([packet]))
    pcap_analysis_parse_capture(evidence_id, run_id=run_id)
    _rules({"demo.yar": RULE.replace("{sev}", "high")})
    bad, clean = _file(evidence_id, run_id, "bad.exe", b"EVIL-MARKER-123"), _file(evidence_id, run_id, "ok.txt", b"fine")
    pcap_analysis_score_severity(evidence_id, run_id=run_id)
    async with _client(**_read_auth(monkeypatch)) as client:
        items = (await client.get(f"/api/v1/investigations/{inv_id}/analysis/{run_id}/collections/artifacts")).json()["items"]
    assert {i["sha256"]: i["yara_rules"] for i in items} == {bad: ["Demo_Marker"], clean: []}


def test_a_run_lists_yara_among_its_sources_only_when_rules_were_loaded(tmp_path, monkeypatch):
    from models.pcap_analysis import PcapAnalysisRuns

    def sources_of(run_id: str) -> set[str]:
        with get_sync_session() as session:
            return {s["name"] for s in session.execute(select(PcapAnalysisRuns.engine_versions).where(PcapAnalysisRuns.run_id == run_id)).scalar_one()["intel_sources"]}

    from workers.pcap_pipeline import pcap_analysis_enrich_iocs
    evidence_id, run_id = _run(tmp_path, monkeypatch)
    pcap_analysis_enrich_iocs({"evidence_id": evidence_id, "run_id": run_id}, run_id=run_id)
    assert "YARA rules" not in sources_of(run_id)
    _rules({"demo.yar": RULE.replace("{sev}", "high")})
    evidence_id, run_id = _run(tmp_path, monkeypatch)
    pcap_analysis_enrich_iocs({"evidence_id": evidence_id, "run_id": run_id}, run_id=run_id)
    assert "YARA rules" in sources_of(run_id)


@pytest.mark.parametrize("meta,expected", [('mitre_technique = "T1059.001"', "T1059.001"), ('mitre_technique = "nonsense"', None), ("", None)])
def test_a_rule_can_name_its_attack_technique(tmp_path, monkeypatch, meta, expected):
    evidence_id, run_id = _run(tmp_path, monkeypatch)
    _rules({"demo.yar": RULE.replace("{sev}", "high").replace('meta: ', f"meta: {meta} ")})
    _file(evidence_id, run_id, "invoice.exe", b"MZ....EVIL-MARKER-123....")
    [hit] = _findings(evidence_id, run_id)
    assert hit.mitre_technique == expected
