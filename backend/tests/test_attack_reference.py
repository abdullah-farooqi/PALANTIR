"""Every finding that names an attacker technique uses a valid ATT&CK id, from its own source or a conservative default."""
import pytest

from services.attack_reference import ATTACK, DEFAULT_TECHNIQUE, technique_of
from workers.pcap.rule_match import parse_rules

ET_RULE = ('alert dns $HOME_NET any -> any any (msg:"ET MALWARE Demo Domain"; dns.query; content:"evil.example"; nocase; '
           'classtype:trojan-activity; sid:9000001; rev:1; metadata:signature_severity Major, mitre_tactic_id TA0011, '
           'mitre_technique_id {technique}, mitre_technique_name Application_Layer_Protocol;)')


def test_the_defaults_name_techniques_the_report_can_explain():
    assert DEFAULT_TECHNIQUE and all(code in ATTACK for code in DEFAULT_TECHNIQUE.values())


@pytest.mark.parametrize("value,expected", [("T1071", "T1071"), (" T1071.004 ", "T1071.004"), ("t1071", None),
                                            ("T107", None), ("TA0011", None), ("T1071.4", None), (None, None), (1071, None)])
def test_only_well_formed_technique_ids_are_accepted(value, expected):
    assert technique_of(value) == expected


@pytest.mark.parametrize("technique,expected", [("T1071", "T1071"), ("T1568.002", "T1568.002")])
def test_a_rule_keeps_the_technique_its_author_gave_it(technique, expected):
    [rule], _ = parse_rules(ET_RULE.replace("{technique}", technique))
    assert rule.technique == expected


def test_a_rule_without_a_technique_has_none():
    [rule], _ = parse_rules(ET_RULE.replace("mitre_technique_id {technique}, ", ""))
    assert rule.technique is None


def test_findings_from_the_threat_lists_carry_the_default_technique(tmp_path, monkeypatch):
    from sqlalchemy import select
    from core.database import get_sync_session
    from models.pcap_analysis import PcapDetections
    from tests.test_threat_indicators import JA3_DRIDEX, SHA256_BAD, SSLBL_JA3, THREATFOX, _iocs, scored, with_flow

    def build(ev, run):
        _iocs("domain", "j.belandafc.org")(ev, run)
        _iocs("sha256", SHA256_BAD)(ev, run)
        return [with_flow(ev, run, "tls_ja3", {"ja3_hash": JA3_DRIDEX})]

    run, _score, _found = scored(tmp_path, monkeypatch, build, lists=[("threatfox.list", THREATFOX), ("sslbl_ja3.list", SSLBL_JA3)])
    with get_sync_session() as session:
        tagged = dict(session.execute(select(PcapDetections.category, PcapDetections.mitre_technique).where(PcapDetections.run_id == run)).all())
    assert tagged == {"known_bad_domain": "T1071", "known_malware": "T1105", "known_bad_tls_fingerprint": "T1573"}
