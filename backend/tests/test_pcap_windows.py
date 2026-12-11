"""NTLM, SMB2 and Kerberos: who logged on where, who failed, who reached an admin share, who asked for service tickets.

No NTLM challenge, response or hash is ever read, so none can be stored."""

import shutil

import pytest
from sqlalchemy import select

from core.database import get_sync_session
from models.pcap_analysis import PcapArtifacts
from tests import l7synth
from tests.test_pcap_detections import _score
from workers.pcap import dissect, windows_auth

BLANK = dict.fromkeys(dissect._FIELDS, "")
LOGON_FAILURE, MORE_PROCESSING = "0xc000006d", "0xc0000016"


def packet(src, dst, sport, dport, **fields):
    return {**BLANK, "frame.time_epoch": "1700000000.5", "ip.src": src, "ip.dst": dst, "tcp.srcport": str(sport), "tcp.dstport": str(dport), **fields}


def ntlm(client, server, user, *, domain="CORP", host="WKS01", port=445, kind="0x00000003", stream="", msg_id=""):
    return packet(client, server, 50000, port, **{"ntlmssp.messagetype": kind, "ntlmssp.auth.username": user, "ntlmssp.auth.domain": domain,
                                                   "ntlmssp.auth.hostname": host, "tcp.stream": stream, "smb2.msg_id": msg_id,
                                                   "smb2.cmd": "1" if msg_id else "", "smb2.flags.response": "False" if msg_id else ""})


def setup_reply(server, client, status, *, response="True", stream="", msg_id=""):
    return packet(server, client, 445, 50000, **{"smb2.cmd": "1", "smb2.flags.response": response, "smb2.nt_status": status,
                                                  "tcp.stream": stream, "smb2.msg_id": msg_id})


def tree(client, server, path):
    return packet(client, server, 50000, 445, **{"smb2.cmd": "3", "smb2.flags.response": "False", "smb2.tree": path})


def kerberos(src, dst, msg_type, *, sname="", etypes="", error="", cname="", sport=40000, dport=88):
    return packet(src, dst, sport, dport, **{"kerberos.msg_type": str(msg_type), "kerberos.SNameString": sname, "kerberos.ENCTYPE": etypes,
                                              "kerberos.error_code": error, "kerberos.CNameString": cname, "kerberos.realm": "CORP.LOCAL"})


def of_type(rows, kind):
    return [i for i in dissect._artifacts(rows) if i["type"] == kind]


def test_an_ntlm_authenticate_message_is_recorded_with_who_and_where_and_nothing_secret():
    rows = [ntlm("10.0.0.5", "10.0.0.20", "alice"), ntlm("10.0.0.5", "10.0.0.20", "alice"), ntlm("10.0.0.5", "10.0.0.21", "alice")]

    found = {i["metadata"]["server"]: i["metadata"] for i in of_type(rows, "ntlm_auth")}

    assert set(found) == {"10.0.0.20", "10.0.0.21"}
    first = found["10.0.0.20"]
    assert (first["client"], first["username"], first["domain"], first["workstation"], first["protocol"], first["count"]) == \
        ("10.0.0.5", "alice", "CORP", "WKS01", "smb", 2)
    assert not [k for k in first if any(w in k for w in ("response", "hash", "challenge", "proof", "password"))]


def test_each_ntlm_logon_is_paired_with_its_own_reply_by_stream_and_message_number():
    rows = [ntlm("10.0.0.5", "10.0.0.20", "alice", stream="1", msg_id="2"), setup_reply("10.0.0.20", "10.0.0.5", "0x00000000", stream="1", msg_id="2"),
            ntlm("10.0.0.5", "10.0.0.20", "mallory", stream="2", msg_id="2"), setup_reply("10.0.0.20", "10.0.0.5", LOGON_FAILURE, stream="2", msg_id="2"),
            ntlm("10.0.0.5", "10.0.0.20", "mallory", stream="3", msg_id="2"), setup_reply("10.0.0.20", "10.0.0.5", LOGON_FAILURE, stream="3", msg_id="2"),
            setup_reply("10.0.0.20", "10.0.0.5", "0x00000000", stream="9", msg_id="2"),  # a reply nobody asked for in this capture: ignored here
            ntlm("10.0.0.5", "10.0.0.20", "carol", stream="4", msg_id="2")]  # never answered: neither ok nor failed

    users = {i["metadata"]["username"]: i["metadata"] for i in of_type(rows, "ntlm_auth")}

    assert (users["alice"]["ok"], users["alice"]["failed"]) == (1, 0)
    assert (users["mallory"]["ok"], users["mallory"]["failed"], users["mallory"]["count"]) == (0, 2, 2)
    assert (users["carol"]["ok"], users["carol"]["failed"]) == (0, 0)


def test_ntlm_negotiate_and_challenge_messages_and_anonymous_logons_are_not_recorded():
    rows = [ntlm("10.0.0.5", "10.0.0.20", "", kind="0x00000003"), ntlm("10.0.0.5", "10.0.0.20", "alice", kind="0x00000001"),
            ntlm("10.0.0.20", "10.0.0.5", "alice", kind="0x00000002")]
    assert of_type(rows, "ntlm_auth") == []


def test_ntlm_over_other_ports_names_the_service_it_travelled_on():
    rows = [ntlm("10.0.0.5", "10.0.0.30", "alice", port=80), ntlm("10.0.0.5", "10.0.0.31", "alice", port=3389), ntlm("10.0.0.5", "10.0.0.32", "alice", port=139)]
    assert sorted(i["metadata"]["protocol"] for i in of_type(rows, "ntlm_auth")) == ["http", "other", "smb"]


def test_smb_session_replies_count_successes_and_logon_failures_but_not_the_middle_of_a_logon():
    rows = [setup_reply("10.0.0.20", "10.0.0.5", MORE_PROCESSING), setup_reply("10.0.0.20", "10.0.0.5", "0x00000000"),
            setup_reply("10.0.0.20", "10.0.0.5", LOGON_FAILURE), setup_reply("10.0.0.20", "10.0.0.5", "3221225581"),  # the same status in decimal
            setup_reply("10.0.0.20", "10.0.0.5", "0xc0000234"),  # account locked out
            setup_reply("10.0.0.20", "10.0.0.5", LOGON_FAILURE, response="False"),  # a request, not a reply: nothing to learn
            setup_reply("10.0.0.20", "10.0.0.5", "0xc00000bb")]  # some unrelated error

    [session] = [i["metadata"] for i in of_type(rows, "smb_session")]

    assert (session["client"], session["server"], session["ok"], session["failed"]) == ("10.0.0.5", "10.0.0.20", 1, 3)
    assert "0xc000006d" in session["statuses"]


def test_admin_shares_are_recorded_but_ordinary_shares_and_ipc_are_not():
    rows = [tree("10.0.0.5", "10.0.0.20", "\\\\10.0.0.20\\ADMIN$"), tree("10.0.0.5", "10.0.0.20", "\\\\\\\\10.0.0.20\\\\C$"),  # tshark doubles the slashes
            tree("10.0.0.5", "10.0.0.20", "\\\\10.0.0.20\\Data"), tree("10.0.0.5", "10.0.0.20", "\\\\10.0.0.20\\IPC$"), tree("10.0.0.6", "10.0.0.20", "")]

    sessions = {i["metadata"]["client"]: i["metadata"] for i in of_type(rows, "smb_session")}

    assert sorted(sessions["10.0.0.5"]["admin_shares"]) == ["ADMIN$", "C$"]
    assert "10.0.0.6" not in sessions


def test_kerberos_counts_requests_failures_and_rc4_only_service_tickets_per_client():
    rows = [kerberos("10.0.0.5", "10.0.0.10", 10, cname="alice"),
            kerberos("10.0.0.5", "10.0.0.10", 12, sname="MSSQLSvc|db01.corp.local:1433", etypes="23"),
            kerberos("10.0.0.5", "10.0.0.10", 12, sname="HTTP|web01.corp.local", etypes="23"),
            kerberos("10.0.0.5", "10.0.0.10", 12, sname="cifs|fs01.corp.local", etypes="18|17|23"),  # an ordinary client offers AES first
            kerberos("10.0.0.5", "10.0.0.10", 12, sname="krbtgt|CORP.LOCAL", etypes="23"),  # renewing a ticket-granting ticket is normal
            kerberos("10.0.0.10", "10.0.0.5", 30, error="6", cname="nosuchuser", sport=88, dport=40000)]

    [activity] = [i["metadata"] for i in of_type(rows, "kerberos_activity")]

    assert (activity["client"], activity["kdc"], activity["as_requests"], activity["tgs_requests"]) == ("10.0.0.5", "10.0.0.10", 1, 3)
    assert sorted(activity["rc4_only_services"]) == ["HTTP/web01.corp.local", "MSSQLSvc/db01.corp.local:1433"]
    assert activity["errors"] == {"6": 1} and activity["error_users"] == ["nosuchuser"]


def test_the_tables_are_bounded_so_a_flood_cannot_grow_without_limit():
    rows = [ntlm(f"10.{n >> 8 & 255}.{n & 255}.1", "10.0.0.20", f"user{n}") for n in range(8_000)]
    assert len(of_type(rows, "ntlm_auth")) <= windows_auth._MAX_TABLE
    rows = [kerberos("10.0.0.5", "10.0.0.10", 12, sname=f"svc|host{n}.corp.local", etypes="23") for n in range(5_000)]
    [activity] = [i["metadata"] for i in of_type(rows, "kerberos_activity")]
    assert len(activity["rc4_only_services"]) <= windows_auth._MAX_SERVICES and activity["tgs_requests"] == 5_000


def test_hostile_windows_rows_never_raise():
    junk = ["", "x" * 5000, "0x", "-1", "99999999999999999999", "\x00", "a|b|c|d|e|f|g", "\\\\\\\\", "True", "not an ip"]
    rows = [packet("10.0.0.5", "10.0.0.6", 1, 2, **{f: j}) for j in junk for f in ("ntlmssp.messagetype", "smb2.cmd", "smb2.nt_status", "smb2.tree",
                                                                                       "kerberos.msg_type", "kerberos.error_code", "kerberos.ENCTYPE")]
    rows += [packet(j, j, 1, 2, **{"ntlmssp.messagetype": "3", "ntlmssp.auth.username": j}) for j in junk]
    list(dissect._artifacts(rows))


# ── real tshark over bytes built with scapy's SMB2 / NTLM / Kerberos layers ─────────────────────────

@pytest.mark.skipif(not shutil.which("tshark"), reason="tshark is not installed")
def test_real_tshark_reads_smb_logons_admin_shares_and_kerberos(tmp_path):
    from scapy.all import Ether, IP, UDP, wrpcap
    packets = (l7synth.tcp_flow("10.0.0.5", "10.0.0.20", 50001, 445, l7synth.smb_logon("alice", True, share="ADMIN$"))
               + l7synth.tcp_flow("10.0.0.5", "10.0.0.21", 50002, 445, l7synth.smb_logon("mallory", False)))
    for user in ("svc1", "svc2"):
        packets.append(Ether() / IP(src="10.0.0.5", dst="10.0.0.10") / UDP(sport=40000, dport=88) / l7synth.krb_tgs_req("MSSQLSvc", f"{user}.corp.local", etypes=(23,)))
    packets.append(Ether() / IP(src="10.0.0.5", dst="10.0.0.10") / UDP(sport=40000, dport=88) / l7synth.krb_tgs_req("cifs", "fs01.corp.local"))
    packets.append(Ether() / IP(src="10.0.0.10", dst="10.0.0.5") / UDP(sport=88, dport=40000) / l7synth.krb_error(6, "nosuchuser"))
    capture = tmp_path / "windows.pcap"
    wrpcap(str(capture), packets)

    items = dissect.dissect(capture, 60)

    ntlm_logons = {(i["metadata"]["server"], i["metadata"]["username"], i["metadata"]["domain"], i["metadata"]["workstation"]) for i in items if i["type"] == "ntlm_auth"}
    assert ntlm_logons == {("10.0.0.20", "alice", "CORP", "WKS01"), ("10.0.0.21", "mallory", "CORP", "WKS01")}
    outcome = {i["metadata"]["username"]: (i["metadata"]["ok"], i["metadata"]["failed"]) for i in items if i["type"] == "ntlm_auth"}
    assert outcome == {"alice": (1, 0), "mallory": (0, 1)}  # each logon matched to its own reply by tshark's stream and message numbers
    sessions = {i["metadata"]["server"]: i["metadata"] for i in items if i["type"] == "smb_session"}
    assert (sessions["10.0.0.20"]["ok"], sessions["10.0.0.20"]["failed"], sessions["10.0.0.20"]["admin_shares"]) == (1, 0, ["ADMIN$"])
    assert (sessions["10.0.0.21"]["ok"], sessions["10.0.0.21"]["failed"]) == (0, 1)
    [kerb] = [i["metadata"] for i in items if i["type"] == "kerberos_activity"]
    assert sorted(kerb["rc4_only_services"]) == ["MSSQLSvc/svc1.corp.local", "MSSQLSvc/svc2.corp.local"]
    assert kerb["tgs_requests"] == 3 and kerb["errors"] == {"6": 1} and kerb["error_users"] == ["nosuchuser"]


# ── detections ─────────────────────────────────────────────────────────────────────────────────────

def _smb_session(ev, run, client, server, *, ok=0, failed=0, admin=()):
    return PcapArtifacts(run_id=run, evidence_id=ev, artifact_type="smb_session", source_protocol="smb", is_complete=True,
                         metadata_json={"client": client, "server": server, "ok": ok, "failed": failed, "statuses": ["0xc000006d"] if failed else [],
                                        "admin_shares": list(admin), "first_seen": "1.0", "last_seen": "2.0"})


def _ntlm(ev, run, client, server, user, *, ok=0, failed=1):
    return PcapArtifacts(run_id=run, evidence_id=ev, artifact_type="ntlm_auth", source_protocol="smb", is_complete=True,
                         metadata_json={"client": client, "server": server, "username": user, "domain": "CORP", "workstation": "WKS01",
                                        "protocol": "smb", "count": ok + failed, "ok": ok, "failed": failed, "first_seen": "1.0", "last_seen": "2.0"})


def _kerberos(ev, run, client, *, services=(), errors=None, users=()):
    return PcapArtifacts(run_id=run, evidence_id=ev, artifact_type="kerberos_activity", source_protocol="kerberos", is_complete=True,
                         metadata_json={"client": client, "kdc": "10.0.0.10", "as_requests": 1, "tgs_requests": len(services), "rc4_only_services": list(services),
                                        "errors": errors or {}, "error_users": list(users), "first_seen": "1.0", "last_seen": "2.0"})


def test_ten_failed_logons_from_one_host_are_flagged_and_nine_are_not(tmp_path, monkeypatch):
    _run, (_s, found) = _score(tmp_path, monkeypatch, lambda ev, run: [
        _smb_session(ev, run, "10.0.0.5", "10.0.0.20", failed=5), _smb_session(ev, run, "10.0.0.5", "10.0.0.21", failed=4)])
    assert found == []

    _run, (score, found) = _score(tmp_path, monkeypatch, lambda ev, run: [
        _smb_session(ev, run, "10.0.0.5", "10.0.0.20", failed=5), _smb_session(ev, run, "10.0.0.5", "10.0.0.21", failed=5)]
        + [_ntlm(ev, run, "10.0.0.5", "10.0.0.20", f"user{n}") for n in range(6)])

    assert found == [("smb_auth_failures", "medium")]
    title = score.top_risk_factors[0]["title"]
    assert "10 failed Windows logons from 10.0.0.5" in title and "6 different user names" in title and "password spraying" in title


def test_only_the_accounts_that_failed_count_as_tried_so_a_busy_admin_is_not_called_a_sprayer(tmp_path, monkeypatch):
    _run, (score, found) = _score(tmp_path, monkeypatch, lambda ev, run: [
        _smb_session(ev, run, "10.0.0.5", "10.0.0.20", failed=10, ok=4), _ntlm(ev, run, "10.0.0.5", "10.0.0.20", "typo-user", failed=10),
        *[_ntlm(ev, run, "10.0.0.5", "10.0.0.20", f"admin{n}", ok=1, failed=0) for n in range(6)]])  # six accounts that logged on fine
    assert found == [("smb_auth_failures", "medium")]
    title = score.top_risk_factors[0]["title"]
    assert "password guessing" in title and "typo-user" in title and "spraying" not in title and "admin0" not in title


def test_one_account_failing_many_times_reads_as_password_guessing(tmp_path, monkeypatch):
    _run, (score, found) = _score(tmp_path, monkeypatch, lambda ev, run: [
        _smb_session(ev, run, "10.0.0.5", "10.0.0.20", failed=12), _ntlm(ev, run, "10.0.0.5", "10.0.0.20", "administrator")])
    assert found == [("smb_auth_failures", "medium")]
    assert "password guessing" in score.top_risk_factors[0]["title"] and "administrator" in score.top_risk_factors[0]["title"]


def test_one_host_logging_on_to_five_servers_is_possible_lateral_movement_four_is_not(tmp_path, monkeypatch):
    _run, (_s, found) = _score(tmp_path, monkeypatch, lambda ev, run: [_smb_session(ev, run, "10.0.0.5", f"10.0.1.{n}", ok=1) for n in range(4)])
    assert found == []

    _run, (score, found) = _score(tmp_path, monkeypatch, lambda ev, run: [_smb_session(ev, run, "10.0.0.5", f"10.0.1.{n}", ok=1) for n in range(5)])
    assert found == [("lateral_movement", "medium")]
    assert "10.0.0.5 logged on to 5 different servers over SMB" in score.top_risk_factors[0]["title"]


def test_an_admin_share_is_a_lead_that_adds_no_points_by_itself(tmp_path, monkeypatch):
    _run, (score, found) = _score(tmp_path, monkeypatch, lambda ev, run: [_smb_session(ev, run, "10.0.0.5", "10.0.0.20", ok=1, admin=["ADMIN$", "C$"])])
    assert found == [("admin_share_access", "low")]
    assert float(score.overall_score) < 4.0 and "ADMIN$" in score.top_risk_factors[0]["title"]


def test_five_rc4_only_service_ticket_requests_are_possible_kerberoasting_four_are_not(tmp_path, monkeypatch):
    four = [f"MSSQLSvc/db{n}.corp.local" for n in range(4)]
    _run, (_s, found) = _score(tmp_path, monkeypatch, lambda ev, run: [_kerberos(ev, run, "10.0.0.5", services=four)])
    assert found == []

    _run, (score, found) = _score(tmp_path, monkeypatch, lambda ev, run: [_kerberos(ev, run, "10.0.0.5", services=four + ["HTTP/web.corp.local"])])
    assert found == [("kerberoasting", "medium")]
    assert "5 service tickets" in score.top_risk_factors[0]["title"] and "RC4" in score.top_risk_factors[0]["title"]


def test_ten_kerberos_login_errors_are_flagged_and_other_errors_are_not_counted(tmp_path, monkeypatch):
    _run, (_s, found) = _score(tmp_path, monkeypatch, lambda ev, run: [_kerberos(ev, run, "10.0.0.5", errors={"6": 5, "24": 4, "25": 40, "7": 40})])
    assert found == []  # 9 login failures; PREAUTH_REQUIRED (25) is how normal logons start

    _run, (score, found) = _score(tmp_path, monkeypatch, lambda ev, run: [_kerberos(ev, run, "10.0.0.5", errors={"6": 5, "24": 5}, users=["a", "b"])])
    assert found == [("kerberos_failures", "medium")]
    assert "10 failed Kerberos logons from 10.0.0.5" in score.top_risk_factors[0]["title"]
