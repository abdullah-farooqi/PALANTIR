"""Behaviour found in one analysed capture, stored as pcap_detections rows.

Every rule is a threshold on what the earlier stages stored, so each finding can be
checked by hand in the Sessions, Connections, Artifacts and IOCs tabs.
"""

from __future__ import annotations

import ipaddress
import math
import statistics
from collections import Counter
from datetime import datetime
from typing import Any

from sqlalchemy import and_, func, or_, select

from models.pcap_analysis import PcapArtifacts, PcapCveMatches, PcapDetections, PcapFlows, PcapIocs, TcpSessions
from core.storage import get_storage_backend
from services import yara_rules
from services.attack_reference import DEFAULT_TECHNIQUE, technique_of
from services.detection_rules import load_rules
from services.pcap_views import internal_traffic
from workers.pcap import certs
from workers.pcap.fingerprints import fingerprint_detections

# Connection attempts that never completed. Sessions joined mid-stream are not attempts.
FAILED_ATTEMPT = or_(
    TcpSessions.state == "half_open",
    and_(TcpSessions.state == "open", TcpSessions.client_isn.is_not(None)),
    # Refused: the SYN was answered with a reset, as at a closed port.
    and_(TcpSessions.state == "reset", TcpSessions.client_isn.is_not(None), TcpSessions.handshake_complete.is_(False)),
)


def is_failed_attempt(session: dict[str, Any]) -> bool:
    """FAILED_ATTEMPT for a row in memory. A test compares the two on every combination."""
    started = session["client_isn"] is not None
    return session["state"] == "half_open" or (session["state"] == "open" and started) \
        or (session["state"] == "reset" and started and not session["handshake_complete"])


# The overall score a run cannot fall below once it holds a finding of this severity.
SEVERITY_FLOOR = {"medium": 4.0, "high": 7.0, "critical": 9.0}

FLOOD_MIN_ATTEMPTS, FLOOD_MIN_RATE = 500, 100.0  # failed attempts at one service, and per second
DATAGRAM_FLOOD_MIN_PACKETS, DATAGRAM_FLOOD_MIN_RATE = 5000, 500.0
SCAN_MIN_TARGETS = 20  # distinct ports, or hosts, one source failed to reach
PER_RULE = 50

SMB_FAILURES_MIN = 10        # failed Windows logons from one host before it reads as guessing
SMB_SPRAY_USERS = 5          # distinct user names among them that make it spraying rather than guessing
LATERAL_SERVERS_MIN = 5      # servers one host logged on to over SMB
ROAST_SERVICES_MIN = 5       # service tickets requested with RC4 only
KERBEROS_FAILURES_MIN = 10   # unknown-user / wrong-password replies sent to one host
_KERBEROS_LOGON_ERRORS = ("6", "18", "24")  # client unknown, account revoked, pre-authentication failed. 25 starts every normal logon
BEACON_MIN_CALLS, BEACON_MAX_JITTER, BEACON_MIN_PERIOD = 8, 0.15, 5.0  # calls, spread as a share of the period, seconds
BEACON_EXPECTED_PORTS = {53, 123, 5353, 67, 68, 137, 138, 1900}  # clocks, names and discovery repeat by design
ICMP_TUNNEL_MIN_PACKETS, ICMP_TUNNEL_MIN_AVG_BYTES, ICMP_TUNNEL_MIN_BYTES = 20, 200, 25_000  # a ping is ~84 bytes; the byte floor keeps stray ICMP errors from tipping a few big pings over
# Encoded data in a DNS label sits near 4 bits a character, words near 3 (dnsink uses 3.5 for labels of 20+). Hex runs
# lower (3.3-3.8 at 32 characters), so a digit and no hyphen are required instead of a higher bar.
DNS_LABEL_MIN_LENGTH, DNS_LABEL_MIN_ENTROPY, DNS_TUNNEL_MIN_NAMES, DNS_TXT_MIN_NAMES = 20, 3.2, 10, 20
DNS_TXT_TYPES = {16, 10}  # TXT and NULL carry arbitrary bytes
_SECOND_LEVEL = {"co", "com", "org", "net", "gov", "ac", "edu", "or", "ne"}  # shortcut: no public-suffix list, add one if misreads show up

WEAK_RSA_BITS = 2048          # below this a key can be factored with modest resources
WEAK_SIGNATURES = {"md5", "sha1"}  # collisions are practical for both
_DAY = 86_400

EXECUTABLE_TYPES = {"application/x-dosexec", "application/x-executable"}
EXECUTABLE_EXTENSIONS = {"exe", "dll", "scr", "com", "pif", "cpl", "msi", "bat", "cmd", "ps1", "vbs", "js", "jar",
                         "hta", "lnk", "elf", "bin", "so", "run", "sh", "appimage"}
DOCUMENT_EXTENSIONS = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "rtf", "txt", "csv", "jpg", "jpeg",
                       "png", "gif", "mp3", "mp4", "zip"}

_TABS = {"syn_flood": "sessions", "port_scan": "sessions", "datagram_flood": "connections",
         "disguised_executable": "artifacts", "exploit_attempt": "cve_matches", "known_malware": "iocs", "threat_list_contact": "iocs",
         "dns_tunnelling": "artifacts", "stealth_scan": "connections", "icmp_tunnelling": "connections", "beaconing": "connections",
         "cleartext_credentials": "artifacts", "arp_spoofing": "artifacts", "rogue_dhcp": "artifacts",
         "smb_auth_failures": "artifacts", "lateral_movement": "artifacts", "admin_share_access": "artifacts", "kerberoasting": "artifacts",
         "kerberos_failures": "artifacts", "expired_certificate": "artifacts", "self_signed_certificate": "artifacts",
         "certificate_name_mismatch": "artifacts", "weak_certificate": "artifacts", "known_bad_tls_fingerprint": "artifacts",
         "known_bad_certificate": "artifacts", "known_bad_domain": "iocs", "rule_match": "detections",
         "yara_match": "artifacts"}


MAX_RULE_ALERTS, MAX_NAME_RECORDS = 200, 100_000


def floor(severity: str) -> float:
    return SEVERITY_FLOOR.get(severity, 0.0)


def risk_factor(detection: PcapDetections, points: int) -> dict[str, Any]:
    return {"severity": detection.severity, "title": detection.description, "points": points,
            "target_tab": _TABS.get(detection.category, "overview")}


def _entropy(text: str) -> float:
    return -sum(n / len(text) * math.log2(n / len(text)) for n in Counter(text).values())


def _parent_domain(name: str) -> str:
    labels = name.lower().rstrip(".").split(".")
    keep = 3 if len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL else 2
    return ".".join(labels[-keep:])


def dns_tunnel_suspects(queries: list[tuple[str, int]]) -> dict[str, str]:
    """Parent domain -> why, for domains whose many distinct names look like carried data, not hosts."""
    names: dict[str, set[str]] = {}
    encoded: dict[str, set[str]] = {}
    txt: dict[str, set[str]] = {}
    for name, qtype in queries:
        parent = _parent_domain(name)
        names.setdefault(parent, set()).add(name.lower())
        label = name.split(".")[0]
        if len(label) >= DNS_LABEL_MIN_LENGTH and "-" not in label and any(c.isdigit() for c in label) \
                and _entropy(label.lower()) >= DNS_LABEL_MIN_ENTROPY:
            encoded.setdefault(parent, set()).add(name.lower())
        if qtype in DNS_TXT_TYPES:
            txt.setdefault(parent, set()).add(name.lower())
    found: dict[str, str] = {}
    for parent in names:
        if len(encoded.get(parent, ())) >= DNS_TUNNEL_MIN_NAMES:
            found[parent] = f"{len(encoded[parent]):,} distinct names with long, random-looking labels (encoded data looks like this)"
        elif len(txt.get(parent, ())) >= DNS_TXT_MIN_NAMES:
            found[parent] = f"{len(txt[parent]):,} distinct names looked up as TXT/NULL records, which can carry arbitrary data"
    return found


def stealth_scan_kind(flags: dict[str, int] | None, answered: bool = False) -> str | None:
    """Name a probe by its TCP flags: ones no real connection starts with.

    Flow flags count both directions. A closed port answers with a reset (often RST+ACK), so for an answered
    probe those two are the reply, and a flow without a reset is not a probe at all.
    """
    on = {name for name, count in (flags or {}).items() if count}
    if answered:
        if "RST" not in on:
            return None
        on -= {"RST", "ACK"}
    if not on:
        return "NULL"
    if on == {"FIN", "PSH", "URG"}:
        return "XMAS"
    if on == {"FIN"}:
        return "FIN"
    return None


def call_regularity(times: list[float]) -> tuple[float, float] | None:
    """(usual gap between calls, how far gaps stray from it as a share of it); None with too few calls or too short a gap."""
    gaps = [b - a for a, b in zip(sorted(times), sorted(times)[1:])]
    if len(gaps) < BEACON_MIN_CALLS - 1:
        return None
    period = statistics.median(gaps)
    spread = statistics.median(abs(gap - period) for gap in gaps)  # robust to the odd missed call
    return (period, spread / period) if period >= BEACON_MIN_PERIOD else None


def beacon_period(times: list[float]) -> float | None:
    """The call interval when the gaps are steady enough to be a timer, not a person; else None."""
    timing = call_regularity(times)
    return timing[0] if timing and timing[1] <= BEACON_MAX_JITTER else None


def disguise(filename: str | None, detected_type: str | None) -> str | None:
    """Why a carved file's name hides that it is a program, or None."""
    parts = (filename or "").lower().rsplit("/", 1)[-1].split(".")
    extension = parts[-1] if len(parts) > 1 else ""
    if detected_type in EXECUTABLE_TYPES and extension and extension not in EXECUTABLE_EXTENSIONS:
        return f"is a program named as a .{extension} file"
    if extension in EXECUTABLE_EXTENSIONS and len(parts) > 2 and parts[-2] in DOCUMENT_EXTENSIONS:
        return f"is a .{extension} program named to look like a .{parts[-2]} file"
    return None


def _seconds(start: datetime | None, end: datetime | None) -> float:
    return (end - start).total_seconds() if start and end else 0.0


def _metadata(session: Any, run_id: str, kind: str, limit: int = 20_000) -> list[dict[str, Any]]:
    rows = session.execute(select(PcapArtifacts.metadata_json).where(
        PcapArtifacts.run_id == run_id, PcapArtifacts.artifact_type == kind).order_by(PcapArtifacts.id).limit(limit))
    return [meta for (meta,) in rows if isinstance(meta, dict)]


def _windows_detections(session: Any, run_id: str, add: Any) -> None:
    """Guessing, spraying, lateral movement, admin shares and Kerberos abuse, from the NTLM, SMB and Kerberos records."""
    sessions = _metadata(session, run_id, "smb_session")
    users_by_client: dict[str, set[str]] = {}  # only the accounts whose logon was refused: a name that got in was not "tried"
    for meta in _metadata(session, run_id, "ntlm_auth"):
        if int(meta.get("failed") or 0):
            users_by_client.setdefault(str(meta.get("client")), set()).add(str(meta.get("username")))
    failed: dict[str, int] = {}
    reached: dict[str, set[str]] = {}
    for meta in sessions:
        client = str(meta.get("client"))
        failed[client] = failed.get(client, 0) + int(meta.get("failed") or 0)
        if int(meta.get("ok") or 0):
            reached.setdefault(client, set()).add(str(meta.get("server")))
    for client, count in sorted(failed.items(), key=lambda item: -item[1])[:PER_RULE]:
        if count < SMB_FAILURES_MIN:
            continue
        users = sorted(users_by_client.get(client, ()))
        shown = ", ".join(users[:5]) + ("…" if len(users) > 5 else "")
        what = (f"{len(users)} different user names ({shown}): password spraying" if len(users) >= SMB_SPRAY_USERS
                else f"{shown or 'an account the capture does not name'}: password guessing")
        add("smb_auth_failures", "medium", f"{count} failed Windows logons from {client} over SMB, trying {what}", confidence="medium",
            mitre_technique="T1110.003", src_ip=client, details={"failed": count, "users": users[:20]})
    for client, servers in sorted(reached.items(), key=lambda item: -len(item[1]))[:PER_RULE]:
        if len(servers) >= LATERAL_SERVERS_MIN:
            add("lateral_movement", "medium", f"Possible lateral movement: {client} logged on to {len(servers)} different servers over SMB "
                f"({', '.join(sorted(servers)[:5])}{'…' if len(servers) > 5 else ''}). A workstation normally talks to a few file servers", confidence="medium",
                mitre_technique="T1021.002", src_ip=client, details={"servers": sorted(servers)[:20]})
    for meta in sessions:
        shares = [str(name) for name in meta.get("admin_shares") or []]
        if shares:
            add("admin_share_access", "low", f"{meta.get('client')} opened the administrative share {', '.join(shares)} on {meta.get('server')}. "
                f"Admins and tools such as PsExec do this; check that it was expected", confidence="low", mitre_technique="T1021.002",
                src_ip=str(meta.get("client")), dst_ip=str(meta.get("server")), details={"shares": shares})
    kerberos = _metadata(session, run_id, "kerberos_activity")
    for meta in kerberos:
        services = [str(name) for name in meta.get("rc4_only_services") or []]
        if len(services) >= ROAST_SERVICES_MIN:
            add("kerberoasting", "medium", f"Possible Kerberoasting: {meta.get('client')} asked for {len(services)} service tickets and offered RC4 only "
                f"({', '.join(services[:3])}…). RC4 tickets can be cracked offline for the service account's password; normal clients offer AES first",
                confidence="medium", mitre_technique="T1558.003", src_ip=str(meta.get("client")), details={"services": services[:20]})
        errors = meta.get("errors") or {}
        logon_errors = sum(int(errors.get(code) or 0) for code in _KERBEROS_LOGON_ERRORS)
        if logon_errors >= KERBEROS_FAILURES_MIN:
            users = [str(name) for name in meta.get("error_users") or []]
            add("kerberos_failures", "medium", f"{logon_errors} failed Kerberos logons from {meta.get('client')} (unknown user or wrong password"
                f"{', e.g. ' + ', '.join(users[:3]) if users else ''}): guessing or user enumeration", confidence="medium",
                mitre_technique="T1110", src_ip=str(meta.get("client")), details={"errors": errors, "users": users[:20]})


def _name_matches(pattern: str, host: str) -> bool:
    """A certificate name against the name asked for: case does not matter, and one leading * covers exactly one label."""
    pattern, host = pattern.lower().rstrip("."), host.lower().rstrip(".")
    if pattern.startswith("*."):
        label, _, rest = host.partition(".")
        return bool(label) and rest == pattern[2:]
    return pattern == host


def _is_address(name: str) -> bool:
    try:
        ipaddress.ip_address(name)
    except ValueError:
        return False
    return True


def _certificate_detections(session: Any, run_id: str, add: Any) -> None:
    """Expired, self-signed, wrong-name and weak certificates, judged at the time of the capture and not the time of the analysis."""
    seen: set[tuple[str, str, str, str, str]] = set()
    for meta in _metadata(session, run_id, "tls_certificate"):
        if not meta.get("subject"):
            continue  # a certificate that could not be read
        try:
            _certificate_findings(meta, seen, add)
        except (TypeError, ValueError, OverflowError, AttributeError):  # metadata of an unexpected shape costs that record, not the scoring
            continue


def _certificate_findings(meta: dict[str, Any], seen: set[tuple[str, str, str, str, str]], add: Any) -> None:
    server, subject, sni = str(meta.get("server")), str(meta.get("subject")), str(meta.get("sni") or "")
    names = [str(n) for n in meta.get("dns_names") or []] or [subject]
    who = f"{subject} ({server})"

    def once(kind: str) -> bool:
        key = (server, str(meta.get("serial")), sni, kind, subject)
        if key in seen or sum(1 for k in seen if k[3] == kind) >= PER_RULE:
            return False
        seen.add(key)
        return True

    try:
        at = float(meta.get("seen_at"))
    except (TypeError, ValueError):
        at = None  # no capture time: the validity checks are skipped, the others still run
    at = at if at is not None and math.isfinite(at) else None
    before, after = certs.epoch(str(meta.get("not_before"))), certs.epoch(str(meta.get("not_after")))
    if at is not None and after is not None and after < at and once("expired"):
        add("expired_certificate", "low", f"{who} presented a certificate that had expired {int((at - after) // _DAY)} days earlier "
            f"({str(meta.get('not_after'))[:10]}). Usually a neglected server, but clients that accept it also accept a forged one", confidence="high",
            dst_ip=server, details={"not_after": meta.get("not_after"), "issuer": meta.get("issuer")})
    elif at is not None and before is not None and before > at and once("not_yet_valid"):
        add("expired_certificate", "low", f"{who} presented a certificate that was not valid yet ({str(meta.get('not_before'))[:10]}). "
            f"Either the server's clock or the capture's is wrong, or the certificate is forged", confidence="medium", dst_ip=server,
            details={"not_before": meta.get("not_before")})
    if meta.get("self_signed") is True and once("self_signed"):
        add("self_signed_certificate", "low", f"{who} presented a self-signed certificate. Normal for lab equipment and internal tools; "
            f"on a public service it means nothing vouches for the server", confidence="high", dst_ip=server, details={"issuer": meta.get("issuer")})
    if sni and not _is_address(sni) and not any(_name_matches(n, sni) for n in names) and once("mismatch"):
        add("certificate_name_mismatch", "medium", f"{server} answered a request for {sni} with a certificate for {', '.join(names[:3])}. "
            f"This can mean the connection is being intercepted, or only a misconfigured or shared server", confidence="medium",
            mitre_technique="T1557", dst_ip=server, details={"asked_for": sni, "names": names[:20], "issuer": meta.get("issuer")})
    weak = []
    if meta.get("key_type") in ("RSA", "DSA") and int(meta.get("key_bits") or 0) < WEAK_RSA_BITS:
        weak.append(f"a {meta.get('key_bits')}-bit {meta.get('key_type')} key")
    if str(meta.get("signature_hash")) in WEAK_SIGNATURES:
        weak.append(f"a {str(meta.get('signature_hash')).upper()} signature")
    if weak and once("weak"):
        add("weak_certificate", "low", f"{who} presented a certificate with {' and '.join(weak)}, which no longer holds up against a determined attacker",
            confidence="high", dst_ip=server, details={"key": f"{meta.get('key_type')} {meta.get('key_bits')}", "signature": meta.get("signature_hash")})


def _serial(value: Any) -> str | None:
    """A certificate serial as rules write it: "00:C5:5A", with the leading zero byte its encoding has."""
    try:
        number = int(str(value).replace(":", ""), 16)
        size = number.bit_length() // 8 + 1  # one spare bit for the sign, as the certificate encodes it
        return ":".join(f"{byte:02X}" for byte in number.to_bytes(size, "big"))
    except (ValueError, OverflowError):
        return None


def _seen_names(session: Any, run_id: str) -> Any:
    """What the name rules look at: (event, flow source, flow destination, ports, time)."""
    rows = session.execute(
        select(PcapArtifacts.artifact_type, PcapArtifacts.metadata_json, PcapFlows.src_ip, PcapFlows.dst_ip,
               PcapFlows.src_port, PcapFlows.dst_port, PcapFlows.first_seen)
        .outerjoin(PcapFlows, PcapFlows.id == PcapArtifacts.flow_id)
        .where(PcapArtifacts.run_id == run_id, PcapArtifacts.artifact_type.in_(
            ("dns_query", "dns_response", "tls_client_hello", "tls_ja4", "tls_certificate")))
        .order_by(PcapArtifacts.id).limit(MAX_NAME_RECORDS))
    for kind, meta, src, dst, sport, dport, seen_at in rows:
        meta = meta if isinstance(meta, dict) else {}
        # A capture that starts at a reply has the server as the source; report the side that asked.
        if kind.startswith("dns_") and sport == 53 and dport != 53:
            src, dst, sport, dport = dst, src, dport, sport
        if kind.startswith("dns_"):
            event = {"dns.query": meta.get("query_name")}
        elif kind == "tls_certificate":
            event = {"tls.sni": meta.get("sni"), "tls.cert_serial": _serial(meta.get("serial"))}
            for part in ("subject", "issuer"):
                short = meta.get(part)
                # Runs analysed before the full name was stored only have the common name.
                event[f"tls.cert_{part}"] = meta.get(f"{part}_dn") or (f"CN={short}" if short else None)
        else:
            event = {"tls.sni": meta.get("sni")}
        event = {key: str(value) for key, value in event.items() if value}
        if event:
            yield kind, event, (src, dst, sport, dport, seen_at)


def _rule_detections(session: Any, run_id: str, add: Any) -> None:
    rules = load_rules()
    if rules is None:
        return
    matched: dict[tuple[int, str | None], dict[str, Any]] = {}
    cache: dict[tuple, list] = {}
    for kind, event, where in _seen_names(session, run_id):
        key = tuple(sorted(event.items()))
        if key not in cache:
            cache[key] = rules.match(event)
        for rule in cache[key]:
            buffer = rule.anchor[0]
            hit = matched.setdefault((rule.sid, str(where[0]) if where[0] else None),
                                     {"rule": rule, "where": where, "name": event[buffer], "seen": 0})
            # A reply, a second fingerprint, or the certificate that follows a server name is the same occurrence.
            repeat = kind in ("dns_response", "tls_ja4") or (kind == "tls_certificate" and buffer == "tls.sni")
            hit["seen"] += not repeat
    order = sorted(matched.values(), key=lambda h: (-floor(h["rule"].severity), h["rule"].severity == "info", h["rule"].sid))
    # Every rule gets one place before any rule gets a second, so one busy rule cannot crowd out the rest.
    listed, first, again = set(), [], []
    for hit in order:
        (again if hit["rule"].sid in listed else first).append(hit)
        listed.add(hit["rule"].sid)
    for hit in (first + again)[:MAX_RULE_ALERTS]:
        rule, (src, dst, _sport, dport, seen_at) = hit["rule"], hit["where"]
        add("rule_match", rule.severity, f"{rule.msg}: {hit['name']}", kind="signature_alert", confidence="medium",
            signature_id=str(rule.sid), signature=rule.msg[:512], src_ip=src, dst_ip=dst, dst_port=dport,
            detected_at=seen_at, mitre_technique=rule.technique,
            details={"name": hit["name"], "seen": max(hit["seen"], 1), "classtype": rule.classtype})
    if len(order) > MAX_RULE_ALERTS:
        add("rule_match", "info", f"{len(order) - MAX_RULE_ALERTS:,} more rule matches are not listed; "
            f"the {MAX_RULE_ALERTS} most severe are shown", kind="signature_alert")


def _yara_detections(session: Any, run_id: str, add: Any) -> None:
    """Run the operator's YARA rules over the rebuilt files: one finding per rule and file, however often it was fetched."""
    if not yara_rules.has_rules():
        return
    storage, seen, hits = get_storage_backend(), set(), {}
    files = session.execute(select(PcapArtifacts).where(
        PcapArtifacts.run_id == run_id, PcapArtifacts.storage_key.is_not(None), PcapArtifacts.size_bytes > 0,
    ).order_by(PcapArtifacts.id)).scalars().all()
    unique = []
    for artifact in files:
        if (artifact.sha256 or artifact.id) not in seen:
            seen.add(artifact.sha256 or artifact.id)
            unique.append(artifact)
    failed = 0
    for artifact in unique[:yara_rules.MAX_FILES]:
        try:
            matches = yara_rules.scan(storage.read_artifact(artifact.storage_key))
        except Exception:  # a file that is gone or a rule that timed out must not stop the rest
            failed += 1
            continue
        for match in matches:
            hits.setdefault((match.rule, artifact.sha256 or str(artifact.id)), (match, artifact))
    for (rule, _file), (match, artifact) in list(hits.items())[:MAX_RULE_ALERTS]:
        what = str(match.meta.get("description") or rule)
        add("yara_match", yara_rules.severity_of(match), f"YARA rule {rule} matched {artifact.filename or 'a recovered file'}: {what}",
            kind="signature_alert", confidence="medium", signature_id=rule[:64], signature=what[:512],
            flow_id=artifact.flow_id, session_id=artifact.session_id, mitre_technique=technique_of(match.meta.get("mitre_technique")),
            details={"rule": rule, "sha256": artifact.sha256, "file": artifact.filename, "tags": list(match.tags),
                     "namespace": match.namespace})
    if len(unique) > yara_rules.MAX_FILES:
        add("yara_match", "info", f"{len(unique) - yara_rules.MAX_FILES:,} more files were not scanned with YARA; "
            f"the first {yara_rules.MAX_FILES} were", kind="signature_alert")
    if failed:
        add("yara_match", "info", f"{failed:,} file(s) could not be scanned with YARA (missing or too slow to scan)", kind="signature_alert")


def find_detections(session: Any, run_id: str, evidence_id: int, own_traffic: Any,
                    intel_hits: list[PcapIocs]) -> list[PcapDetections]:
    found: list[PcapDetections] = []

    def add(category: str, severity: str, description: str, *, kind: str = "behavioral",
            confidence: str = "high", **fields: Any) -> None:
        fields["mitre_technique"] = fields.get("mitre_technique") or DEFAULT_TECHNIQUE.get(category)
        found.append(PcapDetections(
            run_id=run_id, evidence_id=evidence_id, source="heuristic", detection_type=kind, category=category,
            severity=severity, confidence=confidence, score=SEVERITY_FLOOR.get(severity),
            description=description[:2000], **fields,
        ))

    attempts = (TcpSessions.run_id == run_id, FAILED_ATTEMPT, ~internal_traffic(TcpSessions, own_traffic))
    first, last = func.min(TcpSessions.first_seen), func.max(TcpSessions.last_seen)
    sources = func.count(TcpSessions.src_ip.distinct())
    second = func.floor(func.extract("epoch", TcpSessions.first_seen))
    for dst_ip, dst_port, count, senders, sender, start, end in session.execute(
        select(TcpSessions.dst_ip, TcpSessions.dst_port, func.count(), sources, func.min(TcpSessions.src_ip), first, last)
        .where(*attempts).group_by(TcpSessions.dst_ip, TcpSessions.dst_port)
        .having(func.count() >= FLOOD_MIN_ATTEMPTS).order_by(func.count().desc()).limit(PER_RULE)
    ):
        seconds = _seconds(start, end)
        rate = count / max(seconds, 1.0)
        if rate < FLOOD_MIN_RATE:
            # Other attempts at the same service earlier or later must not stretch the span and hide a burst.
            hot = [n for n in session.execute(
                select(func.count()).where(*attempts, TcpSessions.dst_ip == dst_ip, TcpSessions.dst_port == dst_port)
                .group_by(second).having(func.count() >= FLOOD_MIN_RATE)).scalars()]
            if sum(hot) < FLOOD_MIN_ATTEMPTS:
                continue
            count, seconds = sum(hot), float(len(hot))
            rate = count / seconds
        add("syn_flood", "high" if count >= 10_000 or rate >= 1_000 else "medium",
            f"SYN flood: {count:,} connection attempts to {dst_ip}:{dst_port} never completed "
            f"in {seconds:.0f} s ({rate:,.0f}/s), from {senders:,} source(s)",
            mitre_technique="T1498", dst_ip=dst_ip, dst_port=dst_port, src_ip=sender if senders == 1 else None,
            detected_at=start, details={"attempts": count, "sources": senders, "per_second": round(rate, 1)})

    ports, hosts = func.count(TcpSessions.dst_port.distinct()), func.count(TcpSessions.dst_ip.distinct())
    for src_ip, port_count, host_count, start, end in session.execute(
        select(TcpSessions.src_ip, ports, hosts, first, last).where(*attempts).group_by(TcpSessions.src_ip)
        .having(or_(ports >= SCAN_MIN_TARGETS, hosts >= SCAN_MIN_TARGETS))
        .order_by(func.count().desc()).limit(PER_RULE)
    ):
        add("port_scan", "high" if max(port_count, host_count) >= 200 else "medium",
            f"Port scan: {src_ip} tried {port_count:,} port(s) on {host_count:,} host(s) "
            f"in {_seconds(start, end):.0f} s without completing a connection",
            mitre_technique="T1046", src_ip=src_ip, detected_at=start,
            details={"ports": port_count, "hosts": host_count})

    probes: dict[tuple[str, str], set[tuple[str, int | None]]] = {}
    for src_ip, dst_ip, dst_port, flags, replies in session.execute(
        select(PcapFlows.src_ip, PcapFlows.dst_ip, PcapFlows.dst_port, PcapFlows.flags, PcapFlows.reverse_packet_count)
        .where(PcapFlows.run_id == run_id, PcapFlows.protocol == "tcp", PcapFlows.packet_count <= 2,
               PcapFlows.reverse_packet_count <= 1, ~internal_traffic(PcapFlows, own_traffic))
        .order_by(PcapFlows.id).limit(200_000)
    ):
        kind = stealth_scan_kind(flags, answered=bool(replies))
        if kind:
            probes.setdefault((str(src_ip), kind), set()).add((str(dst_ip), dst_port))
    for (src_ip, kind), targets in list(probes.items())[:PER_RULE]:
        if len(targets) >= SCAN_MIN_TARGETS:  # one stray FIN is noise; dozens of targets from one source is a scan
            add("stealth_scan", "medium", f"{kind} scan from {src_ip}: {len(targets):,} targets probed with TCP flags "
                f"no normal connection starts with", mitre_technique="T1046", src_ip=src_ip, details={"targets": len(targets), "kind": kind})

    # Both directions count: a tunnel is an echo and its reply, and which side a flow calls "source" is arbitrary.
    icmp_packets = func.sum(PcapFlows.packet_count + PcapFlows.reverse_packet_count)
    icmp_bytes = func.sum(PcapFlows.byte_count + PcapFlows.reverse_byte_count)
    for src_ip, dst_ip, count, size in session.execute(
        select(PcapFlows.src_ip, PcapFlows.dst_ip, icmp_packets, icmp_bytes)
        .where(PcapFlows.run_id == run_id, PcapFlows.protocol.in_(("icmp", "icmpv6")), ~internal_traffic(PcapFlows, own_traffic))
        .group_by(PcapFlows.src_ip, PcapFlows.dst_ip)
        .having(icmp_packets >= ICMP_TUNNEL_MIN_PACKETS, icmp_bytes >= ICMP_TUNNEL_MIN_BYTES,
                icmp_bytes >= icmp_packets * ICMP_TUNNEL_MIN_AVG_BYTES)
        .order_by(icmp_bytes.desc()).limit(PER_RULE)
    ):
        add("icmp_tunnelling", "medium", f"Possible ICMP tunnelling between {src_ip} and {dst_ip}: {count:,} ICMP packets "
            f"averaging {int(size) // count} bytes (a ping is about 84)", confidence="medium", mitre_technique="T1095",
            src_ip=src_ip, dst_ip=dst_ip, details={"packets": count, "average_bytes": int(size) // count})

    calls: dict[tuple[str, str, int | None, str], list[float]] = {}
    for src_ip, dst_ip, dst_port, protocol, started in session.execute(
        select(PcapFlows.src_ip, PcapFlows.dst_ip, PcapFlows.dst_port, PcapFlows.protocol, PcapFlows.first_seen)
        .where(PcapFlows.run_id == run_id, PcapFlows.protocol.in_(("tcp", "udp")), PcapFlows.dst_port.not_in(BEACON_EXPECTED_PORTS),
               ~internal_traffic(PcapFlows, own_traffic), PcapFlows.src_ip != PcapFlows.dst_ip)  # a host calling itself is a health check
        .order_by(PcapFlows.id).limit(200_000)
    ):
        calls.setdefault((str(src_ip), str(dst_ip), dst_port, protocol), []).append(started.timestamp())
    beacons = [(key, period) for key, times in calls.items() if (period := beacon_period(times)) is not None]
    for (src_ip, dst_ip, dst_port, protocol), period in sorted(beacons, key=lambda b: -len(calls[b[0]]))[:PER_RULE]:
        count = len(calls[(src_ip, dst_ip, dst_port, protocol)])
        add("beaconing", "low", f"Possible beaconing: {src_ip} called {dst_ip}:{dst_port} {count} times, "
            f"about every {period:.0f} s with little variation. Only short captures are seen, so this is a lead, not proof",
            confidence="low", mitre_technique="T1071", src_ip=src_ip, dst_ip=dst_ip, dst_port=dst_port,
            details={"calls": count, "period_seconds": round(period, 1)})

    packets = func.sum(PcapFlows.packet_count)
    # A flow that is itself dense: a burst inside a long capture, where the destination's other traffic dilutes the span.
    dense = PcapFlows.packet_count / func.greatest(
        func.extract("epoch", PcapFlows.last_seen - PcapFlows.first_seen), 1.0) >= DATAGRAM_FLOOD_MIN_RATE
    flooded: set[tuple[str, str]] = set()
    for only_dense in (True, False):  # the burst first, so its message is not stretched by quiet traffic around it
        for dst_ip, protocol, count, size, replies, senders, start, end in session.execute(
            select(PcapFlows.dst_ip, PcapFlows.protocol, packets, func.sum(PcapFlows.byte_count),
                   func.sum(PcapFlows.reverse_packet_count), func.count(PcapFlows.src_ip.distinct()),
                   func.min(PcapFlows.first_seen), func.max(PcapFlows.last_seen))
            .where(PcapFlows.run_id == run_id, PcapFlows.protocol.in_(("udp", "icmp", "icmpv6")),
                   ~internal_traffic(PcapFlows, own_traffic), *([dense] if only_dense else []))
            .group_by(PcapFlows.dst_ip, PcapFlows.protocol)
            .having(packets >= DATAGRAM_FLOOD_MIN_PACKETS).order_by(packets.desc()).limit(PER_RULE)
        ):
            seconds = _seconds(start, end)
            rate = count / max(seconds, 1.0)
            # Small packets nobody answers; a QUIC download or a busy DNS server sends large ones, or replies.
            if (str(dst_ip), protocol) in flooded or rate < DATAGRAM_FLOOD_MIN_RATE \
                    or int(size or 0) / count >= 300 or int(replies or 0) >= count / 10:
                continue
            flooded.add((str(dst_ip), protocol))
            add("datagram_flood", "high" if rate >= 5_000 else "medium",
                f"{protocol.upper()} flood: {count:,} packets to {dst_ip} in {seconds:.0f} s ({rate:,.0f}/s), "
                f"from {senders:,} source(s)",
                mitre_technique="T1498", dst_ip=dst_ip, detected_at=start,
                details={"packets": count, "sources": senders, "per_second": round(rate, 1)})

    disguised: dict[tuple[str | None, str | None], list[PcapArtifacts]] = {}
    for artifact in session.execute(select(PcapArtifacts).where(
            PcapArtifacts.run_id == run_id, PcapArtifacts.artifact_type == "http_file").order_by(PcapArtifacts.id)).scalars():
        if disguise(artifact.filename, artifact.detected_type):
            disguised.setdefault((artifact.filename, artifact.sha256), []).append(artifact)
    for hits in list(disguised.values())[:PER_RULE]:  # one finding per file, however often it was fetched
        artifact = hits[0]
        reason = disguise(artifact.filename, artifact.detected_type)
        noun = "transfers" if any((h.metadata_json or {}).get("direction") == "upload" for h in hits) else "responses"
        times = f" (seen in {len(hits)} {noun})" if len(hits) > 1 else ""
        add("disguised_executable", "high", f"Disguised executable: {artifact.filename} {reason}{times}",
            kind="signature_alert", mitre_technique="T1036", flow_id=artifact.flow_id,
            session_id=artifact.session_id, details={"sha256": artifact.sha256, "type": artifact.detected_type,
                                                     "url": artifact.source_uri, "responses": len(hits)})

    queries = [(str(m.get("query_name")), int(m.get("query_type") or 0)) for (m,) in session.execute(
        select(PcapArtifacts.metadata_json).where(PcapArtifacts.run_id == run_id, PcapArtifacts.artifact_type == "dns_query")
        .order_by(PcapArtifacts.id).limit(50_000)) if isinstance(m, dict) and m.get("query_name")]
    for parent, why in list(dns_tunnel_suspects(queries).items())[:PER_RULE]:
        add("dns_tunnelling", "medium", f"Possible DNS tunnelling to {parent}: {why}", confidence="medium",
            mitre_technique="T1071.004", details={"domain": parent})

    logins: dict[tuple[str, str, int, str], list[PcapArtifacts]] = {}
    for artifact in session.execute(select(PcapArtifacts).where(
            PcapArtifacts.run_id == run_id, PcapArtifacts.artifact_type == "cleartext_login").order_by(PcapArtifacts.id).limit(10_000)).scalars():
        meta = artifact.metadata_json or {}
        logins.setdefault((str(meta.get("protocol")), str(meta.get("server")), int(meta.get("port") or 0), str(meta.get("username"))), []).append(artifact)
    for (protocol, server, port, username), hits in list(logins.items())[:PER_RULE]:
        times = f" ({len(hits)} logins)" if len(hits) > 1 else ""
        add("cleartext_credentials", "medium",
            f"Cleartext login: {username} to {protocol} {server}:{port}{times}. The password crossed the network unencrypted, "
            f"so anyone on the path could read it. PALANTIR did not keep the password",
            kind="signature_alert", mitre_technique="T1040", flow_id=hits[0].flow_id, session_id=hits[0].session_id,
            dst_ip=server, dst_port=port, details={"protocol": protocol, "username": username, "logins": len(hits),
                                                   "mechanism": (hits[0].metadata_json or {}).get("mechanism")})

    # One address, two hardware addresses, and at least one of them answering: the signature of ARP spoofing. Failover pairs,
    # VRRP/HSRP, NIC teaming and an address handed to a new machine look the same, so it is medium and names them.
    claims: dict[str, dict[str, dict[str, Any]]] = {}
    for (meta,) in session.execute(select(PcapArtifacts.metadata_json).where(
            PcapArtifacts.run_id == run_id, PcapArtifacts.artifact_type == "arp_binding").order_by(PcapArtifacts.id).limit(20_000)):
        if isinstance(meta, dict) and meta.get("ip") and meta.get("mac"):
            claims.setdefault(str(meta["ip"]), {})[str(meta["mac"])] = meta
    contested = [(ip, macs) for ip, macs in claims.items() if len(macs) > 1 and any(int(m.get("replies") or 0) for m in macs.values())]
    for ip, macs in contested[:PER_RULE]:
        who = ", ".join(f"{mac} ({int(m.get('packets') or 0)} packet{'s' if int(m.get('packets') or 0) != 1 else ''})" for mac, m in sorted(macs.items())[:6])
        add("arp_spoofing", "medium", f"Possible ARP spoofing: {ip} was claimed by {len(macs)} different hardware addresses: {who}. "
            f"Traffic for this address can be redirected through a machine in the middle. Harmless causes are a failover pair, "
            f"VRRP/HSRP or an address given to a new machine", confidence="medium", mitre_technique="T1557.002",
            dst_ip=ip, details={"ip": ip, "macs": sorted(macs)[:20]})

    servers = {}
    for (meta,) in session.execute(select(PcapArtifacts.metadata_json).where(
            PcapArtifacts.run_id == run_id, PcapArtifacts.artifact_type == "dhcp_server").order_by(PcapArtifacts.id).limit(5_000)):
        if isinstance(meta, dict) and meta.get("server_id"):
            servers[str(meta["server_id"])] = meta
    if len(servers) > 1:
        who = "; ".join(f"{sid} offering {', '.join(map(str, m.get('offered') or [])) or 'nothing'}" for sid, m in sorted(servers.items())[:6])
        add("rogue_dhcp", "medium", f"{len(servers)} different DHCP servers answered on this network: {who}. A second server can hand out "
            f"a false gateway or DNS server. Two on purpose (redundancy, a lab router) is harmless", confidence="medium",
            mitre_technique="T1557.003", details={"servers": sorted(servers)[:20]})

    _windows_detections(session, run_id, add)
    _certificate_detections(session, run_id, add)
    fingerprint_detections(session, run_id, add, {i.ioc_value for i in intel_hits if i.ioc_type in ("ipv4", "ipv6")})

    # CVSS alone is capped at 45 % of the score, so a CVSS 10 payload would read "medium". A known exploit string
    # sent in a request is an attempt, not proof of a break-in: high, not critical.
    attempts_by_cve: dict[str, list[PcapCveMatches]] = {}
    for match in session.execute(select(PcapCveMatches).where(
            PcapCveMatches.run_id == run_id, PcapCveMatches.match_type == "payload_signature",
            PcapCveMatches.confidence == "high").order_by(PcapCveMatches.cvss_score.desc().nulls_last(), PcapCveMatches.id)).scalars():
        if str((match.matched_data or {}).get("location") or "").startswith("HTTP request"):
            attempts_by_cve.setdefault(match.cve_id, []).append(match)
    for cve_id, hits in list(attempts_by_cve.items())[:PER_RULE]:
        title = (hits[0].matched_data or {}).get("title") or cve_id
        add("exploit_attempt", "high", f"Exploit attempt: {cve_id} {title} in {len(hits)} request(s)",
            kind="signature_alert", mitre_technique="T1190", flow_id=hits[0].flow_id,
            details={"cve": cve_id, "cvss": float(hits[0].cvss_score or 0), "requests": len(hits)})

    for ioc in intel_hits[:PER_RULE]:
        match = ioc.threat_intel_match or {}
        providers = match.get("providers") or []
        if ioc.ioc_type == "domain":
            add("known_bad_domain", "high" if any(m.get("severity") == "high" for m in providers) else "medium",
                f"Traffic with a domain on a threat list: {ioc.ioc_value} ({match.get('description')})", kind="signature_alert",
                confidence="medium", details={"domain": ioc.ioc_value})
        elif any(m.get("strong") for m in providers):
            add("known_malware", "high", f"Known malware file: {match.get('description')}", kind="signature_alert",
                details={"sha256": ioc.ioc_value})
        elif any(m.get("small") for m in providers):  # shown, never scored
            add("known_malware", "low", f"Small file on a threat list: {match.get('description')}", kind="signature_alert",
                confidence="low", details={"sha256": ioc.ioc_value})
        elif ioc.ioc_type in ("ipv4", "ipv6"):
            add("threat_list_contact", "medium",
                f"Traffic with an address {'on a threat list' if any('network' in m for m in match['providers']) else 'flagged by threat intelligence'}: "
                f"{ioc.ioc_value} ({match.get('description')})",
                kind="signature_alert", confidence="medium", details={"address": ioc.ioc_value})

    _rule_detections(session, run_id, add)
    _yara_detections(session, run_id, add)
    return sorted(found, key=lambda d: (floor(d.severity), d.severity != "info"), reverse=True)
