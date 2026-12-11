"""Windows logons seen on the wire: NTLM, SMB2 session setup and admin shares, Kerberos.

What is kept: who, from where, to where, and whether it worked. What is never read: the NTLM challenge and
response (a captured response can be cracked offline), so none of it can reach the database.
Every table is bounded; a flood of spoofed senders cannot grow memory or the artifact count.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from workers.pcap.fields import first, text

_MAX_TABLE = 2000     # distinct (client, server) pairs per table
_MAX_SERVICES = 200   # RC4-only service names remembered per Kerberos client
_MAX_USERS = 20
_MAX_PENDING = 20000   # logons waiting for their reply
_NTLM_AUTHENTICATE = 3
_SESSION_SETUP, _TREE_CONNECT = 1, 3
_KRB_AS_REQ, _KRB_TGS_REQ, _KRB_ERROR = 10, 12, 30
_RC4 = "23"
_PROTOCOLS = {445: "smb", 139: "smb", 80: "http", 8080: "http", 8000: "http"}
# STATUS_LOGON_FAILURE, WRONG_PASSWORD, NO_SUCH_USER, ACCOUNT_LOCKED_OUT/DISABLED/RESTRICTION/EXPIRED, INVALID_WORKSTATION/LOGON_HOURS,
# PASSWORD_EXPIRED/MUST_CHANGE, LOGON_TYPE_NOT_GRANTED. The "more processing required" reply in the middle of a logon is not one of them.
_LOGON_FAILURES = {0xC000006D, 0xC000006A, 0xC0000064, 0xC0000234, 0xC0000072, 0xC000006E, 0xC0000193, 0xC0000070, 0xC000006F, 0xC0000071,
                   0xC0000224, 0xC000015B}
_ADMIN_SHARE = re.compile(r"^(ADMIN\$|[A-Z]\$)$", re.IGNORECASE)


def _address(row: dict[str, str], side: str) -> str:
    return str(ipaddress.ip_address(row[f"ip.{side}"] or row[f"ipv6.{side}"]))


def _port(row: dict[str, str], side: str) -> tuple[str, int]:
    proto = "tcp" if row[f"tcp.{side}port"] else "udp"
    return proto, int(row[f"{proto}.{side}port"] or 0)


def _flag(value: str) -> bool:
    return first(value).lower() in ("true", "1")


class WindowsAuth:
    def __init__(self) -> None:
        self.ntlm: dict[tuple, dict[str, Any]] = {}
        self.sessions: dict[tuple[str, str], dict[str, Any]] = {}
        self.kerberos: dict[tuple[str, str], dict[str, Any]] = {}
        self.pending: dict[tuple[str, str], dict[str, Any]] = {}  # (tcp stream, SMB message id) -> the NTLM logon it will be answered for

    def feed(self, row: dict[str, str]) -> None:
        if row["ntlmssp.messagetype"]:
            self._ntlm(row)
        if row["smb2.cmd"]:
            command, reply = int(first(row["smb2.cmd"])), _flag(row["smb2.flags.response"])
            if command == _SESSION_SETUP and reply:
                self._session_reply(row)
            elif command == _TREE_CONNECT and not reply:
                self._tree_connect(row)
        if row["kerberos.msg_type"]:
            self._kerberos(row)

    def _where(self, row: dict[str, str], client: str, server: str) -> dict[str, Any]:
        proto, sport = _port(row, "src")
        _proto, dport = _port(row, "dst")
        return {"proto": proto, "src": _address(row, "src"), "dst": _address(row, "dst"), "sport": sport, "dport": dport,
                "client": client, "server": server}

    def _ntlm(self, row: dict[str, str]) -> None:
        if int(first(row["ntlmssp.messagetype"]), 0) != _NTLM_AUTHENTICATE:
            return
        user = text(first(row["ntlmssp.auth.username"]))
        if not user:  # an anonymous logon names nobody
            return
        client, server = _address(row, "src"), _address(row, "dst")
        domain, host = text(first(row["ntlmssp.auth.domain"])), text(first(row["ntlmssp.auth.hostname"]))
        protocol = _PROTOCOLS.get(_port(row, "dst")[1], "other")
        key = (client, server, user, domain, host, protocol)
        entry = self.ntlm.get(key)
        if entry is None:
            if len(self.ntlm) >= _MAX_TABLE:
                return
            entry = self.ntlm[key] = {**self._where(row, client, server), "username": user, "domain": domain, "workstation": host,
                                      "protocol": protocol, "count": 0, "ok": 0, "failed": 0, "first_seen": row["frame.time_epoch"]}
        entry["count"] += 1
        entry["last_seen"] = row["frame.time_epoch"]
        reply_key = (first(row["tcp.stream"]), first(row["smb2.msg_id"]))
        if all(reply_key) and len(self.pending) < _MAX_PENDING:
            self.pending[reply_key] = entry

    def _session(self, row: dict[str, str], client: str, server: str) -> dict[str, Any] | None:
        entry = self.sessions.get((client, server))
        if entry is None and len(self.sessions) < _MAX_TABLE:
            entry = self.sessions[(client, server)] = {**self._where(row, client, server), "ok": 0, "failed": 0, "statuses": [],
                                                       "admin_shares": [], "first_seen": row["frame.time_epoch"]}
        if entry is not None:
            entry["last_seen"] = row["frame.time_epoch"]
        return entry

    def _session_reply(self, row: dict[str, str]) -> None:
        status = int(first(row["smb2.nt_status"]), 0)
        if status != 0 and status not in _LOGON_FAILURES:
            return
        logon = self.pending.pop((first(row["tcp.stream"]), first(row["smb2.msg_id"])), None)
        if logon is not None:
            logon["ok" if status == 0 else "failed"] += 1
        entry = self._session(row, _address(row, "dst"), _address(row, "src"))
        if entry is None:
            return
        if status == 0:
            entry["ok"] += 1
            return
        entry["failed"] += 1
        label = f"0x{status:08x}"
        if label not in entry["statuses"] and len(entry["statuses"]) < 5:
            entry["statuses"].append(label)

    def _tree_connect(self, row: dict[str, str]) -> None:
        share = re.split(r"\\+", first(row["smb2.tree"]).strip("\\"))[-1]
        if not _ADMIN_SHARE.match(share):
            return
        entry = self._session(row, _address(row, "src"), _address(row, "dst"))
        name = share.upper()
        if entry is not None and name not in entry["admin_shares"] and len(entry["admin_shares"]) < 10:
            entry["admin_shares"].append(name)

    def _kerberos(self, row: dict[str, str]) -> None:
        kind = int(first(row["kerberos.msg_type"]))
        if kind not in (_KRB_AS_REQ, _KRB_TGS_REQ, _KRB_ERROR):
            return
        source, target = _address(row, "src"), _address(row, "dst")
        client, kdc = (target, source) if kind == _KRB_ERROR else (source, target)
        entry = self.kerberos.get((client, kdc))
        if entry is None:
            if len(self.kerberos) >= _MAX_TABLE:
                return
            entry = self.kerberos[(client, kdc)] = {**self._where(row, client, kdc), "kdc": kdc, "as_requests": 0, "tgs_requests": 0,
                                                    "rc4_only_services": [], "errors": {}, "error_users": [], "first_seen": row["frame.time_epoch"]}
        entry["last_seen"] = row["frame.time_epoch"]
        if kind == _KRB_AS_REQ:
            entry["as_requests"] += 1
        elif kind == _KRB_TGS_REQ:
            self._service_ticket(entry, row)
        else:
            code = str(int(first(row["kerberos.error_code"])))
            entry["errors"][code] = entry["errors"].get(code, 0) + 1
            user = text(first(row["kerberos.CNameString"]))
            if user and user not in entry["error_users"] and len(entry["error_users"]) < _MAX_USERS:
                entry["error_users"].append(user)

    @staticmethod
    def _service_ticket(entry: dict[str, Any], row: dict[str, str]) -> None:
        names = [text(p) for p in row["kerberos.SNameString"].split("|") if p]
        if not names or names[0].lower() == "krbtgt":  # renewing the ticket-granting ticket is ordinary
            return
        entry["tgs_requests"] += 1
        service = "/".join(names[:2])
        # An ordinary client offers AES first; roasting tools ask for RC4 alone because it is the one that cracks fastest.
        if row["kerberos.ENCTYPE"].split("|") == [_RC4] and service not in entry["rc4_only_services"] and len(entry["rc4_only_services"]) < _MAX_SERVICES:
            entry["rc4_only_services"].append(service)

    def artifacts(self):
        for kind, protocol, table in (("ntlm_auth", "smb", self.ntlm), ("smb_session", "smb", self.sessions), ("kerberos_activity", "kerberos", self.kerberos)):
            for entry in table.values():
                where = {k: entry[k] for k in ("proto", "src", "dst", "sport", "dport")}
                metadata = {k: v for k, v in entry.items() if k not in where}
                yield {**where, "type": kind, "protocol": "http" if kind == "ntlm_auth" and entry["protocol"] == "http" else protocol, "size": 0,
                       "metadata": metadata}
