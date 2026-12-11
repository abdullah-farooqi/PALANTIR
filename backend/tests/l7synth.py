"""Real SMB2 / NTLMSSP / Kerberos messages built with scapy layers, for the tests, the fuzzers and the live VM traffic.

The bytes are genuine protocol; the peers are synthetic (there is no Windows or Samba host behind them)."""
import struct
from scapy.layers.ntlm import NTLM_NEGOTIATE, NTLM_CHALLENGE, NTLM_AUTHENTICATE_V2
from scapy.layers.smb2 import (SMB2_Header, SMB2_Negotiate_Protocol_Request, SMB2_Negotiate_Protocol_Response,
                               SMB2_Session_Setup_Request, SMB2_Session_Setup_Response, SMB2_Tree_Connect_Request)

def nbss(pdu: bytes) -> bytes:
    return b"\x00" + struct.pack("!I", len(pdu))[1:] + pdu

def ntlm_negotiate() -> bytes: return bytes(NTLM_NEGOTIATE())
def ntlm_challenge() -> bytes:
    return bytes(NTLM_CHALLENGE(ServerChallenge=b"\x11" * 8, NegotiateFlags=0xe2898215, TargetNameFields=None))
def ntlmv2_response(proof: bytes = b"\x00" * 16) -> bytes:
    """A well-formed NTLMv2 response: the 16-byte proof, then the blob (type, timestamp, client challenge, an empty AV list)."""
    assert len(proof) == 16
    return proof + b"\x01\x01" + b"\x00" * 6 + b"\x00" * 8 + b"\x22" * 8 + b"\x00" * 4 + b"\x00" * 4 + b"\x00" * 4


def ntlm_authenticate(user: str, domain: str = "CORP", host: str = "WKS01", response: bytes = b"\x00" * 24) -> bytes:
    return bytes(NTLM_AUTHENTICATE_V2(UserName=user, DomainName=domain, Workstation=host, NtChallengeResponse=response, LmChallengeResponse=response))

_COMMAND = {SMB2_Negotiate_Protocol_Request: 0, SMB2_Negotiate_Protocol_Response: 0, SMB2_Session_Setup_Request: 1,
            SMB2_Session_Setup_Response: 1, SMB2_Tree_Connect_Request: 3}


def smb2(cmd_cls, msgid, sesid=0, tid=0, status=0, response=False, **fields):
    header = SMB2_Header(Command=_COMMAND[cmd_cls], MID=msgid, SessionId=sesid, TID=tid, Status=status, Flags=0x1 if response else 0)
    return nbss(bytes(header / cmd_cls(**fields)))


def smb_logon(user, ok, *, domain="CORP", host="WKS01", sesid=77, share=None, server_ip="10.0.0.20", response=b"\x00" * 24):
    """The client/server messages of one SMB2 logon, optionally followed by a tree connect to a share."""
    messages = [("c", smb2(SMB2_Session_Setup_Request, 1, SecurityBlob=ntlm_negotiate())),
                ("s", smb2(SMB2_Session_Setup_Response, 1, sesid=sesid, status=0xc0000016, response=True, SecurityBlob=ntlm_challenge())),
                ("c", smb2(SMB2_Session_Setup_Request, 2, sesid=sesid, SecurityBlob=ntlm_authenticate(user, domain, host, response))),
                ("s", smb2(SMB2_Session_Setup_Response, 2, sesid=sesid, status=0 if ok else 0xc000006d, response=True))]
    if share and ok:
        messages.append(("c", smb2(SMB2_Tree_Connect_Request, 3, sesid=sesid, Path=f"\\\\{server_ip}\\{share}")))
    return messages


def tcp_flow(client_ip, server_ip, sport, dport, messages):
    """Ethernet/IP/TCP packets for one connection: a handshake, then one segment per (who, bytes) message."""
    from scapy.all import Ether, IP, TCP
    c, s, out = 1000, 5000, []
    out.append(Ether() / IP(src=client_ip, dst=server_ip) / TCP(sport=sport, dport=dport, flags="S", seq=c)); c += 1
    out.append(Ether() / IP(src=server_ip, dst=client_ip) / TCP(sport=dport, dport=sport, flags="SA", seq=s, ack=c)); s += 1
    out.append(Ether() / IP(src=client_ip, dst=server_ip) / TCP(sport=sport, dport=dport, flags="A", seq=c, ack=s))
    for who, data in messages:
        if who == "c":
            out.append(Ether() / IP(src=client_ip, dst=server_ip) / TCP(sport=sport, dport=dport, flags="PA", seq=c, ack=s) / data); c += len(data)
        else:
            out.append(Ether() / IP(src=server_ip, dst=client_ip) / TCP(sport=dport, dport=sport, flags="PA", seq=s, ack=c) / data); s += len(data)
    return out


def _name(*parts, kind=1):
    from scapy.asn1.asn1 import ASN1_GENERAL_STRING, ASN1_INTEGER
    from scapy.layers.kerberos import PrincipalName
    return PrincipalName(nameString=[ASN1_GENERAL_STRING(p) for p in parts], nameType=ASN1_INTEGER(kind))


def _krb_body(cname, sname, realm, etypes):
    from scapy.asn1.asn1 import ASN1_GENERAL_STRING, ASN1_INTEGER
    from scapy.layers.kerberos import KRB_KDC_REQ_BODY
    return KRB_KDC_REQ_BODY(kdcOptions="forwardable+renewable+canonicalize", cname=cname, sname=sname, realm=ASN1_GENERAL_STRING(realm),
                            nonce=ASN1_INTEGER(12345), etype=[ASN1_INTEGER(e) for e in etypes])


def krb_as_req(user, realm="CORP.LOCAL", etypes=(18, 17, 23)) -> bytes:
    from scapy.layers.kerberos import Kerberos, KRB_AS_REQ
    return bytes(Kerberos(root=KRB_AS_REQ(padata=[], reqBody=_krb_body(_name(user.encode()), _name(b"krbtgt", realm.encode(), kind=2), realm, etypes))))


def krb_tgs_req(service, host, realm="CORP.LOCAL", etypes=(18, 17, 23)) -> bytes:
    from scapy.asn1.asn1 import ASN1_INTEGER, ASN1_STRING
    from scapy.layers.kerberos import Kerberos, KRB_TGS_REQ, PADATA
    padata = [PADATA(padataType=ASN1_INTEGER(1), padataValue=ASN1_STRING(b"\x00" * 40))]
    return bytes(Kerberos(root=KRB_TGS_REQ(padata=padata, reqBody=_krb_body(None, _name(service.encode(), host.encode(), kind=3), realm, etypes))))


def krb_error(code, user, realm="CORP.LOCAL") -> bytes:
    from scapy.asn1.asn1 import ASN1_GENERAL_STRING, ASN1_INTEGER
    from scapy.layers.kerberos import Kerberos, KRB_ERROR
    return bytes(Kerberos(root=KRB_ERROR(errorCode=ASN1_INTEGER(code), realm=ASN1_GENERAL_STRING(realm.encode()),
                                          sname=_name(b"krbtgt", realm.encode(), kind=2), cname=_name(user.encode()))))




# ── TLS: certificates and the two handshake messages a certificate check needs ─────────────────────────

_KEYS: dict = {}


def _key(kind: str):
    """One key per kind for the whole test run: generating RSA keys is the slow part."""
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    if kind not in _KEYS:
        _KEYS[kind] = ec.generate_private_key(ec.SECP256R1()) if kind == "ec" else rsa.generate_private_key(65537, int(kind.removeprefix("rsa")))
    return _KEYS[kind]


def make_cert(cn="example.com", sans=("example.com",), *, issuer=None, valid_from="2023-01-01",
              valid_to="2025-01-01", key="rsa2048", hash_name="sha256", ca=False):
    """A DER certificate. Self-signed unless an issuer name is given (then signed by a second key, so the pair differs)."""
    import datetime as dt
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import NameOID
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    issuer_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)]) if issuer else subject
    signer = _key("rsa2048" if key == "ec" or hash_name == "sha1" else "ec") if issuer else _key(key)  # an RSA signer, so a SHA-1 label has an RSA signature to relabel
    day = lambda text: dt.datetime.fromisoformat(text).replace(tzinfo=dt.timezone.utc)
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer_name).public_key(_key(key).public_key())
               .serial_number(0x1234ABCD).not_valid_before(day(valid_from)).not_valid_after(day(valid_to))
               .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if sans:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(name) for name in sans]), critical=False)
    der = builder.sign(signer, hashes.SHA256()).public_bytes(serialization.Encoding.DER)
    if hash_name == "sha1":  # this OpenSSL refuses to sign with SHA-1, so relabel the algorithm (same length); nothing here checks the signature
        der = der.replace(bytes.fromhex("2a864886f70d01010b"), bytes.fromhex("2a864886f70d010105"))
    return der


def _u24(n: int) -> bytes:
    return n.to_bytes(3, "big")


def tls_certificate_record(*ders: bytes) -> bytes:
    """A TLS 1.2 handshake record carrying a Certificate message (the leaf first)."""
    chain = b"".join(_u24(len(d)) + d for d in ders)
    body = _u24(len(chain)) + chain
    message = b"\x0b" + _u24(len(body)) + body
    return b"\x16\x03\x03" + len(message).to_bytes(2, "big") + message


def tls_client_hello_record(sni: str) -> bytes:
    """A TLS 1.2 ClientHello that asks for the given server name."""
    name = sni.encode()
    server_name = b"\x00" + len(name).to_bytes(2, "big") + name
    extension = b"\x00\x00" + (len(server_name) + 2).to_bytes(2, "big") + len(server_name).to_bytes(2, "big") + server_name
    body = b"\x03\x03" + b"\x11" * 32 + b"\x00" + b"\x00\x02\x00\x2f" + b"\x01\x00" + len(extension).to_bytes(2, "big") + extension
    message = b"\x01" + _u24(len(body)) + body
    return b"\x16\x03\x01" + len(message).to_bytes(2, "big") + message
