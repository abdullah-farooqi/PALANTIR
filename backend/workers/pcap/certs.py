"""The server's certificate, read from the hex tshark prints for a TLS Certificate message.

Only the first certificate (the leaf, which is what the server proves it owns) is read; the rest of the chain is counted.
Nothing here ever raises: a certificate that cannot be read gives None, and the caller keeps what tshark already found."""
from __future__ import annotations

import datetime as dt
import hashlib
import warnings
from typing import Any

from workers.pcap.fields import text

try:
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
    from cryptography.x509.oid import NameOID
    AVAILABLE = True
except ImportError:  # an image built before this dependency existed: certificates stay unread (the run says so) instead of every worker failing to start
    AVAILABLE = False

MAX_CERT_HEX = 32_768  # 16 KB of DER: real leaf certificates are 1 to 3 KB, so anything larger is not worth parsing
MAX_NAMES = 50
_TIME = "%Y-%m-%dT%H:%M:%SZ"


MAX_DN = 1024


def _name(name: x509.Name) -> str:
    common = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    return text(str(common[0].value) if common else name.rfc4514_string())


def _full_name(name: x509.Name) -> str:
    """Every attribute in certificate order ("C=US, O=..., CN=..."), the form detection rules are written against."""
    spelled = {NameOID.EMAIL_ADDRESS: "emailAddress", NameOID.SERIAL_NUMBER: "serialNumber"}
    full = ", ".join(f"{spelled.get(a.oid, a.rfc4514_attribute_name)}={a.value}" for a in name)
    return "".join(c for c in full[:MAX_DN] if c.isprintable())  # not text(): its short cap would cut off the CN


def _key(public: Any) -> tuple[str, int | None]:
    if isinstance(public, rsa.RSAPublicKey):
        return "RSA", public.key_size
    if isinstance(public, ec.EllipticCurvePublicKey):
        return "EC", public.curve.key_size
    if isinstance(public, dsa.DSAPublicKey):
        return "DSA", public.key_size
    if isinstance(public, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(public, ed448.Ed448PublicKey):
        return "Ed448", 456
    return type(public).__name__, None


def _extension(cert: x509.Certificate, kind: type) -> Any:
    try:
        return cert.extensions.get_extension_for_class(kind).value
    except (x509.ExtensionNotFound, ValueError):  # missing, duplicated or malformed: treated as absent
        return None


def parse_chain(hex_chain: str) -> dict[str, Any] | None:
    """The leaf's names, issuer, validity, key and signature, or None when it cannot be read."""
    leaf_hex, _, _ = (hex_chain or "").partition("|")
    if not AVAILABLE or not leaf_hex or len(leaf_hex) > MAX_CERT_HEX:
        return None
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")  # an odd serial number only warns today; the reading is what matters here
            der = bytes.fromhex(leaf_hex)
            cert = x509.load_der_x509_certificate(der)
            serial = format(cert.serial_number, "x")[:64]
        key_type, key_bits = _key(cert.public_key())
        names = _extension(cert, x509.SubjectAlternativeName)
        basic = _extension(cert, x509.BasicConstraints)
        try:
            signature_hash = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else None
        except ValueError:  # a signature algorithm this library does not know
            signature_hash = None
        return {
            "subject": _name(cert.subject), "issuer": _name(cert.issuer),
            "subject_dn": _full_name(cert.subject), "issuer_dn": _full_name(cert.issuer),
            "sans": [text(n) for n in names.get_values_for_type(x509.DNSName)][:MAX_NAMES] if names else [],
            "not_before": cert.not_valid_before_utc.strftime(_TIME), "not_after": cert.not_valid_after_utc.strftime(_TIME),
            # SHA-1 because the public lists (abuse.ch SSLBL) are keyed by it; it identifies a certificate here, it vouches for nothing.
            "sha1": hashlib.sha1(der, usedforsecurity=False).hexdigest(),
            "serial": serial, "key_type": key_type, "key_bits": key_bits, "signature_hash": signature_hash,
            # shortcut: same subject and issuer name, the signature is not verified; upgrade when a trust store is wanted.
            "self_signed": cert.subject == cert.issuer, "is_ca": bool(basic and basic.ca),
            "chain_length": sum(1 for part in hex_chain.split("|") if part),
        }
    except Exception:  # noqa: BLE001  hostile bytes must cost one certificate, never the run (OverflowError, UnsupportedAlgorithm and ValueError all occur)
        return None


def epoch(text_value: str) -> float | None:
    """Seconds since 1970 for a time written by parse_chain, or None."""
    try:
        return dt.datetime.strptime(text_value, _TIME).replace(tzinfo=dt.timezone.utc).timestamp()
    except (TypeError, ValueError):
        return None
