from __future__ import annotations

import hashlib
import logging
import mimetypes
import re
import struct
from typing import Any, Iterator
import json
import urllib.error
import urllib.parse
import urllib.request
import zlib
from email.message import Message
from core.config import settings
from core.storage import (
    get_storage_backend,
)
from models.pcap_analysis import (
    PcapArtifacts,
)

from workers.pcap import limits
from workers.pcap.flows import _ByteBudget

logger = logging.getLogger(__name__)


# ─────────────────────────────────────────────────────────────────────────────
# Application protocol parsers and file carving
# ─────────────────────────────────────────────────────────────────────────────

_MAGIC_PREFIXES: tuple[tuple[bytes, str], ...] = (
    (b"%PDF", "application/pdf"),
    (b"PK\x03\x04", "application/zip"),
    (b"\x1f\x8b\x08", "application/gzip"),
    (b"BZh", "application/x-bzip2"),
    (b"\xfd7zXZ\x00", "application/x-xz"),
    (b"7z\xbc\xaf\x27\x1c", "application/x-7z-compressed"),
    (b"Rar!\x1a\x07", "application/vnd.rar"),
    (b"\x89PNG\r\n\x1a\n", "image/png"),
    (b"\xff\xd8\xff", "image/jpeg"),
    (b"GIF87a", "image/gif"),
    (b"GIF89a", "image/gif"),
    (b"\x7fELF", "application/x-executable"),
    (b"#!", "text/x-shellscript"),
    (b"<?xml", "application/xml"),
)
_TYPE_EXTENSIONS = {
    "application/pdf": "pdf", "application/zip": "zip", "application/gzip": "gz",
    "application/x-bzip2": "bz2", "application/x-xz": "xz", "application/x-7z-compressed": "7z",
    "application/vnd.rar": "rar", "image/png": "png", "image/jpeg": "jpg", "image/gif": "gif",
    "application/x-executable": "elf", "application/x-dosexec": "exe", "text/x-shellscript": "sh",
    "application/x-tar": "tar", "text/html": "html", "application/xml": "xml", "application/json": "json",
}
_BINARY_MAGIC = frozenset(_TYPE_EXTENSIONS) - {"text/html", "application/xml", "application/json"}


def _detect_magic_type(content: bytes) -> str | None:
    if not content:
        return None
    for prefix, mime in _MAGIC_PREFIXES:
        if content.startswith(prefix):
            return mime
    if content[257:262] == b"ustar":
        return "application/x-tar"
    # "MZ" alone is too common in text; require the PE header it points to.
    if content.startswith(b"MZ") and len(content) >= 64:
        pe_offset = struct.unpack("<I", content[60:64])[0]
        if content[pe_offset:pe_offset + 4] == b"PE\x00\x00":
            return "application/x-dosexec"
    if content[:14].lower().startswith((b"<!doctype html", b"<html")):
        return "text/html"
    if content[:1] in (b"{", b"[") and len(content) <= 1024 * 1024:
        try:
            json.loads(content.decode("utf-8"))
            return "application/json"
        except (UnicodeDecodeError, ValueError, RecursionError):
            pass
    return None


_HTTP_START = re.compile(
    rb"(?:(GET|POST|PUT|DELETE|HEAD|PATCH|OPTIONS) +([^ \r\n]{1,8192}) +HTTP/(1\.[01])"
    rb"|HTTP/(1\.[01]) +(\d{3})(?: ([^\r\n]{0,512}))?)\r\n"
)
_CHUNK_SIZE = re.compile(rb"[0-9a-fA-F]{1,16}")
_MAX_HEADER_BYTES = 64 * 1024
_MAX_PART_HEADER_BYTES = 8 * 1024


def _parse_headers(block: bytes) -> dict[str, str]:
    headers: dict[str, str] = {}
    last: str | None = None
    for line in block.decode("latin-1").split("\r\n"):
        if line[:1] in (" ", "\t") and last:  # obsolete line folding
            headers[last] = f"{headers[last]} {line.strip()}"
        elif ":" in line:
            name, value = line.split(":", 1)
            name, value = name.strip().lower(), value.strip()
            if name in headers and not (name == "content-length" and headers[name] == value):
                value = f"{headers[name]}{'; ' if name == 'cookie' else ', '}{value}"
            headers[name] = value
            last = name
    return headers


def _is_length(value: str) -> bool:
    """ASCII digits only (latin-1 '²' passes isdigit but not int) and short enough for int()."""
    return value.isascii() and value.isdigit() and len(value) < 19


def _read_chunked(stream: bytes, pos: int, limit: int) -> tuple[bytes, int, int, bool, dict[str, str]]:
    """Decode a chunked body. Returns (kept_body, wire_body_size, end_pos, complete, trailers)."""
    body = bytearray()
    total = 0
    while True:
        eol = stream.find(b"\r\n", pos)
        if eol < 0:
            return bytes(body), total, len(stream), False, {}
        token = stream[pos:eol].split(b";", 1)[0].strip()  # drop chunk extensions
        if not _CHUNK_SIZE.fullmatch(token):
            return bytes(body), total, eol, False, {}
        size = int(token, 16)
        pos = eol + 2
        if size == 0:
            if stream[pos:pos + 2] == b"\r\n":
                return bytes(body), total, pos + 2, True, {}
            end = stream.find(b"\r\n\r\n", pos)
            if end < 0:
                return bytes(body), total, len(stream), False, {}
            return bytes(body), total, end + 4, True, _parse_headers(stream[pos:end])
        chunk = stream[pos:pos + size]
        total += len(chunk)
        body.extend(chunk[:max(0, limit - len(body))])
        if len(chunk) < size or stream[pos + size:pos + size + 2] != b"\r\n":
            return bytes(body), total, len(stream), False, {}
        pos += size + 2


def _decode_content(body: bytes, encoding: str, limit: int) -> tuple[bytes, bool] | None:
    """Inflate gzip/deflate without exceeding the ceiling. Returns (data, truncated) or None."""
    if encoding in ("gzip", "x-gzip"):
        windows = (31,)
    elif encoding == "deflate":
        windows = (15, -15)
    else:
        return None
    for wbits in windows:
        try:
            inflater = zlib.decompressobj(wbits)
            data = inflater.decompress(body, limit + 1)
        except zlib.error:
            continue
        if len(data) > limit:
            return data[:limit], True
        return (data, False) if inflater.eof else None
    return None


_HTTP_PARTIAL = re.compile(
    rb"(?:(GET|POST|PUT|DELETE|HEAD|PATCH|OPTIONS) +(/[^ \r\n]*|https?://[^ \r\n]*|\*)( +HTTP/(1\.[01]))?"
    rb"|HTTP/(1\.[01]) +(\d{3})(?: ([^\r\n]*))?)"
)
_HTTP_STARTS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"PATCH ", b"OPTIONS ", b"HTTP/1.")


def parse_http_head(data: bytes) -> dict[str, Any] | None:
    """Read whatever is visible of one HTTP message head, even when it is cut off.

    Only whole header lines are reported. Cut values are never guessed.
    """
    end = data.find(b"\r\n\r\n")
    lines = (data[:end] if end >= 0 else data).split(b"\r\n")
    match = _HTTP_PARTIAL.match(lines[0])
    if not match:
        return None
    # Without the blank line, the last piece may be half a header.
    whole = lines[1:] if end >= 0 else lines[1:-1]
    headers = _parse_headers(b"\r\n".join(whole))
    message: dict[str, Any] = {
        "headers": headers,
        "trailers": {},
        "content_type": headers.get("content-type"),
        "content_length": int(headers["content-length"]) if _is_length(headers.get("content-length", "")) else None,
        "decoded_content_encoding": None,
        "headers_truncated": end < 0,
        "complete": False,
        "truncated": False,
        "body": b"",
    }
    if match.group(1):
        uri = match.group(2).decode("latin-1")
        path, _, query = uri.partition("?")
        message.update(
            type="http_request", method=match.group(1).decode(), uri=uri, path=path, query=query or None,
            version=(match.group(4) or b"").decode() or None,
            uri_truncated=match.group(3) is None,
        )
    else:
        message.update(
            type="http_response", status_code=int(match.group(6)), request_method=None,
            version=match.group(5).decode(), reason=(match.group(7) or b"").decode("latin-1"),
        )
    return message


def parse_http_messages(
    stream: bytes,
    *,
    max_body: int | None = None,
    request_methods: list[str] | None = None,
    stream_closed: bool = False,
    decode_budget: _ByteBudget | None = None,
) -> list[dict[str, Any]]:
    """Walk a reassembled TCP stream and return every HTTP request/response in order.

    request_methods (from the opposite direction) tells HEAD responses apart, and
    stream_closed says whether a close-delimited body is known to be whole.
    decode_budget caps unpacked bodies across calls; past it a body stays packed.
    """
    limit = max_body if max_body is not None else settings.PCAP_ARTIFACT_MAX_SIZE_MB * 1024 * 1024
    results: list[dict[str, Any]] = []
    pos = 0
    response_index = 0
    no_blank_line_before = 0  # the stream holds no blank line that starts before this offset
    while pos < len(stream):
        match = _HTTP_START.search(stream, pos)
        if not match:
            if stream.startswith(_HTTP_STARTS, pos):
                partial = parse_http_head(stream[pos:pos + _MAX_HEADER_BYTES])
                if partial and b"\r\n" not in stream[pos:pos + _MAX_HEADER_BYTES]:
                    results.append(partial)
            break
        # Start the header search on the start line's CRLF so header-less messages work.
        # The search is windowed so a stream full of start lines cannot go quadratic.
        window_end = match.start() + _MAX_HEADER_BYTES
        header_end = stream.find(b"\r\n\r\n", max(match.end() - 2, no_blank_line_before - 3), window_end)
        if header_end < 0:
            no_blank_line_before = max(no_blank_line_before, window_end)
            if window_end >= len(stream):  # the data ends inside the header block
                partial = parse_http_head(stream[match.start():])
                if partial:
                    results.append(partial)
                break
            pos = match.end()  # oversized header block: not a message
            continue
        headers = _parse_headers(stream[match.end():header_end])
        body_start = header_end + 4
        method, target, version = match.group(1), match.group(2), match.group(3) or match.group(4)
        status_code = int(match.group(5)) if match.group(5) else None

        bodyless = False
        request_method = None
        if status_code is not None:
            if request_methods and response_index < len(request_methods):
                request_method = request_methods[response_index]
            if status_code >= 200:
                response_index += 1
            bodyless = status_code < 200 or status_code in (204, 304) or request_method == "HEAD"

        trailers: dict[str, str] = {}
        complete = True
        raw_length = headers.get("content-length")
        if bodyless:
            body, total, end = b"", 0, body_start
        elif "chunked" in headers.get("transfer-encoding", "").lower():
            body, total, end, complete, trailers = _read_chunked(stream, body_start, limit)
        elif raw_length is not None:
            if _is_length(raw_length):
                declared = int(raw_length)
                total = min(declared, len(stream) - body_start)
                complete = total == declared
                end = body_start + total
                body = stream[body_start:body_start + min(total, limit)]
            else:  # conflicting or garbage framing: keep nothing, resync on the next start line
                body, total, end, complete = b"", 0, body_start, False
        elif status_code is not None:  # response delimited by connection close
            total, end, complete = len(stream) - body_start, len(stream), stream_closed
            body = stream[body_start:body_start + limit]
        else:
            body, total, end = b"", 0, body_start

        truncated = total > limit
        encoding = headers.get("content-encoding", "").strip().lower()
        decoded_from = None
        unpack_cut = False
        if body and complete and not truncated:
            room = limit if decode_budget is None else min(limit, decode_budget.limit - decode_budget.used)
            decoded = _decode_content(body, encoding, room) if room > 0 else None
            if decoded is not None:
                body, truncated = decoded
                decoded_from = encoding
                unpack_cut = truncated and room < limit
                if decode_budget is not None:
                    decode_budget.take(len(body))
            elif room <= 0 and encoding in ("gzip", "x-gzip", "deflate"):
                unpack_cut = True

        message: dict[str, Any] = {
            "version": version.decode(),
            "headers": headers,
            "trailers": trailers,
            "content_type": headers.get("content-type"),
            "content_length": total,
            "decoded_content_encoding": decoded_from,
            "complete": complete,
            "truncated": truncated,
            "unpack_budget_hit": unpack_cut,
            "body": body,
        }
        if status_code is None:
            uri = target.decode("latin-1")
            path, _, query = uri.partition("?")
            message.update(
                type="http_request", method=method.decode(), uri=uri, path=path, query=query or None,
            )
        else:
            message.update(
                type="http_response", status_code=status_code, request_method=request_method,
                reason=(match.group(6) or b"").decode("latin-1"),
            )
        results.append(message)
        pos = max(end, body_start)
    return results


def _safe_filename(name: str | None) -> str | None:
    if not name:
        return None
    name = name.replace("\\", "/").rsplit("/", 1)[-1]
    name = "".join(c for c in name if c.isprintable()).strip()
    return name[:255] if name not in ("", ".", "..") else None


def _disposition(headers: dict[str, str]) -> tuple[str | None, bool]:
    """Return (filename, is_attachment) from Content-Disposition, including RFC 2231 names."""
    value = headers.get("content-disposition")
    if not value:
        return None, False
    message = Message()
    message["content-disposition"] = value
    try:
        name = message.get_filename()
    except (ValueError, LookupError, TypeError):  # TypeError: mixed "name*" and "name*0" forms
        name = None
    return _safe_filename(name), value.strip().lower().startswith("attachment")


def _is_carvable_file(content_type: str, detected: str | None, filename: str | None, attachment: bool) -> bool:
    if filename or attachment or detected in _BINARY_MAGIC:
        return True
    if not content_type or content_type.startswith("text/"):
        return False
    return not any(token in content_type for token in ("json", "xml", "javascript", "x-www-form-urlencoded"))


def _form_files(content_type: str, body: bytes) -> Iterator[tuple[str, bytes, str, bool]]:
    """(name, content, declared type, ended properly) of each file in a multipart/form-data body, byte for byte."""
    header = Message()
    header["content-type"] = content_type
    try:
        boundary = header.get_param("boundary")
    except (ValueError, LookupError, TypeError):
        return
    if not isinstance(boundary, str) or not boundary:
        return
    # A boundary is only one when a new line or the closing "--" follows, so look-alikes inside a file stay in it.
    delimiter = re.escape(b"\r\n--" + boundary.encode("latin-1", "replace")) + rb"(?=\r\n|--)"
    pieces = re.split(delimiter, b"\r\n" + body)
    found = 0
    for index, piece in enumerate(pieces[1:], start=1):
        if piece.startswith(b"--") or found >= limits._MAX_FILES_PER_FORM:
            return
        head, separator, content = piece[2:].partition(b"\r\n\r\n")
        # A real part header is a few hundred bytes, and reading headers is quadratic in the number of lines.
        if not separator or len(head) > _MAX_PART_HEADER_BYTES:
            continue
        headers = _parse_headers(head)
        # Browsers send file names as UTF-8; the header reader decodes byte for byte.
        disposition = headers.get("content-disposition", "").encode("latin-1").decode("utf-8", "replace")
        name, _attachment = _disposition({"content-disposition": disposition})
        if not name or not content:
            continue
        found += 1
        declared = headers.get("content-type", "").split(";")[0].strip().lower()
        yield name, content, declared, index < len(pieces) - 1


def _uploaded_files(message: dict[str, Any], body: bytes) -> Iterator[tuple[str | None, bytes, str, bool]]:
    """The files one HTTP request sent: a form's file parts, or a body that is itself a file."""
    declared_type = message["headers"].get("content-type") or ""
    content_type = declared_type.split(";")[0].strip().lower()
    if content_type.startswith("multipart/"):
        if content_type == "multipart/form-data":
            yield from _form_files(declared_type, body)
        return
    name, attachment = _disposition(message["headers"])
    is_put = message["method"] == "PUT"
    if not name and is_put:
        candidate = _safe_filename(urllib.parse.unquote(message["uri"].split("?", 1)[0]))
        name = candidate if candidate and "." in candidate else None
    detected = _detect_magic_type(body)
    # An unnamed POST body is usually an API call, so only real file formats count for those.
    if body and (name or detected in _BINARY_MAGIC or (is_put and _is_carvable_file(content_type, detected, None, attachment))):
        yield name, body, content_type, True


def _artifact_extension(detected: str | None, filename: str | None, content_type: str) -> str:
    if detected in _TYPE_EXTENSIONS:
        return _TYPE_EXTENSIONS[detected]
    if filename and "." in filename:
        suffix = re.sub(r"[^a-z0-9]", "", filename.rsplit(".", 1)[-1].lower())[:10]
        if suffix:
            return suffix
    return (mimetypes.guess_extension(content_type) or ".bin").lstrip(".") if content_type else "bin"


def _clean(value: Any) -> Any:
    """PostgreSQL text and JSONB reject NUL, which hostile captures can contain."""
    if isinstance(value, str):
        return value.replace("\x00", "")
    if isinstance(value, dict):
        return {_clean(k): _clean(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_clean(v) for v in value]
    return value


def parse_dns_packet(payload: bytes) -> dict[str, Any] | None:
    """Parse standard DNS queries and responses from packet payload bytes."""
    if len(payload) < 12:
        return None
    tid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", payload[:12])
    is_response = bool(flags & 0x8000)
    offset = 12
    # Port 53 also carries VPNs and scanners; without a question there is nothing to call a domain.
    if qdcount == 0:
        return None

    # Parse query name
    labels = []
    while offset < len(payload):
        length = payload[offset]
        if length == 0:
            offset += 1
            break
        if (length & 0xC0) == 0xC0:
            offset += 2
            break
        if length > 63:  # 0x40/0x80 prefixes are reserved: these bytes are not DNS
            return None
        offset += 1
        if offset + length > len(payload):
            break
        labels.append(payload[offset:offset + length].decode("utf-8", errors="replace"))
        offset += length

    qname = ".".join(labels)
    if len(qname) > 253:
        return None
    if offset + 4 <= len(payload):
        qtype, _qclass = struct.unpack("!HH", payload[offset:offset + 4])
        offset += 4
    else:
        qtype = 1

    answers = []
    for _ in range(ancount):
        if offset >= len(payload):
            break
        if (payload[offset] & 0xC0) == 0xC0:
            offset += 2
        else:
            while offset < len(payload) and payload[offset] != 0:
                if payload[offset] & 0xC0 == 0xC0:  # labels may end in a pointer
                    offset += 1
                    break
                offset += 1 + payload[offset]
            offset += 1
        if offset + 10 <= len(payload):
            atype, _aclass, ttl, rdlen = struct.unpack("!HHIH", payload[offset:offset + 10])
            offset += 10
            rdata_bytes = payload[offset:offset + rdlen]
            offset += rdlen
            if atype == 1 and len(rdata_bytes) == 4:
                import socket
                try:
                    rdata = socket.inet_ntoa(rdata_bytes)
                except (OSError, ValueError):
                    rdata = rdata_bytes.hex()
            elif atype == 28 and len(rdata_bytes) == 16:
                import socket
                try:
                    rdata = socket.inet_ntop(socket.AF_INET6, rdata_bytes)
                except (OSError, ValueError):
                    rdata = rdata_bytes.hex()
            else:
                rdata = rdata_bytes.hex()
            answers.append({"type": atype, "ttl": ttl, "rdata": rdata})

    return {
        "transaction_id": tid,
        "is_response": is_response,
        "query_name": qname,
        "query_type": qtype,
        "answers": answers,
    }


def parse_tls_client_hello(payload: bytes) -> dict[str, Any] | None:
    """Extract SNI hostname, supported groups, and compute JA3 hash from ClientHello."""
    if len(payload) < 44 or payload[0] != 0x16 or payload[1] != 0x03 or payload[5] != 0x01:
        return None

    ver = (payload[9] << 8) | payload[10]
    sess_id_len = payload[43]
    offset = 44 + sess_id_len
    if len(payload) < offset + 2:
        return None

    ciphers_len = struct.unpack("!H", payload[offset:offset + 2])[0]
    offset += 2
    ciphers = []
    for i in range(0, ciphers_len, 2):
        if offset + i + 2 > len(payload):
            break
        c = struct.unpack("!H", payload[offset + i:offset + i + 2])[0]
        if (c & 0x0F0F) != 0x0A0A:  # Filter GREASE ciphers
            ciphers.append(c)
    offset += ciphers_len

    if len(payload) < offset + 1:
        return None
    comp_len = payload[offset]
    offset += 1 + comp_len

    if len(payload) < offset + 2:
        return None
    exts_len = struct.unpack("!H", payload[offset:offset + 2])[0]
    offset += 2

    extensions = []
    curves = []
    points = []
    sni = None
    ext_end = min(len(payload), offset + exts_len)

    while offset + 4 <= ext_end:
        etype, elen = struct.unpack("!HH", payload[offset:offset + 4])
        offset += 4
        edata = payload[offset:offset + elen]
        offset += elen

        if (etype & 0x0F0F) != 0x0A0A:
            extensions.append(etype)
        if etype == 0:  # Server Name Indication (SNI)
            if len(edata) >= 5:
                name_len = struct.unpack("!H", edata[3:5])[0]
                sni = edata[5:5 + name_len].decode("utf-8", errors="replace")
        elif etype == 10:  # Supported groups / Elliptic Curves
            if len(edata) >= 2:
                g_len = struct.unpack("!H", edata[:2])[0]
                for j in range(2, min(len(edata), 2 + g_len) - 1, 2):
                    g = struct.unpack("!H", edata[j:j + 2])[0]
                    if (g & 0x0F0F) != 0x0A0A:
                        curves.append(g)
        elif etype == 11:  # EC Point Formats
            if len(edata) >= 1:
                p_len = edata[0]
                points = list(edata[1:1 + p_len])

    ja3_str = f"{ver},{'-'.join(map(str, ciphers))},{'-'.join(map(str, extensions))},{'-'.join(map(str, curves))},{'-'.join(map(str, points))}"
    ja3_hash = hashlib.md5(ja3_str.encode()).hexdigest()
    return {"sni": sni, "ja3_hash": ja3_hash, "ja3_string": ja3_str, "version": hex(ver)}


def _client_hello_bytes(stream: bytes) -> bytes:
    """Rejoin a ClientHello that spans several TLS handshake records."""
    if len(stream) < 9 or stream[0] != 0x16 or stream[5] != 0x01:
        return stream
    needed = 4 + int.from_bytes(stream[6:9], "big")
    handshake = bytearray()
    pos = 0
    while len(handshake) < needed and pos + 5 <= len(stream) and stream[pos] == 0x16:
        record_len = int.from_bytes(stream[pos + 3:pos + 5], "big")
        handshake.extend(stream[pos + 5:pos + 5 + record_len])
        pos += 5 + record_len
    return stream[:3] + min(len(handshake), 0xFFFF).to_bytes(2, "big") + bytes(handshake)


def _iter_dns_tcp_messages(stream: bytes) -> Iterator[bytes]:
    """Split a DNS-over-TCP stream on its 2-byte length prefixes."""
    pos = 0
    while pos + 2 <= len(stream):
        size = int.from_bytes(stream[pos:pos + 2], "big")
        if size < 12 or pos + 2 + size > len(stream):
            return
        yield stream[pos + 2:pos + 2 + size]
        pos += 2 + size


def _safe_parse(parser: Any, payload: bytes) -> dict[str, Any] | None:
    try:
        return parser(payload)
    except (struct.error, IndexError, ValueError):
        return None


def _body_missing_reason(message: dict[str, Any], body: bytes) -> str | None:
    """Say why a response that should have a body has none, instead of showing an empty one."""
    if body or message.get("request_method") == "HEAD" or message["status_code"] in (204, 304) or message["status_code"] < 200:
        return None
    if message.get("headers_truncated"):
        return "Packet cut inside the headers; body never recorded."
    if message.get("content_length"):
        return "Body declared but not in the capture."
    return None


class _ArtifactCollector:
    """Builds pcap_artifacts rows and stores carved bytes for one run."""

    def __init__(self, run_id: str, evidence_id: int) -> None:
        self.run_id = run_id
        self.evidence_id = evidence_id
        self.prefix = f"analysis-{run_id}"
        self.storage = get_storage_backend()
        self.rows: list[PcapArtifacts] = []
        self.dropped = 0
        self.unpack_budget = _ByteBudget(limits._DECODED_BODY_BUDGET_BYTES)
        self.not_unpacked = 0

    def add(self, artifact_type: str, ids: tuple[int | None, int | None], metadata: dict[str, Any],
            size_bytes: int, **columns: Any) -> None:
        if len(self.rows) >= limits._MAX_ARTIFACTS_PER_RUN:
            self.dropped += 1
            return
        self.rows.append(PcapArtifacts(
            run_id=self.run_id, evidence_id=self.evidence_id, flow_id=ids[0], session_id=ids[1],
            artifact_type=artifact_type, storage_prefix=self.prefix,
            metadata_json=_clean(metadata), size_bytes=size_bytes, **_clean(columns),
        ))

    def store(self, body: bytes, extension: str) -> dict[str, Any]:
        columns: dict[str, Any] = {
            "sha256": hashlib.sha256(body).hexdigest(),
            "md5": hashlib.md5(body).hexdigest(),
        }
        if len(self.rows) >= limits._MAX_ARTIFACTS_PER_RUN:
            return columns
        try:
            columns["storage_key"], _ = self.storage.save_artifact(self.prefix, body, extension)
        except Exception as exc:
            logger.warning("Failed to store artifact body for run %s: %s", self.run_id, exc)
            columns["extraction_error"] = f"Carved bytes could not be stored: {exc}"[:500]
        return columns

    def dns(self, payload: bytes, ids: tuple[int | None, int | None], transport: str, flow_key: str) -> None:
        info = _safe_parse(parse_dns_packet, payload)
        if info and info.get("query_name"):
            self.add(
                "dns_response" if info["is_response"] else "dns_query", ids,
                {**info, "transport": transport, "flow_key": flow_key}, len(payload), source_protocol="dns",
            )

    def tls(self, stream: bytes, ids: tuple[int | None, int | None], flow_key: str) -> None:
        info = _safe_parse(parse_tls_client_hello, _client_hello_bytes(stream[:70_000]))
        if not info:
            return
        info["flow_key"] = flow_key
        record_size = min(len(stream), 5 + int.from_bytes(stream[3:5], "big"))
        self.add("tls_client_hello", ids, info, record_size, source_protocol="tls")
        self.add(
            "tls_ja3", ids,
            {"ja3_hash": info["ja3_hash"], "ja3_string": info["ja3_string"], "flow_key": flow_key},
            len(info["ja3_hash"]), source_protocol="tls",
        )

    def http(self, client: bytes, server: bytes, ids: tuple[int | None, int | None], flow_key: str,
             closed: bool, seen_at: str, after_gap: tuple[list[bytes], list[bytes]] = ([], [])) -> None:
        """Transactions from a reassembled stream, plus any readable data beyond gaps."""
        budget = self.unpack_budget
        requests = [m for m in parse_http_messages(client, decode_budget=budget) if m["type"] == "http_request"]
        responses = [
            m for m in parse_http_messages(
                server, request_methods=[r["method"] for r in requests], stream_closed=closed, decode_budget=budget,
            )
            if m["type"] == "http_response"
        ]
        for kind, bucket, islands in (("http_request", requests, after_gap[0]), ("http_response", responses, after_gap[1])):
            for island in islands:
                bucket.extend(
                    {**m, "after_gap": True} for m in parse_http_messages(island, decode_budget=budget) if m["type"] == kind
                )
        for message in requests + responses:
            message["seen_at"] = seen_at
            self.not_unpacked += message["unpack_budget_hit"]
        self._emit_http(requests, responses, ids, flow_key)

    def http_heads(self, heads: list[tuple[str, bool, bytes]], ids: tuple[int | None, int | None],
                   flow_key: str) -> None:
        """Transactions read packet by packet, for streams the capture cut short."""
        requests: list[dict[str, Any]] = []
        responses: list[dict[str, Any]] = []
        waiting: list[int] = []
        for seen_at, from_client, data in heads:  # already in capture order
            message = parse_http_head(data)
            if not message or (message["type"] == "http_request") != from_client:
                continue
            message["seen_at"] = seen_at
            if from_client:
                waiting.append(len(requests))
                requests.append(message)
            else:
                message["pair"] = None
                if waiting:  # HTTP/1.x answers requests in order
                    message["pair"] = waiting.pop(0) if message["status_code"] >= 200 else waiting[0]
                    message["request_method"] = requests[message["pair"]]["method"]
                responses.append(message)
        self._emit_http(requests, responses, ids, flow_key)

    def _emit_uploads(self, message: dict[str, Any], body: bytes, ids: tuple[int | None, int | None],
                      url: str, where: dict[str, Any]) -> None:
        """List each uploaded file as a file of its own, so it has a name and a hash that can be matched."""
        for name, content, declared, ended in _uploaded_files(message, body):
            detected = _detect_magic_type(content)
            extension = _artifact_extension(detected, name, declared)
            columns = self.store(content, extension)
            self.add(
                "http_file", ids,
                {**where, "direction": "upload", "method": message["method"], "seen_at": message.get("seen_at")},
                len(content), filename=name or f"carved-{columns['sha256'][:12]}.{extension}",
                content_type=declared[:255] or None, detected_type=detected, source_uri=url[:1024],
                source_protocol="http", is_complete=ended and message["complete"] and not message["truncated"],
                max_size_exceeded=message["truncated"], **columns,
            )

    def _emit_http(self, requests: list[dict[str, Any]], responses: list[dict[str, Any]],
                   ids: tuple[int | None, int | None], flow_key: str) -> None:
        exchanges: list[tuple[str, str]] = []  # (url, uri) per request, in pipeline order
        for index, message in enumerate(requests):
            body = message.pop("body")
            headers = message["headers"]
            host = headers.get("host")
            uri = message["uri"]
            url = f"http://{host}{uri}" if host and uri.startswith("/") else uri
            exchanges.append((url, uri))
            content_type = (headers.get("content-type") or "").split(";")[0].strip().lower()
            detected = _detect_magic_type(body)
            columns = self.store(body, _artifact_extension(detected, None, content_type)) if body else {}
            textual = body and detected not in _BINARY_MAGIC
            self.add(
                "http_request", ids,
                {
                    **message, "host": host, "user_agent": headers.get("user-agent"),
                    "cookies": headers.get("cookie"), "transaction_index": index, "flow_key": flow_key,
                    "body_preview": body[:4096].decode("latin-1") if textual else None,
                },
                len(body), content_type=content_type[:255] or None, detected_type=detected,
                content_length=message["content_length"], source_uri=url[:1024], source_protocol="http",
                is_complete=message["complete"] and not message["truncated"],
                max_size_exceeded=message["truncated"], **columns,
            )
            self._emit_uploads(message, body, ids, url, {"transaction_index": index, "flow_key": flow_key})

        index = 0
        for message in responses:
            body = message.pop("body")
            headers = message["headers"]
            pair = message.pop("pair", index)  # per-packet heads carry their own pairing (or None)
            url, uri = exchanges[pair] if pair is not None and pair < len(exchanges) else (None, None)
            if message["status_code"] >= 200:
                index += 1
            content_type = (headers.get("content-type") or "").split(";")[0].strip().lower()
            detected = _detect_magic_type(body)
            filename, attachment = _disposition(headers)
            is_file = bool(body) and _is_carvable_file(content_type, detected, filename, attachment)
            extension = _artifact_extension(detected, filename, content_type)
            columns = self.store(body, extension) if body else {}
            if is_file and not filename:
                path = urllib.parse.unquote((uri or "").split("?", 1)[0])
                candidate = _safe_filename(path)
                filename = candidate if candidate and "." in candidate else f"carved-{columns['sha256'][:12]}.{extension}"
            self.add(
                "http_file" if is_file else "http_response", ids,
                {
                    **message, "filename": filename, "transaction_index": pair, "flow_key": flow_key,
                    "body_missing": _body_missing_reason(message, body),
                },
                len(body), filename=filename, content_type=content_type[:255] or None, detected_type=detected,
                content_length=message["content_length"], source_uri=url[:1024] if url else None,
                source_protocol="http", is_complete=message["complete"] and not message["truncated"],
                max_size_exceeded=message["truncated"], **columns,
            )
