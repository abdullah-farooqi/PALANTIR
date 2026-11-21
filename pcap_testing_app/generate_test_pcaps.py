#!/usr/bin/env python3
"""Generate high-fidelity test PCAPs for the 6 advanced verification scenarios:
1. multi_file_downloads.pcap (PDF, PNG, ZIP in 3 streams)
2. concurrent_connections.pcap (Interleaved TCP flows)
3. chunked_transfer.pcap (Transfer-Encoding: chunked)
4. tcp_retransmit_ooo.pcap (Out-of-order sequence segments and duplicate retransmissions)
5. large_file_transfer.pcap (1MB segmented file download for stress testing)
6. https_tls_traffic.pcap (TLS 1.2/1.3 ClientHello, SNI, encrypted records)
"""

import os
import struct
import zlib
from scapy.all import Ether, IP, TCP, wrpcap, Raw

OUTPUT_DIR = "/var/lib/palantir-evidence/testing"
os.makedirs(OUTPUT_DIR, exist_ok=True)

def make_tcp_handshake(src_ip, dst_ip, sport, dport, isn_c=1000, isn_s=5000, base_time=1700000000.0):
    pkts = []
    # SYN
    syn = Ether()/IP(src=src_ip, dst=dst_ip)/TCP(sport=sport, dport=dport, flags="S", seq=isn_c, ack=0, window=64240)
    syn.time = base_time
    pkts.append(syn)
    # SYN-ACK
    synack = Ether()/IP(src=dst_ip, dst=src_ip)/TCP(sport=dport, dport=sport, flags="SA", seq=isn_s, ack=isn_c+1, window=65535)
    synack.time = base_time + 0.005
    pkts.append(synack)
    # ACK
    ack = Ether()/IP(src=src_ip, dst=dst_ip)/TCP(sport=sport, dport=dport, flags="A", seq=isn_c+1, ack=isn_s+1, window=64240)
    ack.time = base_time + 0.010
    pkts.append(ack)
    return pkts, isn_c+1, isn_s+1, base_time + 0.015

def make_http_exchange(src_ip, dst_ip, sport, dport, req_payload, resp_payload, isn_c, isn_s, t_curr, max_seg=1400):
    pkts = []
    # Client sends request
    req_pkt = Ether()/IP(src=src_ip, dst=dst_ip)/TCP(sport=sport, dport=dport, flags="PA", seq=isn_c, ack=isn_s, window=64240)/Raw(load=req_payload)
    req_pkt.time = t_curr
    pkts.append(req_pkt)
    seq_c = isn_c + len(req_payload)
    t_curr += 0.010

    # Server sends response, chunked across segments if needed
    seq_s = isn_s
    offset = 0
    while offset < len(resp_payload):
        chunk = resp_payload[offset:offset+max_seg]
        flags = "PA" if (offset + len(chunk) >= len(resp_payload)) else "A"
        resp_pkt = Ether()/IP(src=dst_ip, dst=src_ip)/TCP(sport=dport, dport=sport, flags=flags, seq=seq_s, ack=seq_c, window=65535)/Raw(load=chunk)
        resp_pkt.time = t_curr
        pkts.append(resp_pkt)
        seq_s += len(chunk)
        offset += len(chunk)
        t_curr += 0.005

    # Client ACKs
    ack_pkt = Ether()/IP(src=src_ip, dst=dst_ip)/TCP(sport=sport, dport=dport, flags="A", seq=seq_c, ack=seq_s, window=64240)
    ack_pkt.time = t_curr
    pkts.append(ack_pkt)
    t_curr += 0.005
    return pkts, t_curr

# ── 1. Multiple File Downloads (PDF, PNG, ZIP) ────────────────────────────────
print("Generating test1_multi_file_downloads.pcap...")
pkts_1 = []
files = [
    ("report.pdf", "application/pdf", b"%PDF-1.4\n1 0 obj\n<< /Title (Forensic Report) >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n"),
    ("logo.png", "image/png", b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x10\x00\x00\x00\x10\x08\x06\x00\x00\x00\x1f\xf3\xffa\x00\x00\x00\x00IEND\xaeB`\x82"),
    ("backup.zip", "application/zip", b"PK\x03\x04\x14\x00\x00\x00\x08\x00\x00\x00\x00\x00" + b"X"*60 + b"PK\x01\x02\x14\x00\x14\x00\x00\x00" + b"PK\x05\x06" + b"\x00"*18)
]
t = 1700001000.0
for idx, (fname, ctype, body) in enumerate(files):
    sport = 52000 + idx
    hs_pkts, seq_c, seq_s, t = make_tcp_handshake("192.168.1.50", "93.184.216.34", sport, 80, 10000*(idx+1), 20000*(idx+1), t)
    pkts_1.extend(hs_pkts)

    req = f"GET /files/{fname} HTTP/1.1\r\nHost: cdn.example.com\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\n\r\n".encode()
    resp_hdr = (
        f"HTTP/1.1 200 OK\r\n"
        f"Content-Type: {ctype}\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Content-Disposition: attachment; filename=\"{fname}\"\r\n"
        f"Connection: close\r\n\r\n"
    ).encode()
    exch_pkts, t = make_http_exchange("192.168.1.50", "93.184.216.34", sport, 80, req, resp_hdr + body, seq_c, seq_s, t)
    pkts_1.extend(exch_pkts)
    t += 0.05

wrpcap(f"{OUTPUT_DIR}/test1_multi_file_downloads.pcap", pkts_1)

# ── 2. Concurrent HTTP Connections ────────────────────────────────────────────
print("Generating test2_concurrent_connections.pcap...")
# Overleaved packets across two flows
hs1, s_c1, s_s1, _ = make_tcp_handshake("10.0.0.10", "198.51.100.5", 41001, 8080, 1000, 5000, 1700002000.0)
hs2, s_c2, s_s2, _ = make_tcp_handshake("10.0.0.10", "198.51.100.5", 41002, 8080, 2000, 6000, 1700002000.002)

req1 = b"GET /streamA.bin HTTP/1.1\r\nHost: data.server.net\r\n\r\n"
resp1 = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 200\r\nContent-Disposition: attachment; filename=\"streamA.bin\"\r\n\r\n" + b"A"*200

req2 = b"GET /streamB.bin HTTP/1.1\r\nHost: data.server.net\r\n\r\n"
resp2 = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 200\r\nContent-Disposition: attachment; filename=\"streamB.bin\"\r\n\r\n" + b"B"*200

pkts_c1, _ = make_http_exchange("10.0.0.10", "198.51.100.5", 41001, 8080, req1, resp1, s_c1, s_s1, 1700002000.020)
pkts_c2, _ = make_http_exchange("10.0.0.10", "198.51.100.5", 41002, 8080, req2, resp2, s_c2, s_s2, 1700002000.022)

# Interleave the packet streams chronologically
all_concurrent = sorted(hs1 + hs2 + pkts_c1 + pkts_c2, key=lambda p: float(p.time))
wrpcap(f"{OUTPUT_DIR}/test2_concurrent_connections.pcap", all_concurrent)

# ── 3. Chunked Transfer Encoding ──────────────────────────────────────────────
print("Generating test3_chunked_transfer.pcap...")
hs3, s_c3, s_s3, t3 = make_tcp_handshake("172.16.0.4", "203.0.113.88", 55555, 80, 77000, 88000, 1700003000.0)
chunked_body = b"4\r\nWiki\r\n6\r\npedia \r\nE\r\nin \r\n\r\nchunks.\r\n0\r\n\r\n"
req3 = b"GET /chunked_doc.txt HTTP/1.1\r\nHost: stream.org\r\n\r\n"
resp3 = (
    b"HTTP/1.1 200 OK\r\n"
    b"Content-Type: text/plain\r\n"
    b"Transfer-Encoding: chunked\r\n"
    b"Content-Disposition: attachment; filename=\"chunked_doc.txt\"\r\n\r\n"
    + chunked_body
)
pkts_3, _ = make_http_exchange("172.16.0.4", "203.0.113.88", 55555, 80, req3, resp3, s_c3, s_s3, t3)
wrpcap(f"{OUTPUT_DIR}/test3_chunked_transfer.pcap", hs3 + pkts_3)

# ── 4. Out-of-Order & Retransmissions ─────────────────────────────────────────
print("Generating test4_tcp_retransmit_ooo.pcap...")
hs4, s_c4, s_s4, t4 = make_tcp_handshake("192.168.100.2", "198.51.100.77", 49152, 80, 50000, 90000, 1700004000.0)
req4 = b"GET /reordered_data.bin HTTP/1.1\r\nHost: sync.test\r\n\r\n"
hdr4 = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 300\r\nContent-Disposition: attachment; filename=\"reordered_data.bin\"\r\n\r\n"
part1 = b"1"*100
part2 = b"2"*100
part3 = b"3"*100

req_p = Ether()/IP(src="192.168.100.2", dst="198.51.100.77")/TCP(sport=49152, dport=80, flags="PA", seq=s_c4, ack=s_s4)/Raw(load=req4)
req_p.time = t4

# Header segment
p_hdr = Ether()/IP(src="198.51.100.77", dst="192.168.100.2")/TCP(sport=80, dport=49152, flags="A", seq=s_s4, ack=s_c4+len(req4))/Raw(load=hdr4)
p_hdr.time = t4 + 0.010
seq_cur = s_s4 + len(hdr4)

# Segment 1 (Part 1)
p_seg1 = Ether()/IP(src="198.51.100.77", dst="192.168.100.2")/TCP(sport=80, dport=49152, flags="A", seq=seq_cur, ack=s_c4+len(req4))/Raw(load=part1)
p_seg1.time = t4 + 0.020

# Segment 2 (Part 2)
p_seg2 = Ether()/IP(src="198.51.100.77", dst="192.168.100.2")/TCP(sport=80, dport=49152, flags="A", seq=seq_cur+100, ack=s_c4+len(req4))/Raw(load=part2)
p_seg2.time = t4 + 0.025

# Segment 3 (Part 3)
p_seg3 = Ether()/IP(src="198.51.100.77", dst="192.168.100.2")/TCP(sport=80, dport=49152, flags="PA", seq=seq_cur+200, ack=s_c4+len(req4))/Raw(load=part3)
p_seg3.time = t4 + 0.030

# Duplicate / Retransmission of Part 2
p_seg2_retrans = Ether()/IP(src="198.51.100.77", dst="192.168.100.2")/TCP(sport=80, dport=49152, flags="A", seq=seq_cur+100, ack=s_c4+len(req4))/Raw(load=part2)
p_seg2_retrans.time = t4 + 0.040

# Invert arrival: Deliver Seg 3 before Seg 2, followed by retransmitted Seg 2
ooo_packets = hs4 + [req_p, p_hdr, p_seg1, p_seg3, p_seg2, p_seg2_retrans]
wrpcap(f"{OUTPUT_DIR}/test4_tcp_retransmit_ooo.pcap", ooo_packets)

# ── 5. Large File Reconstruction (600 KB segment test) ───────────────────────
print("Generating test5_large_file_reconstruction.pcap...")
hs5, s_c5, s_s5, t5 = make_tcp_handshake("10.10.10.5", "10.10.10.1", 38888, 80, 111111, 222222, 1700005000.0)
large_payload = b"PALANTIR_FORENSIC_PAYLOAD_BLOCK_" * 16384  # 524,288 bytes (~512KB)
req5 = b"GET /large_bundle.bin HTTP/1.1\r\nHost: archive.storage\r\n\r\n"
resp_hdr5 = (
    "HTTP/1.1 200 OK\r\n"
    "Content-Type: application/octet-stream\r\n"
    f"Content-Length: {len(large_payload)}\r\n"
    "Content-Disposition: attachment; filename=\"large_bundle.bin\"\r\n\r\n"
).encode()
pkts_5, _ = make_http_exchange("10.10.10.5", "10.10.10.1", 38888, 80, req5, resp_hdr5 + large_payload, s_c5, s_s5, t5, max_seg=1420)
wrpcap(f"{OUTPUT_DIR}/test5_large_file_reconstruction.pcap", hs5 + pkts_5)

# ── 6. HTTPS TLS Traffic ──────────────────────────────────────────────────────
print("Generating test6_https_tls_traffic.pcap...")
hs6, s_c6, s_s6, t6 = make_tcp_handshake("192.168.1.10", "104.244.42.1", 44321, 443, 88888, 99999, 1700006000.0)
# TLS 1.2 ClientHello with SNI = secure.bank.corp
sni_bytes = b"secure.bank.corp"
sni_ext = struct.pack("!HHH", 0x0000, len(sni_bytes) + 5, len(sni_bytes) + 3) + b"\x00" + struct.pack("!H", len(sni_bytes)) + sni_bytes
extensions_data = sni_ext + b"\x00\x0a\x00\x04\x00\x02\x00\x1d"  # supported groups
ch_payload = (
    b"\x03\x03" + b"R"*32 + b"\x00" +  # TLS 1.2, random, session ID len 0
    struct.pack("!H", 4) + b"\xc0\x2f\xc0\x30" +  # Cipher suites
    b"\x01\x00" +  # Compression
    struct.pack("!H", len(extensions_data)) + extensions_data
)
client_hello_record = b"\x16\x03\x01" + struct.pack("!H", len(ch_payload) + 4) + b"\x01\x00" + struct.pack("!H", len(ch_payload)) + ch_payload
tls_req_pkt = Ether()/IP(src="192.168.1.10", dst="104.244.42.1")/TCP(sport=44321, dport=443, flags="PA", seq=s_c6, ack=s_s6)/Raw(load=client_hello_record)
tls_req_pkt.time = t6 + 0.010

# Server response with encrypted TLS Application Data (opaque ciphertext)
encrypted_app_data = b"\x17\x03\x03\x01\x00" + b"\xfe\xca\x00\x11" * 64
tls_resp_pkt = Ether()/IP(src="104.244.42.1", dst="192.168.1.10")/TCP(sport=443, dport=44321, flags="PA", seq=s_s6, ack=s_c6+len(client_hello_record))/Raw(load=encrypted_app_data)
tls_resp_pkt.time = t6 + 0.020

wrpcap(f"{OUTPUT_DIR}/test6_https_tls_traffic.pcap", hs6 + [tls_req_pkt, tls_resp_pkt])

print("All 6 test PCAPs generated successfully in", OUTPUT_DIR)
