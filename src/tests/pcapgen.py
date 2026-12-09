"""Build tiny synthetic pcap files (raw-IP link type) for parser edge-case tests."""

from __future__ import annotations

import ipaddress
import struct

from analysis.parse_pcap import ACK, FIN, RST, SYN  # noqa: F401  (re-exported for tests)

LINKTYPE_RAW = 101


def ip_tcp(src: str, dst: str, sport: int, dport: int, flags: int, seq: int = 0, ack: int = 0,
           payload: bytes = b"") -> bytes:
    tcp = struct.pack(">HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0) + payload
    return _ip(src, dst, 6, tcp)


def ip_udp(src: str, dst: str, sport: int, dport: int, payload: bytes = b"") -> bytes:
    udp = struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload
    return _ip(src, dst, 17, udp)


def dns_query(qid: int, name: str, qtype: str) -> bytes:
    from dnslib import DNSRecord
    rec = DNSRecord.question(name, qtype)
    rec.header.id = qid
    return rec.pack()


def dns_reply(query: bytes, answer: str | None = None) -> bytes:
    from dnslib import QTYPE, RR, A, AAAA, DNSRecord
    q = DNSRecord.parse(query)
    r = q.reply()
    if answer:
        rtype = QTYPE[q.q.qtype]
        r.add_answer(RR(q.q.qname, q.q.qtype, rdata=(AAAA if rtype == "AAAA" else A)(answer), ttl=0))
    return r.pack()


def ip_icmp(src: str, dst: str, icmp_type: int, code: int = 0) -> bytes:
    v6 = ":" in src
    return _ip(src, dst, 58 if v6 else 1, bytes([icmp_type, code, 0, 0, 0, 0, 0, 0]))


def _ip(src: str, dst: str, proto: int, l4: bytes) -> bytes:
    s, d = ipaddress.ip_address(src), ipaddress.ip_address(dst)
    if s.version == 4:
        return struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), 0, 0, 64, proto, 0,
                           s.packed, d.packed) + l4
    return struct.pack(">IHBB16s16s", 6 << 28, len(l4), proto, 64, s.packed, d.packed) + l4


def pcap(frames: list[tuple[int, bytes]], nanosecond: bool = False) -> bytes:
    """frames: [(timestamp_ns, raw IP packet)] -> pcap bytes (little-endian)."""
    magic = bytes.fromhex("4d3cb2a1") if nanosecond else bytes.fromhex("d4c3b2a1")
    out = bytearray(magic + struct.pack("<HHiIII", 2, 4, 0, 0, 262144, LINKTYPE_RAW))
    for ts, frame in frames:
        sec, rem = divmod(ts, 1_000_000_000)
        frac = rem if nanosecond else rem // 1000
        out += struct.pack("<IIII", sec, frac, len(frame), len(frame)) + frame
    return bytes(out)


MS = 1_000_000
C4, S4 = "192.0.2.1", "192.0.2.2"
C6, S6 = "2001:db8:28:6::1", "2001:db8:28:6::2"


def handshake(t0: int, c: str, s: str, sport: int, rtt_ms: int = 20, data: bool = True,
              isn: int = 1000, server_isn: int = 5000) -> list[tuple[int, bytes]]:
    """SYN at t0, SYN-ACK at t0+rtt, ACK right after, then optional GET and HTTP 200."""
    t_sa = t0 + rtt_ms * MS
    frames = [
        (t0, ip_tcp(c, s, sport, 80, SYN, seq=isn)),
        (t_sa, ip_tcp(s, c, 80, sport, SYN | ACK, seq=server_isn, ack=isn + 1)),
        (t_sa + 30_000, ip_tcp(c, s, sport, 80, ACK, seq=isn + 1, ack=server_isn + 1)),
    ]
    if data:
        frames += [
            (t_sa + 60_000, ip_tcp(c, s, sport, 80, ACK | 0x08, seq=isn + 1, ack=server_isn + 1,
                                   payload=b"GET / HTTP/1.1\r\n\r\n")),
            (t_sa + rtt_ms * MS, ip_tcp(s, c, 80, sport, ACK | 0x08, seq=server_isn + 1, ack=isn + 19,
                                        payload=b"HTTP/1.1 200 OK\r\n\r\nHappyLab\n")),
        ]
    return frames


def tls_exchange(t0: int, c: str, s: str, sport: int, chunks: list[tuple[str, bytes]], rtt_ms: int = 20,
                 mss: int = 1448, isn: int = 1000, server_isn: int = 5000, gap_ns: int = 50_000
                 ) -> list[tuple[int, bytes]]:
    """A TCP handshake on port 443, then `chunks` [("c"|"s", bytes)] as data segments, split at mss.

    Timing as a capture at the client sees it: SYN at t0, SYN-ACK at t0 + rtt, the client's ACK 30 us
    later. Segments within a flight are gap_ns apart. A server flight arrives one RTT after the client
    flight it answers began; the client answers a server flight gap_ns after its last segment arrived."""
    t_sa = t0 + rtt_ms * MS
    frames = [(t0, ip_tcp(c, s, sport, 443, SYN, seq=isn)),
              (t_sa, ip_tcp(s, c, 443, sport, SYN | ACK, seq=server_isn, ack=isn + 1)),
              (t_sa + 30_000, ip_tcp(c, s, sport, 443, ACK, seq=isn + 1, ack=server_isn + 1))]
    cseq, sseq = isn + 1, server_isn + 1
    t, prev_dir, flight_start = t_sa + 60_000, "c", t_sa + 60_000
    for d, data in chunks:
        if d != prev_dir:
            t = flight_start + rtt_ms * MS if d == "s" else t
            flight_start, prev_dir = t, d
        for i in range(0, len(data), mss):
            seg = data[i:i + mss]
            if d == "c":
                frames.append((t, ip_tcp(c, s, sport, 443, ACK | 0x08, seq=cseq, ack=sseq, payload=seg)))
                cseq += len(seg)
            else:
                frames.append((t, ip_tcp(s, c, 443, sport, ACK | 0x08, seq=sseq, ack=cseq, payload=seg)))
                sseq += len(seg)
            t += gap_ns
    return frames


def tls_record(ctype: int, body: bytes, version: int = 0x0303) -> bytes:
    return bytes([ctype]) + version.to_bytes(2, "big") + len(body).to_bytes(2, "big") + body


def client_hello(size: int = 512, groups: tuple[int, ...] = (0x001d,), sni: str | None = None) -> bytes:
    """A ClientHello handshake message padded to about `size` bytes (TLS 1.3 offered).
    sni: add a server_name extension naming this host (none by default)."""
    ks = b"".join(g.to_bytes(2, "big") + (32).to_bytes(2, "big") + bytes(32) for g in groups)
    ext = ((43).to_bytes(2, "big") + (3).to_bytes(2, "big") + b"\x02\x03\x04"
           + (51).to_bytes(2, "big") + (len(ks) + 2).to_bytes(2, "big") + len(ks).to_bytes(2, "big") + ks)
    if sni is not None:
        name = sni.encode("ascii")
        entry = b"\x00" + len(name).to_bytes(2, "big") + name
        ext += ((0).to_bytes(2, "big") + (len(entry) + 2).to_bytes(2, "big")
                + len(entry).to_bytes(2, "big") + entry)
    body = b"\x03\x03" + bytes(32) + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00"
    pad = max(0, size - 4 - len(body) - 2 - len(ext) - 4)
    ext += (21).to_bytes(2, "big") + pad.to_bytes(2, "big") + bytes(pad)
    body += len(ext).to_bytes(2, "big") + ext
    return b"\x01" + len(body).to_bytes(3, "big") + body


def server_hello(version: int = 0x0304, hrr: bool = False, group: int = 0x001d, cipher: int = 0x1302) -> bytes:
    from analysis.tls_records import HRR_RANDOM
    ext = (43).to_bytes(2, "big") + (2).to_bytes(2, "big") + version.to_bytes(2, "big")
    ext += (51).to_bytes(2, "big") + (2 if hrr else 36).to_bytes(2, "big") + group.to_bytes(2, "big")
    if not hrr:
        ext += (32).to_bytes(2, "big") + bytes(32)
    body = (b"\x03\x03" + (HRR_RANDOM if hrr else bytes(range(32))) + b"\x00" + cipher.to_bytes(2, "big")
            + b"\x00" + len(ext).to_bytes(2, "big") + ext)
    return b"\x02" + len(body).to_bytes(3, "big") + body
