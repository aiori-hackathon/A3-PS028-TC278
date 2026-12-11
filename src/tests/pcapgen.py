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


# --- QUIC (src/analysis/quic_packets.py) ------------------------------------------------------

def quic_long(ptype_bits: int, dcid: bytes, scid: bytes, payload: bytes, pn: int = 0, version: int = 0x00000001,
              token: bytes | None = None, keys=None) -> bytes:
    """One long-header packet. ptype_bits is the 2-bit type (v1: 0 Initial, 1 0-RTT, 2 Handshake).
    With keys (quic_packets.Keys) the packet is protected as an Initial; without, the payload stands
    for ciphertext (Handshake and 0-RTT, which the parser never decrypts). A 2-byte packet number."""
    from analysis.quic_packets import encode_varint, protect
    first = 0xC0 | (ptype_bits << 4) | 0x01                          # packet number length 2
    head = first.to_bytes(1, "big") + version.to_bytes(4, "big") + bytes([len(dcid)]) + dcid + bytes([len(scid)]) + scid
    if token is not None:
        head += encode_varint(len(token)) + token
    tag = 16 if keys is not None else 0
    length = (2 + len(payload) + tag) | 0x4000                       # always a 2-byte varint
    head += length.to_bytes(2, "big")
    pn_offset = len(head)
    head += (pn & 0xFFFF).to_bytes(2, "big")
    if keys is None:
        return head + payload
    return protect(head, pn_offset, pn, payload, keys)


def quic_initial(dcid: bytes, scid: bytes, frames: bytes, pn: int = 0, keys=None, pad_to: int | None = 1200,
                 original_dcid: bytes | None = None, server: bool = False) -> bytes:
    """A protected Initial. keys default to the client's (or server's) Initial keys for original_dcid
    (default: dcid). pad_to pads the payload with PADDING frames so the packet is that many bytes."""
    from analysis.quic_packets import initial_keys
    if keys is None:
        ck, sk = initial_keys(original_dcid or dcid)
        keys = sk if server else ck
    token = None if server else b""
    if pad_to:
        bare = quic_long(0, dcid, scid, frames, pn, token=b"" if token is not None else None, keys=keys)
        frames = frames + bytes(max(0, pad_to - len(bare)))
    return quic_long(0, dcid, scid, frames, pn, token=token if token is not None else None, keys=keys)


def crypto_frame(offset: int, data: bytes) -> bytes:
    from analysis.quic_packets import encode_varint
    return b"\x06" + encode_varint(offset) + encode_varint(len(data)) + data


def ack_frame(largest: int) -> bytes:
    return b"\x02" + bytes([largest]) + b"\x00\x00\x00"


def quic_short(dcid: bytes, size: int = 60) -> bytes:
    """A short-header (1-RTT) packet: first byte 0x40, the DCID, then stand-in ciphertext."""
    return b"\x40" + dcid + (bytes(range(256)) * (size // 256 + 1))[:max(0, size - 1 - len(dcid))]


def quic_handshake(c: str, s: str, sport: int, t0: int, rtt_ms: float = 20, dcid: bytes = bytes(range(8)),
                   scid: bytes = b"\xc1" * 8, server_cid: bytes = b"\x5e" * 8, hello: bytes | None = None,
                   complete: bool = True, initial_retx_ms: tuple[float, ...] = (), server_answers: bool = True,
                   client_overhead_ms: float = 6.0) -> list[tuple[int, bytes]]:
    """A client capture of one QUIC attempt: client Initial (ClientHello) at t0, optional retransmissions
    of the same CRYPTO data at t0 + each initial_retx_ms, the server's Initial (ServerHello) + Handshake one
    RTT after t0, then the client's Initial (ACK) + Handshake + 1-RTT coalesced client_overhead_ms later,
    and server 1-RTT packets one RTT after that. complete=False stops after the server's first flight."""
    from analysis.quic_packets import initial_keys
    ch = hello if hello is not None else client_hello(400)
    ck, sk = initial_keys(dcid)
    frames = [(t0, ip_udp(c, s, sport, 443, quic_initial(dcid, scid, crypto_frame(0, ch), pn=0, keys=ck)))]
    for k, retx in enumerate(initial_retx_ms, start=1):
        frames.append((t0 + int(retx * MS), ip_udp(c, s, sport, 443,
                                                   quic_initial(dcid, scid, crypto_frame(0, ch), pn=k, keys=ck))))
    if not server_answers:
        return frames
    t_s = t0 + int(rtt_ms * MS)
    sh = server_hello(group=0x001D, cipher=0x1301)
    s_init = quic_initial(scid, server_cid, ack_frame(0) + crypto_frame(0, sh), pn=0, keys=sk, pad_to=None)
    s_hs = quic_long(2, scid, server_cid, bytes(300), pn=0)
    frames.append((t_s, ip_udp(s, c, 443, sport, s_init + s_hs)))
    if not complete:
        return frames
    t_c = t_s + int(client_overhead_ms * MS)
    c_init = quic_initial(server_cid, scid, ack_frame(0), pn=len(initial_retx_ms) + 1, keys=ck, pad_to=None)
    c_hs = quic_long(2, server_cid, scid, bytes(60), pn=0)
    dgram = c_init + c_hs + quic_short(server_cid, 80)
    dgram += bytes(max(0, 1200 - len(dgram)))
    frames.append((t_c, ip_udp(c, s, sport, 443, dgram)))
    frames.append((t_c + int(rtt_ms * MS), ip_udp(s, c, 443, sport, quic_short(scid, 300))))
    return frames
