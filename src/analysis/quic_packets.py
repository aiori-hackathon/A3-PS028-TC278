"""QUIC as the client capture shows it: packet headers, coalescing, Initial decryption, attempts.

Packet-level facts only. What decides a winner and computes the metrics is in analysis/quic_metrics.py.

Visible without any key (RFC 9000 section 17):
  long header (first bit 1): fixed bit, 2-bit type (version-dependent), version, DCID, SCID; Initial
    also the token; Initial, 0-RTT and Handshake also the Length of packet number plus payload, which
    is how coalesced packets in one datagram are walked. Version 0 is Version Negotiation.
  short header (first bit 0, a 1-RTT packet): fixed bit, spin bit, then the DCID, whose length the
    header does not carry. A short-header packet always runs to the end of its datagram.
Hidden by header protection (RFC 9001 section 5.4): the low 4 bits of a long header's first byte (the
reserved bits and the packet-number length), the low 5 bits of a short header's (also the key phase),
and the packet number itself. Without keys a retransmitted Initial cannot be told from a new one.

Initial packets are protected with keys that anyone can derive from a public, version-specific salt and
the client's first Destination Connection ID (RFC 9001 section 5.2; QUIC v2: RFC 9369). Decrypting them
uses nothing secret, so what they contain is still packet-level evidence. This module decrypts client
and server Initial packets only, for three things: packet numbers and CRYPTO offsets (so a
retransmission is a client Initial whose CRYPTO data was all sent before), the ClientHello and
ServerHello (no PSK, no early data, SNI, ALPN, groups), and an Initial CONNECTION_CLOSE. Handshake and
1-RTT packets are never decrypted. No timing depends on decryption.

Uses the standard library plus `cryptography` (AES-128-GCM and AES-ECB for header protection).
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from analysis.tls_records import _extensions, parse_client_hello, parse_server_hello

QUIC_PORT = 443
V1 = 0x00000001
V2 = 0x6B3343CF
VERSION_NAMES = {V1: "QUIC v1 (RFC 9000)", V2: "QUIC v2 (RFC 9369)"}
SALTS = {V1: bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a"),
         V2: bytes.fromhex("0dede3def700a6db819381be6e269dcbf9bd2ed9")}
LABEL_PREFIX = {V1: "quic", V2: "quicv2"}
LONG_TYPES = {V1: {0: "initial", 1: "0rtt", 2: "handshake", 3: "retry"},
              V2: {1: "initial", 2: "0rtt", 3: "handshake", 0: "retry"}}
MIN_CLIENT_INITIAL_DATAGRAM = 1200            # RFC 9000 section 14.1
MAX_UDP_PAYLOAD = {"v4": 1500 - 20 - 8, "v6": 1500 - 40 - 8}   # lab link MTU 1500

# TLS extension codes read from the ClientHello / ServerHello
EXT_SNI, EXT_GROUPS, EXT_ALPN, EXT_PSK, EXT_EARLY_DATA, EXT_SUPPORTED_VERSIONS, EXT_PSK_MODES, EXT_KEY_SHARE = (
    0, 10, 16, 41, 42, 43, 45, 51)
EXT_QUIC_TP = (0x39, 0xFFA5)                  # quic_transport_parameters (RFC 9001; old draft code point)

EVIDENCE = ("packet-level (pcap): QUIC long and short headers (form bit, version, packet type, connection IDs, "
            "Length) of every UDP 443 datagram, walked through coalesced packets; client and server Initial "
            "packets decrypted with the public Initial keys (RFC 9001 section 5.2), which needs no secret")
HIDDEN = ("header protection hides the packet-number length, reserved bits and key phase in the first byte and "
          "the packet number itself; Handshake and 1-RTT packets are encrypted with keys the capture does not "
          "have, so the server's certificate, both Finished messages, session tickets, the HTTP request, the "
          "response and its status are not visible. Which 1-RTT packet carries what is interpretation.")


class QuicError(ValueError):
    pass


# --- primitives -------------------------------------------------------------------------------

def read_varint(b: bytes, i: int) -> tuple[int, int]:
    """(value, next index) of a QUIC variable-length integer at b[i] (RFC 9000 section 16)."""
    if i >= len(b):
        raise QuicError("varint past end of data")
    n = 1 << (b[i] >> 6)
    if i + n > len(b):
        raise QuicError("truncated varint")
    v = b[i] & 0x3F
    for k in range(1, n):
        v = (v << 8) | b[i + k]
    return v, i + n


def encode_varint(v: int) -> bytes:
    for n, prefix in ((1, 0x00), (2, 0x40), (4, 0x80), (8, 0xC0)):
        if v < 1 << (8 * n - 2):
            return (v | (prefix << (8 * n - 8))).to_bytes(n, "big")
    raise QuicError(f"varint too large: {v}")


def _hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def _hkdf_expand_label(secret: bytes, label: str, length: int) -> bytes:
    full = b"tls13 " + label.encode("ascii")
    info = length.to_bytes(2, "big") + bytes([len(full)]) + full + b"\x00"
    out, block, i = b"", b"", 1
    while len(out) < length:
        block = hmac.new(secret, block + info + bytes([i]), hashlib.sha256).digest()
        out += block
        i += 1
    return out[:length]


@dataclass(frozen=True)
class Keys:
    key: bytes
    iv: bytes
    hp: bytes


def initial_keys(dcid: bytes, version: int = V1) -> tuple[Keys, Keys]:
    """(client keys, server keys) for Initial packets of a connection whose client chose `dcid`."""
    if version not in SALTS:
        raise QuicError(f"no Initial salt for version 0x{version:08x}")
    initial = _hkdf_extract(SALTS[version], dcid)
    p = LABEL_PREFIX[version]
    out = []
    for side in ("client in", "server in"):
        secret = _hkdf_expand_label(initial, side, 32)
        out.append(Keys(_hkdf_expand_label(secret, f"{p} key", 16), _hkdf_expand_label(secret, f"{p} iv", 12),
                        _hkdf_expand_label(secret, f"{p} hp", 16)))
    return out[0], out[1]


def hp_mask(hp_key: bytes, sample: bytes) -> bytes:
    enc = Cipher(algorithms.AES(hp_key), modes.ECB()).encryptor()
    return enc.update(sample) + enc.finalize()


def decode_packet_number(truncated: int, pn_len: int, largest: int | None) -> int:
    """RFC 9000 appendix A.3."""
    expected = 0 if largest is None else largest + 1
    win = 1 << (pn_len * 8)
    hwin, mask = win // 2, win - 1
    candidate = (expected & ~mask) | truncated
    if candidate <= expected - hwin and candidate < (1 << 62) - win:
        return candidate + win
    if candidate > expected + hwin and candidate >= win:
        return candidate - win
    return candidate


# --- headers ----------------------------------------------------------------------------------

@dataclass
class QuicPacket:
    """One QUIC packet inside a datagram (header fields only unless decrypted)."""
    offset: int                   # start within the UDP payload
    end: int                      # end within the UDP payload
    form: str                     # "long" or "short"
    ptype: str                    # initial, 0rtt, handshake, retry, version_negotiation, 1rtt, unknown
    version: int | None = None
    dcid: bytes = b""             # short header: the first 20 bytes after the first byte (length unknown)
    scid: bytes | None = None
    token: bytes | None = None
    pn_offset: int | None = None  # where the protected packet number starts (Initial/0-RTT/Handshake)
    supported_versions: list[int] | None = None   # Version Negotiation only
    # filled in by decrypt_initial
    pn: int | None = None
    frames: list[dict] | None = None
    decrypt_error: str | None = None


def parse_datagram(payload: bytes) -> tuple[list[QuicPacket], list[str]]:
    """Walk the coalesced QUIC packets in one UDP payload. Returns (packets, problems)."""
    packets: list[QuicPacket] = []
    problems: list[str] = []
    i = 0
    while i < len(payload):
        first = payload[i]
        if not first & 0x80:
            packets.append(QuicPacket(offset=i, end=len(payload), form="short", ptype="1rtt",
                                      dcid=payload[i + 1:i + 21]))
            if not first & 0x40:
                problems.append(f"short header at byte {i} has the fixed bit clear")
            break
        try:
            pkt = _parse_long(payload, i)
        except QuicError as exc:
            problems.append(f"undecodable long header at byte {i}: {exc}")
            break
        packets.append(pkt)
        if pkt.end <= i:
            problems.append(f"zero-length packet at byte {i}")
            break
        i = pkt.end
        if pkt.ptype in ("retry", "version_negotiation", "unknown"):
            break
        if i < len(payload) and payload[i:].strip(b"\x00") == b"":
            break   # zero bytes after the last packet: datagram padding outside any packet
    return packets, problems


def _parse_long(b: bytes, i: int) -> QuicPacket:
    if i + 7 > len(b):
        raise QuicError("too short for a long header")
    first = b[i]
    version = int.from_bytes(b[i + 1:i + 5], "big")
    j = i + 5
    dlen = b[j]
    dcid = b[j + 1:j + 1 + dlen]
    j += 1 + dlen
    if j >= len(b):
        raise QuicError("truncated connection IDs")
    slen = b[j]
    scid = b[j + 1:j + 1 + slen]
    j += 1 + slen
    if len(dcid) != dlen or len(scid) != slen or j > len(b):
        raise QuicError("truncated connection IDs")
    if version == 0:
        vs = [int.from_bytes(b[k:k + 4], "big") for k in range(j, len(b) - 3, 4)]
        return QuicPacket(i, len(b), "long", "version_negotiation", 0, dcid, scid, supported_versions=vs)
    if not first & 0x40:
        raise QuicError("fixed bit clear")
    types = LONG_TYPES.get(version)
    if types is None:
        return QuicPacket(i, len(b), "long", "unknown", version, dcid, scid)
    ptype = types[(first >> 4) & 0x03]
    if ptype == "retry":
        return QuicPacket(i, len(b), "long", "retry", version, dcid, scid, token=b[j:len(b) - 16])
    token = None
    if ptype == "initial":
        tlen, j = read_varint(b, j)
        token = b[j:j + tlen]
        j += tlen
    length, j = read_varint(b, j)
    end = j + length
    if end > len(b):
        raise QuicError(f"Length {length} runs past the datagram")
    return QuicPacket(i, end, "long", ptype, version, dcid, scid, token=token, pn_offset=j)


# --- Initial decryption -----------------------------------------------------------------------

def unprotect(packet: bytes, pn_offset: int, keys: Keys, largest: int | None) -> tuple[bytes, int, int]:
    """Remove header protection and AEAD protection from a long-header packet (bytes of that packet only).
    Returns (plaintext payload, full packet number, header length)."""
    sample = packet[pn_offset + 4:pn_offset + 20]
    if len(sample) < 16:
        raise QuicError("packet too short for a header-protection sample")
    mask = hp_mask(keys.hp, sample)
    first = packet[0] ^ (mask[0] & 0x0F)
    pn_len = (first & 0x03) + 1
    pn_bytes = bytes(packet[pn_offset + k] ^ mask[1 + k] for k in range(pn_len))
    header = bytes([first]) + packet[1:pn_offset] + pn_bytes
    pn = decode_packet_number(int.from_bytes(pn_bytes, "big"), pn_len, largest)
    nonce = (int.from_bytes(keys.iv, "big") ^ pn).to_bytes(12, "big")
    try:
        plain = AESGCM(keys.key).decrypt(nonce, packet[pn_offset + pn_len:], header)
    except Exception as exc:  # noqa: BLE001 (InvalidTag)
        raise QuicError(f"AEAD authentication failed ({type(exc).__name__})") from exc
    return plain, pn, len(header)


def protect(header_unprotected: bytes, pn_offset: int, pn: int, payload: bytes, keys: Keys) -> bytes:
    """The inverse of unprotect, for building test captures: header_unprotected ends with the packet
    number (its length taken from the first byte's low two bits) and its Length field must already
    count the payload plus the 16-byte tag."""
    pn_len = (header_unprotected[0] & 0x03) + 1
    nonce = (int.from_bytes(keys.iv, "big") ^ pn).to_bytes(12, "big")
    sealed = AESGCM(keys.key).encrypt(nonce, payload, header_unprotected)
    sample = sealed[4 - pn_len:4 - pn_len + 16]
    mask = hp_mask(keys.hp, sample)
    first = header_unprotected[0] ^ (mask[0] & (0x0F if header_unprotected[0] & 0x80 else 0x1F))
    pn_bytes = bytes(header_unprotected[pn_offset + k] ^ mask[1 + k] for k in range(pn_len))
    return bytes([first]) + header_unprotected[1:pn_offset] + pn_bytes + sealed


def parse_frames(plain: bytes) -> list[dict]:
    """Frames of a decrypted Initial packet. Only PADDING, PING, ACK, CRYPTO and CONNECTION_CLOSE may
    appear there (RFC 9000 section 12.4); anything else is reported as a frame of kind 'unexpected'."""
    out: list[dict] = []
    i = 0
    pad = 0
    while i < len(plain):
        t = plain[i]
        if t == 0x00:
            pad += 1
            i += 1
            continue
        if pad:
            out.append({"kind": "padding", "bytes": pad})
            pad = 0
        ft, i = read_varint(plain, i)
        if ft == 0x01:
            out.append({"kind": "ping"})
        elif ft in (0x02, 0x03):
            largest, i = read_varint(plain, i)
            _delay, i = read_varint(plain, i)
            count, i = read_varint(plain, i)
            _first, i = read_varint(plain, i)
            for _ in range(count):
                _gap, i = read_varint(plain, i)
                _len, i = read_varint(plain, i)
            if ft == 0x03:
                for _ in range(3):
                    _ecn, i = read_varint(plain, i)
            out.append({"kind": "ack", "largest": largest})
        elif ft == 0x06:
            off, i = read_varint(plain, i)
            ln, i = read_varint(plain, i)
            if i + ln > len(plain):
                raise QuicError("CRYPTO frame runs past the packet")
            out.append({"kind": "crypto", "offset": off, "length": ln, "data": plain[i:i + ln]})
            i += ln
        elif ft in (0x1C, 0x1D):
            code, i = read_varint(plain, i)
            if ft == 0x1C:
                _frame_type, i = read_varint(plain, i)
            rlen, i = read_varint(plain, i)
            reason = plain[i:i + rlen].decode("utf-8", "replace")
            i += rlen
            out.append({"kind": "connection_close", "error_code": code, "application": ft == 0x1D,
                        "reason": reason})
        else:
            out.append({"kind": "unexpected", "frame_type": ft})
            break
    if pad:
        out.append({"kind": "padding", "bytes": pad})
    return out


# --- TLS inside CRYPTO ------------------------------------------------------------------------

def crypto_stream(chunks: list[tuple[int, bytes]]) -> bytes:
    """Contiguous CRYPTO bytes from offset 0 (later copies of the same offsets are ignored)."""
    buf = bytearray()
    for off, data in sorted(chunks, key=lambda c: c[0]):
        if off > len(buf):
            break
        if off + len(data) > len(buf):
            buf += data[len(buf) - off:]
    return bytes(buf)


def _first_handshake(stream: bytes, want: int) -> bytes | None:
    i = 0
    while i + 4 <= len(stream):
        mtype, mlen = stream[i], int.from_bytes(stream[i + 1:i + 4], "big")
        if i + 4 + mlen > len(stream):
            return None
        if mtype == want:
            return stream[i + 4:i + 4 + mlen]
        i += 4 + mlen
    return None


def client_hello_info(stream: bytes) -> dict | None:
    """The client's ClientHello from its Initial CRYPTO stream, or None if not complete."""
    body = _first_handshake(stream, 1)
    if body is None:
        return None
    info = parse_client_hello(body)
    i = 34
    i += 1 + body[i]
    i += 2 + int.from_bytes(body[i:i + 2], "big")
    i += 1 + body[i]
    ext = _extensions(body, i)
    alpn = ext.get(EXT_ALPN, b"")
    protos, j = [], 2
    while j < len(alpn):
        n = alpn[j]
        protos.append(alpn[j + 1:j + 1 + n].decode("ascii", "replace"))
        j += 1 + n
    info.update({"bytes": len(body) + 4, "alpn": protos, "pre_shared_key": EXT_PSK in ext,
                 "early_data": EXT_EARLY_DATA in ext, "psk_key_exchange_modes": EXT_PSK_MODES in ext,
                 "quic_transport_parameters": any(c in ext for c in EXT_QUIC_TP),
                 "extensions": sorted(ext)})
    return info


def server_hello_info(stream: bytes) -> dict | None:
    body = _first_handshake(stream, 2)
    if body is None:
        return None
    info = parse_server_hello(body)
    i = 35 + body[34]
    ext = _extensions(body, i + 3)
    info.update({"pre_shared_key": EXT_PSK in ext, "extensions": sorted(ext)})
    return info


# --- datagrams and attempts -------------------------------------------------------------------

@dataclass
class Datagram:
    ts_ns: int
    family: str
    src: str
    sport: int
    dst: str
    dport: int
    size: int                      # UDP payload bytes
    from_client: bool
    packets: list[QuicPacket]
    problems: list[str]
    frame_no: int | None = None


@dataclass
class QuicAttempt:
    """One client 4-tuple plus the client's original DCID (its first Initial's DCID)."""
    family: str
    src: str
    sport: int
    dst: str
    dport: int
    original_dcid: bytes
    version: int | None
    first_initial_ns: int
    client_initial_datagrams_ns: list[int] = field(default_factory=list)
    client_datagrams: int = 0
    server_datagrams: int = 0
    server_scids: list[bytes] = field(default_factory=list)
    key_dcid: bytes = b""          # DCID the Initial keys come from (changes after a Retry)
    first_server_ns: int | None = None
    first_server_initial_ns: int | None = None
    first_server_handshake_ns: int | None = None
    first_client_handshake_ns: int | None = None
    first_client_1rtt_ns: int | None = None
    first_server_1rtt_ns: int | None = None
    last_client_ns: int | None = None
    server_1rtt_after_client_1rtt: bool = False
    zero_rtt_packets: int = 0
    retry_packets: int = 0
    version_negotiation_packets: int = 0
    # decrypted Initial packets: (ts_ns, pn, [frame summaries]) per direction
    client_initials: list[dict] = field(default_factory=list)
    server_initials: list[dict] = field(default_factory=list)
    retransmission_times_ns: list[int] = field(default_factory=list)
    decrypt_errors: list[str] = field(default_factory=list)
    client_crypto: list[tuple[int, bytes]] = field(default_factory=list, repr=False)
    server_crypto: list[tuple[int, bytes]] = field(default_factory=list, repr=False)
    connection_close: dict | None = None    # from a decrypted server or client Initial
    _covered: list[tuple[int, int]] = field(default_factory=list, repr=False)
    _largest_pn: dict = field(default_factory=dict, repr=False)

    @property
    def initial_retransmits(self) -> int | None:
        """Client Initial packets whose CRYPTO data had all been sent before (None if no Initial decrypted)."""
        if not self.client_initials:
            return None
        return len(self.retransmission_times_ns)

    @property
    def client_hello(self) -> dict | None:
        return client_hello_info(crypto_stream(self.client_crypto))

    @property
    def server_hello(self) -> dict | None:
        return server_hello_info(crypto_stream(self.server_crypto))

    @property
    def completed(self) -> bool:
        return self.first_client_1rtt_ns is not None


@dataclass
class QuicTimeline:
    datagrams: list[Datagram]
    attempts: list[QuicAttempt]
    anomalies: list[str]
    retry_packets: int
    version_negotiation_packets: int
    zero_rtt_packets: int


def _canon(addr: str) -> str:
    try:
        return str(ipaddress.ip_address(addr))
    except ValueError:
        return addr


def _covered_before(covered: list[tuple[int, int]], lo: int, hi: int) -> bool:
    """True if [lo, hi) lies entirely inside the union of the covered intervals."""
    pos = lo
    for a, b in sorted(covered):
        if a > pos:
            break
        pos = max(pos, b)
        if pos >= hi:
            return True
    return pos >= hi


def analyse(udp_packets, port: int = QUIC_PORT) -> QuicTimeline:
    """Rebuild QUIC attempts from parse_pcap Packets (proto 'udp'). The client is the side whose
    destination port is `port`."""
    datagrams: list[Datagram] = []
    anomalies: list[str] = []
    attempts: list[QuicAttempt] = []
    by_tuple: dict[tuple, list[QuicAttempt]] = {}
    totals = {"retry": 0, "vn": 0, "0rtt": 0}

    for p in sorted(udp_packets, key=lambda x: x.ts_ns):
        if port not in (p.sport, p.dport):
            continue
        from_client = p.dport == port
        pkts, probs = parse_datagram(p.payload)
        size = len(p.payload)
        if size > MAX_UDP_PAYLOAD.get(p.family, 1472):
            probs.append(f"UDP payload of {size} bytes is larger than the link MTU allows (GSO or GRO super-packet?)")
        if from_client and any(q.ptype == "initial" for q in pkts) and size < MIN_CLIENT_INITIAL_DATAGRAM:
            probs.append(f"client datagram with an Initial is {size} bytes, below 1200 (RFC 9000 section 14.1)")
        d = Datagram(p.ts_ns, p.family, _canon(p.src), p.sport, _canon(p.dst), p.dport, size, from_client,
                     pkts, probs, p.frame_no)
        datagrams.append(d)
        for pr in probs:
            anomalies.append(f"frame {p.frame_no}: {pr}")
        key = (d.family, d.src, d.sport, d.dst) if from_client else (d.family, d.dst, d.dport, d.src)
        for q in pkts:
            if q.ptype == "retry":
                totals["retry"] += 1
            elif q.ptype == "version_negotiation":
                totals["vn"] += 1
            elif q.ptype == "0rtt":
                totals["0rtt"] += 1
        att = _attempt_for(d, pkts, key, by_tuple, attempts, anomalies)
        if att is None:
            continue
        _apply(att, d, p.payload)

    return QuicTimeline(datagrams, sorted(attempts, key=lambda a: a.first_initial_ns), anomalies,
                        totals["retry"], totals["vn"], totals["0rtt"])


def _attempt_for(d: Datagram, pkts: list[QuicPacket], key: tuple, by_tuple: dict, attempts: list,
                 anomalies: list[str]) -> QuicAttempt | None:
    existing = by_tuple.get(key, [])
    if d.from_client:
        first_initial = next((q for q in pkts if q.ptype == "initial"), None)
        if first_initial is not None:
            for a in existing:
                if first_initial.dcid in (a.original_dcid, a.key_dcid, *a.server_scids):
                    return a
            a = QuicAttempt(d.family, d.src, d.sport, d.dst, d.dport, first_initial.dcid, first_initial.version,
                            d.ts_ns, key_dcid=first_initial.dcid)
            if existing:
                anomalies.append(f"frame {d.frame_no}: a new client DCID on a 4-tuple that already had an attempt")
            by_tuple.setdefault(key, []).append(a)
            attempts.append(a)
            return a
        if len(existing) == 1:
            return existing[0]
        for a in existing:   # several attempts on one 4-tuple: match a short header's DCID prefix
            if any(pk.dcid.startswith(s) for pk in pkts for s in a.server_scids if s):
                return a
        if not existing:
            anomalies.append(f"frame {d.frame_no}: client QUIC datagram before any client Initial on its 4-tuple")
        return existing[-1] if existing else None
    if not existing:
        anomalies.append(f"frame {d.frame_no}: server QUIC datagram on a 4-tuple with no client Initial")
        return None
    if len(existing) == 1:
        return existing[0]
    for a in existing:
        if any(q.dcid == a.original_dcid or q.dcid == a.key_dcid for q in pkts if q.form == "long"):
            return a
    return existing[-1]


def _apply(a: QuicAttempt, d: Datagram, payload: bytes) -> None:
    ts = d.ts_ns
    if d.from_client:
        a.client_datagrams += 1
        a.last_client_ns = ts
    else:
        a.server_datagrams += 1
        if a.first_server_ns is None:
            a.first_server_ns = ts
    has_initial = False
    for q in d.packets:
        if q.ptype == "initial":
            has_initial = True
            _decrypt_initial(a, q, payload, ts, d.from_client)
        elif q.ptype == "handshake":
            if d.from_client:
                a.first_client_handshake_ns = a.first_client_handshake_ns or ts
            else:
                a.first_server_handshake_ns = a.first_server_handshake_ns or ts
        elif q.ptype == "1rtt":
            if d.from_client:
                a.first_client_1rtt_ns = a.first_client_1rtt_ns or ts
            else:
                a.first_server_1rtt_ns = a.first_server_1rtt_ns or ts
                if a.first_client_1rtt_ns is not None:
                    a.server_1rtt_after_client_1rtt = True
        elif q.ptype == "0rtt":
            a.zero_rtt_packets += 1
        elif q.ptype == "retry" and not d.from_client:
            a.retry_packets += 1
            if q.scid:
                a.key_dcid = q.scid   # the client's next Initials use keys from the Retry's SCID
        elif q.ptype == "version_negotiation" and not d.from_client:
            a.version_negotiation_packets += 1
        if not d.from_client and q.form == "long" and q.scid and q.scid not in a.server_scids:
            a.server_scids.append(q.scid)
    if d.from_client and has_initial:
        a.client_initial_datagrams_ns.append(ts)
    if not d.from_client and has_initial and a.first_server_initial_ns is None:
        a.first_server_initial_ns = ts


def _decrypt_initial(a: QuicAttempt, q: QuicPacket, payload: bytes, ts: int, from_client: bool) -> None:
    side = "client" if from_client else "server"
    try:
        ck, sk = initial_keys(a.key_dcid, q.version)
        keys = ck if from_client else sk
        plain, pn, _ = unprotect(payload[q.offset:q.end], q.pn_offset - q.offset, keys, a._largest_pn.get(side))
        frames = parse_frames(plain)
    except QuicError as exc:
        q.decrypt_error = str(exc)
        a.decrypt_errors.append(f"{side} Initial at {ts}: {exc}")
        return
    q.pn, q.frames = pn, frames
    a._largest_pn[side] = max(pn, a._largest_pn.get(side, -1))
    summary = []
    crypto = [f for f in frames if f["kind"] == "crypto"]
    for f in frames:
        if f["kind"] == "crypto":
            summary.append(f"crypto[{f['offset']}+{f['length']}]")
        elif f["kind"] == "ack":
            summary.append(f"ack<={f['largest']}")
        elif f["kind"] == "padding":
            summary.append(f"padding{f['bytes']}")
        elif f["kind"] == "connection_close":
            summary.append(f"close({f['error_code']})")
            if a.connection_close is None:
                a.connection_close = {"from": side, "ts_ns": ts, "error_code": f["error_code"],
                                      "reason": f["reason"]}
        else:
            summary.append(f["kind"])
    entry = {"ts_ns": ts, "pn": pn, "frames": summary}
    if from_client:
        if crypto and all(_covered_before(a._covered, f["offset"], f["offset"] + f["length"]) for f in crypto):
            a.retransmission_times_ns.append(ts)
            entry["retransmission"] = True
        for f in crypto:
            a._covered.append((f["offset"], f["offset"] + f["length"]))
            a.client_crypto.append((f["offset"], f["data"]))
        a.client_initials.append(entry)
    else:
        for f in crypto:
            a.server_crypto.append((f["offset"], f["data"]))
        a.server_initials.append(entry)
