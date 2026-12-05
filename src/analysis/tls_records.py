"""TLS record boundaries on one TCP connection, from the packets alone (packet-level facts only).

What a capture shows of a TLS 1.3 connection, and what it does not:
  visible   every record's 5-byte header (outer content type, legacy version, length), and therefore
            record boundaries and sizes; the ClientHello and ServerHello in full (they are sent before
            any key exists): offered and selected version, cipher suite, key-exchange groups, a
            HelloRetryRequest; plaintext alerts sent before encryption starts.
  hidden    everything after the ServerHello: EncryptedExtensions (including the ALPN result), the
            server's Certificate, CertificateVerify and Finished, the client's Finished, the HTTP
            request and response (so the HTTP status) and any post-handshake message or alert.
            TLS 1.3 sends all of these as records of outer type application_data (23), so their
            real type is hidden too.
Which encrypted record is which message is therefore an interpretation, never a packet-level fact.

Each direction's byte stream is rebuilt from the TCP segments (relative to that side's ISN + 1).
A byte's time is the capture time of the first segment that carried it, so a retransmission never
moves a record later. A record's start_ns is the time of its first header byte, end_ns of its last
byte. Reassembly stops at the first gap: records after a missing byte are not guessed.

Standard library only. analysis/metrics.py decides what the records mean for the run's metrics.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from analysis.parse_pcap import Attempt

CHANGE_CIPHER_SPEC, ALERT, HANDSHAKE, APPLICATION_DATA = 20, 21, 22, 23
CONTENT_TYPES = {20: "change_cipher_spec", 21: "alert", 22: "handshake", 23: "application_data", 24: "heartbeat"}
MAX_RECORD = 2**14 + 256          # TLSCiphertext.length limit (RFC 8446, 5.2)
MAX_STREAM = 1 << 20              # reassemble at most 1 MiB per direction (a lab page is a few KB)
CLIENT_HELLO, SERVER_HELLO = 1, 2
# A ServerHello with this random is a HelloRetryRequest (RFC 8446, 4.1.3).
HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
VERSIONS = {0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}
TLS13 = "TLS 1.3"
CIPHERS = {0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384",
           0x1303: "TLS_CHACHA20_POLY1305_SHA256", 0x1304: "TLS_AES_128_CCM_SHA256"}
GROUPS = {0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1", 0x001d: "x25519", 0x001e: "x448",
          0x11ec: "X25519MLKEM768", 0x6399: "X25519Kyber768Draft00"}
EXT_SNI, EXT_SUPPORTED_VERSIONS, EXT_KEY_SHARE = 0, 43, 51


def _name(table: dict, code: int) -> str:
    return table.get(code) or (f"GREASE 0x{code:04x}" if code & 0x0F0F == 0x0A0A else f"0x{code:04x}")


@dataclass
class Record:
    direction: str      # "client" (sent by the side that sent the SYN) or "server"
    content_type: int   # outer type; under TLS 1.3 encryption this is 23 whatever the real type
    length: int
    offset: int         # byte offset of the header in that direction's stream
    start_ns: int       # capture time of the first header byte
    end_ns: int         # capture time of the last byte
    fragment: bytes = field(repr=False, default=b"")

    @property
    def type_name(self) -> str:
        return CONTENT_TYPES.get(self.content_type, str(self.content_type))


def reassemble(segments: list[tuple[int, int, bytes]], base_seq: int
               ) -> tuple[bytes, list[int], list[int], str | None]:
    """(contiguous bytes from base_seq, first-seen time per byte, index in `segments` of the segment
    that first carried each byte, problem or None)."""
    placed: dict[int, tuple[int, int, int]] = {}
    for k, (ts, seq, payload) in enumerate(segments):
        off = (seq - base_seq) % 2**32
        if off >= MAX_STREAM:   # before base_seq (wrapped) or beyond the limit
            continue
        for i, b in enumerate(payload[:MAX_STREAM - off]):
            if off + i not in placed:   # first transmission wins; a retransmission never moves a byte later
                placed[off + i] = (ts, b, k)
    data, times, segs = bytearray(), [], []
    while len(data) in placed:
        t, b, k = placed[len(data)]
        data.append(b)
        times.append(t)
        segs.append(k)
    problem = None
    if len(placed) > len(data):
        problem = f"gap in the byte stream at offset {len(data)}; {len(placed) - len(data)} later bytes not read"
    return bytes(data), times, segs, problem


def split_records(direction: str, data: bytes, times: list[int]) -> tuple[list[Record], str | None]:
    """Records in a reassembled stream. Stops at the first byte that is not a record header."""
    out, off = [], 0
    while off + 5 <= len(data):
        ctype, major, length = data[off], data[off + 1], int.from_bytes(data[off + 3:off + 5], "big")
        if ctype not in CONTENT_TYPES or major != 3 or length > MAX_RECORD:
            return out, f"{direction} bytes at offset {off} are not a TLS record header"
        end = off + 5 + length
        if end > len(data):
            return out, f"{direction} record at offset {off} incomplete in the capture ({len(data) - off} of {end - off} bytes)"
        out.append(Record(direction, ctype, length, off, times[off], times[end - 1], data[off + 5:end]))
        off = end
    if off < len(data):
        return out, f"{direction} stream ends inside a record header at offset {off}"
    return out, None


def _plain_handshake(records: list[Record]) -> list[tuple[int, bytes, Record]]:
    """Handshake messages sent in the clear: type-22 records before the first CCS or encrypted record.
    Returns (msg_type, body, record holding the message's first byte)."""
    buf, owner = bytearray(), []
    for r in records:
        if r.content_type != HANDSHAKE:
            break
        buf += r.fragment
        owner += [r] * len(r.fragment)
    msgs, i = [], 0
    while i + 4 <= len(buf):
        mtype, mlen = buf[i], int.from_bytes(buf[i + 1:i + 4], "big")
        if i + 4 + mlen > len(buf):
            break
        msgs.append((mtype, bytes(buf[i + 4:i + 4 + mlen]), owner[i]))
        i += 4 + mlen
    return msgs


def _extensions(b: bytes, i: int) -> dict[int, bytes]:
    if i + 2 > len(b):
        return {}
    end = min(len(b), i + 2 + int.from_bytes(b[i:i + 2], "big"))
    i += 2
    out = {}
    while i + 4 <= end:
        etype, elen = int.from_bytes(b[i:i + 2], "big"), int.from_bytes(b[i + 2:i + 4], "big")
        out.setdefault(etype, b[i + 4:i + 4 + elen])
        i += 4 + elen
    return out


def parse_server_hello(body: bytes) -> dict:
    """Selected version, cipher suite and key-exchange group of a ServerHello (or HelloRetryRequest)."""
    legacy = int.from_bytes(body[0:2], "big")
    random = body[2:34]
    sid_len = body[34]
    i = 35 + sid_len
    cipher = int.from_bytes(body[i:i + 2], "big")
    ext = _extensions(body, i + 3)
    sv = ext.get(EXT_SUPPORTED_VERSIONS)
    version = int.from_bytes(sv[0:2], "big") if sv and len(sv) >= 2 else legacy
    ks = ext.get(EXT_KEY_SHARE)
    group = int.from_bytes(ks[0:2], "big") if ks and len(ks) >= 2 else None
    return {"hrr": random == HRR_RANDOM, "version": _name(VERSIONS, version),
            "cipher_suite": _name(CIPHERS, cipher), "key_exchange_group": None if group is None else _name(GROUPS, group)}


def parse_client_hello(body: bytes) -> dict:
    """Offered versions, key-share groups and server name of a ClientHello."""
    i = 34
    i += 1 + body[i]                                     # session id
    i += 2 + int.from_bytes(body[i:i + 2], "big")        # cipher suites
    i += 1 + body[i]                                     # compression methods
    ext = _extensions(body, i)
    sv = ext.get(EXT_SUPPORTED_VERSIONS, b"")
    versions = [_name(VERSIONS, int.from_bytes(sv[j:j + 2], "big")) for j in range(1, 1 + (sv[:1] or b"\0")[0], 2)]
    ks, shares = ext.get(EXT_KEY_SHARE, b""), []
    j = 2
    while j + 4 <= len(ks):
        g, n = int.from_bytes(ks[j:j + 2], "big"), int.from_bytes(ks[j + 2:j + 4], "big")
        shares.append(_name(GROUPS, g))
        j += 4 + n
    sni = ext.get(EXT_SNI, b"")
    name = sni[5:5 + int.from_bytes(sni[3:5], "big")].decode("ascii", "replace") if len(sni) >= 5 else None
    return {"offered_versions": versions, "key_share_groups": shares, "server_name": name}


@dataclass
class TlsConnection:
    """What the capture shows of TLS on one TCP connection (packet-level facts)."""
    client_records: list[Record]
    server_records: list[Record]
    problems: list[str]
    client_hello_ns: int | None = None
    client_hello_bytes: int | None = None     # handshake message, 4-byte header included
    client_hello_segments: int | None = None  # TCP segments that first carried its bytes
    client_hellos: int = 0                    # 2 after a HelloRetryRequest
    client_hello_info: dict | None = None
    server_hello_ns: int | None = None        # the (final) ServerHello's record, first byte
    server_hello_end_ns: int | None = None
    server_hello: dict | None = None
    hello_retry_request: bool = False
    early_data: bool = False                  # client sent an encrypted record before the ServerHello ended
    first_client_encrypted_ns: int | None = None
    server_flight_last_byte_ns: int | None = None   # last server byte before first_client_encrypted_ns
    client_encrypted_records: int = 0
    server_encrypted_records: int = 0
    server_answered_after_request: bool = False     # server sent an encrypted record after the client's 2nd
    plaintext_alerts: list[tuple[str, int, int]] = field(default_factory=list)  # (direction, level, description)

    @property
    def version(self) -> str | None:
        return self.server_hello["version"] if self.server_hello else None

    @property
    def handshake_seen(self) -> bool:
        return self.first_client_encrypted_ns is not None


def analyse_connection(a: Attempt) -> TlsConnection | None:
    """TLS on one attempt, or None if the client sent no bytes on it."""
    if not a.client_segments:
        return None
    cdata, ctimes, csegs, cprob = reassemble(a.client_segments, (a.client_isn + 1) % 2**32)
    crec, crprob = split_records("client", cdata, ctimes)
    srec, sprob, sgap = [], None, None
    if a.server_isn is not None and a.server_segments:
        sdata, stimes, _, sgap = reassemble(a.server_segments, (a.server_isn + 1) % 2**32)
        srec, sprob = split_records("server", sdata, stimes)
    tc = TlsConnection(crec, srec, [p for p in (cprob, crprob, sgap, sprob) if p])

    chellos = [(body, r) for t, body, r in _plain_handshake(crec) if t == CLIENT_HELLO]
    tc.client_hellos = len(chellos)
    if chellos:
        body, r = chellos[0]
        tc.client_hello_ns = r.start_ns
        tc.client_hello_bytes = len(body) + 4
        first = r.offset + 5
        tc.client_hello_segments = len(set(csegs[first:first + len(body) + 4]))
        try:
            tc.client_hello_info = parse_client_hello(body)
        except (IndexError, ValueError):
            tc.problems.append("ClientHello could not be decoded")
    else:
        tc.problems.append("the client's first bytes are not a TLS ClientHello")

    for t, body, r in _plain_handshake(srec):
        if t != SERVER_HELLO:
            continue
        try:
            sh = parse_server_hello(body)
        except (IndexError, ValueError):
            tc.problems.append("ServerHello could not be decoded")
            continue
        if sh["hrr"]:
            tc.hello_retry_request = True
            continue
        tc.server_hello = sh
        tc.server_hello_ns = r.start_ns
        tc.server_hello_end_ns = r.end_ns

    for direction, recs in (("client", crec), ("server", srec)):
        for r in recs:
            if r.content_type == APPLICATION_DATA:
                break
            if r.content_type == ALERT and len(r.fragment) >= 2:
                tc.plaintext_alerts.append((direction, r.fragment[0], r.fragment[1]))

    c_enc = [r for r in crec if r.content_type == APPLICATION_DATA]
    s_enc = [r for r in srec if r.content_type == APPLICATION_DATA]
    tc.client_encrypted_records, tc.server_encrypted_records = len(c_enc), len(s_enc)
    if tc.server_hello_end_ns is not None:
        tc.early_data = any(r.start_ns <= tc.server_hello_end_ns for r in c_enc)
        after = [r for r in c_enc if r.start_ns > tc.server_hello_end_ns]
        if after:
            tc.first_client_encrypted_ns = after[0].start_ns
            before = [r.end_ns for r in srec if r.end_ns <= after[0].start_ns]
            tc.server_flight_last_byte_ns = max(before) if before else None
            if len(after) >= 2:
                tc.server_answered_after_request = any(r.start_ns > after[1].start_ns for r in s_enc)
    elif c_enc:
        tc.early_data = True
    return tc
