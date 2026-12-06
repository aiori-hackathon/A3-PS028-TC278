"""QUIC header walk, Initial decryption and attempt reconstruction (analysis/quic_packets.py)."""

import pytest

from analysis.parse_pcap import parse
from analysis.quic_packets import (V1, V2, QuicError, analyse, client_hello_info, crypto_stream, decode_packet_number,
                                   encode_varint, hp_mask, initial_keys, parse_datagram, parse_frames, read_varint,
                                   server_hello_info, unprotect)
from tests import pcapgen as g

RFC_DCID = bytes.fromhex("8394c8f03e515708")

# RFC 9001 appendix A.3: the server's Initial (complete, protected). Decrypting it checks the key
# derivation, header-protection removal and AEAD together: a wrong byte anywhere fails the GCM tag.
RFC9001_A3 = bytes.fromhex(
    "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a5816b6394100f37a1c69797554780bb38cc5a99f5ede"
    "4cf73c3ec2493a1839b3dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84022f8ef4cdd93795d77d06ed"
    "bb7aaf2f58891850abbdca3d20398c276456cbc42158407dd074ee")


def test_varint_round_trip_and_rfc_examples():
    # RFC 9000 appendix A.1
    assert read_varint(bytes.fromhex("c2197c5eff14e88c"), 0) == (151288809941952652, 8)
    assert read_varint(bytes.fromhex("9d7f3e7d"), 0) == (494878333, 4)
    assert read_varint(bytes.fromhex("7bbd"), 0) == (15293, 2)
    assert read_varint(bytes.fromhex("25"), 0) == (37, 1)
    for v in (0, 63, 64, 16383, 16384, 2**30 - 1, 2**30):
        assert read_varint(encode_varint(v), 0)[0] == v
    with pytest.raises(QuicError):
        read_varint(bytes.fromhex("9d7f"), 0)


def test_initial_keys_rfc9001_a1():
    c, s = initial_keys(RFC_DCID, V1)
    assert (c.key.hex(), c.iv.hex(), c.hp.hex()) == (
        "1f369613dd76d5467730efcbe3b1a22d", "fa044b2f42a3fd3b46fb255c", "9f50449e04a0e810283a1e9933adedd2")
    assert (s.key.hex(), s.iv.hex(), s.hp.hex()) == (
        "cf3a5331653c364c88f0f379b6067e37", "0ac1493ca1905853b0bba03e", "c206b8d9b9f0f37644430b490eeaa314")


def test_header_protection_mask_rfc9001_a2():
    c, _ = initial_keys(RFC_DCID, V1)
    assert hp_mask(c.hp, bytes.fromhex("d1b1c98dd7689fb8ec11d242b123dc9b"))[:5].hex() == "437b9aec36"


def test_initial_keys_rfc9369_a1_quic_v2():
    c, s = initial_keys(RFC_DCID, V2)
    assert (c.key.hex(), c.iv.hex(), c.hp.hex()) == (
        "8b1a0bc121284290a29e0971b5cd045d", "91f73e2351d8fa91660e909f", "45b95e15235d6f45a6b19cbcb0294ba9")
    assert (s.key.hex(), s.iv.hex(), s.hp.hex()) == (
        "82db637861d55e1d011f19ea71d5d2a7", "dd13c276499c0249d3310652", "edf6d05c83121201b436e16877593c3a")


def test_rfc9001_a3_server_initial_decrypts():
    pkts, problems = parse_datagram(RFC9001_A3)
    assert problems == [] and len(pkts) == 1
    q = pkts[0]
    assert (q.form, q.ptype, q.version, q.dcid, q.scid.hex()) == ("long", "initial", V1, b"", "f067a5502a4262b5")
    _, server = initial_keys(RFC_DCID)
    plain, pn, _ = unprotect(RFC9001_A3[q.offset:q.end], q.pn_offset, server, None)
    assert pn == 1
    frames = parse_frames(plain)
    assert [f["kind"] for f in frames] == ["ack", "crypto"]
    sh = server_hello_info(crypto_stream([(f["offset"], f["data"]) for f in frames if f["kind"] == "crypto"]))
    assert sh["version"] == "TLS 1.3" and sh["cipher_suite"] == "TLS_AES_128_GCM_SHA256"
    assert sh["key_exchange_group"] == "x25519" and sh["pre_shared_key"] is False


def test_wrong_keys_fail_authentication():
    q = parse_datagram(RFC9001_A3)[0][0]
    client, _ = initial_keys(RFC_DCID)
    with pytest.raises(QuicError, match="AEAD"):
        unprotect(RFC9001_A3[q.offset:q.end], q.pn_offset, client, None)


def test_packet_number_decoding_rfc9000_a3():
    assert decode_packet_number(0x9B32, 2, 0xA82F30EA) == 0xA82F9B32
    assert decode_packet_number(0, 1, None) == 0
    assert decode_packet_number(5, 2, 3) == 5


def test_coalesced_datagram_walk_and_short_header():
    dcid, scid = b"\x5e" * 8, b"\xc1" * 8
    init = g.quic_initial(dcid, scid, g.ack_frame(0), pad_to=None, original_dcid=bytes(range(8)))
    hs = g.quic_long(2, dcid, scid, bytes(50))
    short = g.quic_short(dcid, 40)
    pkts, problems = parse_datagram(init + hs + short)
    assert problems == []
    assert [p.ptype for p in pkts] == ["initial", "handshake", "1rtt"]
    assert pkts[2].dcid.startswith(dcid) and pkts[2].end == len(init + hs + short)
    assert pkts[1].offset == len(init)


def test_version_negotiation_retry_0rtt_and_v2_types():
    vn = b"\x80" + bytes(4) + b"\x08" + b"a" * 8 + b"\x08" + b"b" * 8 + (1).to_bytes(4, "big") + V2.to_bytes(4, "big")
    q = parse_datagram(vn)[0][0]
    assert q.ptype == "version_negotiation" and q.supported_versions == [V1, V2]
    retry = bytes([0xF0]) + V1.to_bytes(4, "big") + b"\x00" + b"\x04abcd" + b"token" + bytes(16)
    q = parse_datagram(retry)[0][0]
    assert q.ptype == "retry" and q.scid == b"abcd" and q.token == b"token"
    zero = g.quic_long(1, b"d" * 8, b"s" * 8, bytes(30))
    assert parse_datagram(zero)[0][0].ptype == "0rtt"
    # QUIC v2: type bits 0b01 are Initial, 0b11 Handshake (RFC 9369 section 3.2)
    v2_hs = g.quic_long(3, b"d" * 8, b"s" * 8, bytes(30), version=V2)
    assert parse_datagram(v2_hs)[0][0].ptype == "handshake"
    v2_init = g.quic_long(1, b"d" * 8, b"s" * 8, bytes(30), version=V2, token=b"")
    assert parse_datagram(v2_init)[0][0].ptype == "initial"
    unknown = g.quic_long(0, b"d" * 8, b"s" * 8, bytes(30), version=0x1A2A3A4A)
    assert parse_datagram(unknown)[0][0].ptype == "unknown"


def test_truncated_long_header_is_a_problem_not_a_crash():
    pkt = g.quic_long(2, b"d" * 8, b"s" * 8, bytes(100))
    pkts, problems = parse_datagram(pkt[:40])
    assert pkts == [] and "runs past the datagram" in problems[0]


def _alpn_hello(psk: bool = False, early: bool = False, size: int = 600) -> bytes:
    """A ClientHello with SNI www.hl.test, ALPN h3 and optionally pre_shared_key / early_data."""
    host = b"www.hl.test"
    sni = (len(host) + 3).to_bytes(2, "big") + b"\x00" + len(host).to_bytes(2, "big") + host
    alpn = (3).to_bytes(2, "big") + b"\x02h3"
    ext = (0).to_bytes(2, "big") + len(sni).to_bytes(2, "big") + sni
    ext += (16).to_bytes(2, "big") + len(alpn).to_bytes(2, "big") + alpn
    ext += (43).to_bytes(2, "big") + (3).to_bytes(2, "big") + b"\x02\x03\x04"
    ks = (0x001D).to_bytes(2, "big") + (32).to_bytes(2, "big") + bytes(32)
    ext += (51).to_bytes(2, "big") + (len(ks) + 2).to_bytes(2, "big") + len(ks).to_bytes(2, "big") + ks
    ext += (0x39).to_bytes(2, "big") + (4).to_bytes(2, "big") + bytes(4)
    if early:
        ext += (42).to_bytes(2, "big") + (0).to_bytes(2, "big")
    if psk:
        ext += (41).to_bytes(2, "big") + (4).to_bytes(2, "big") + bytes(4)
    body = b"\x03\x03" + bytes(32) + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00"
    pad = max(0, size - 4 - len(body) - 2 - len(ext) - 4)
    ext = (21).to_bytes(2, "big") + pad.to_bytes(2, "big") + bytes(pad) + ext
    body += len(ext).to_bytes(2, "big") + ext
    return b"\x01" + len(body).to_bytes(3, "big") + body


def test_client_hello_extensions():
    info = client_hello_info(_alpn_hello())
    assert info["server_name"] == "www.hl.test" and info["alpn"] == ["h3"]
    assert info["pre_shared_key"] is False and info["early_data"] is False
    assert info["quic_transport_parameters"] is True and info["key_share_groups"] == ["x25519"]
    resumed = client_hello_info(_alpn_hello(psk=True, early=True))
    assert resumed["pre_shared_key"] is True and resumed["early_data"] is True
    assert client_hello_info(_alpn_hello()[:100]) is None   # incomplete stream


def test_crypto_stream_ignores_repeats_and_stops_at_gaps():
    assert crypto_stream([(0, b"abc"), (0, b"abc"), (3, b"de")]) == b"abcde"
    assert crypto_stream([(0, b"ab"), (5, b"xy")]) == b"ab"


def _timeline(frames, tmp_path):
    p = tmp_path / "q.pcap"
    p.write_bytes(g.pcap(frames, nanosecond=True))
    return parse(p)


def test_attempt_completed_with_two_packet_client_hello(tmp_path):
    t0 = 1_000 * g.MS
    hello = _alpn_hello(size=1900)               # like Chromium's 1,914-2,010-byte ClientHello: two Initials
    dcid, scid = bytes(range(8)), b"\xc1" * 8
    ck, _ = initial_keys(dcid)
    first = g.quic_initial(dcid, scid, g.crypto_frame(0, hello[:1100]), pn=0, keys=ck)
    second = g.quic_initial(dcid, scid, g.crypto_frame(1100, hello[1100:]), pn=1, keys=ck)
    frames = [(t0, g.ip_udp(g.C6, g.S6, 50000, 443, first)), (t0 + 20_000, g.ip_udp(g.C6, g.S6, 50000, 443, second))]
    rest = g.quic_handshake(g.C6, g.S6, 50000, t0, dcid=dcid, scid=scid, hello=hello)[1:]
    qt = analyse(_timeline(frames + rest, tmp_path).other_udp)
    assert len(qt.attempts) == 1
    a = qt.attempts[0]
    assert a.completed and a.family == "v6" and a.original_dcid == dcid
    assert a.initial_retransmits == 0
    assert a.client_hello["bytes"] == 1900 and a.client_hello["alpn"] == ["h3"]
    assert a.server_hello["cipher_suite"] == "TLS_AES_128_GCM_SHA256"
    assert a.first_client_1rtt_ns == t0 + 26 * g.MS
    assert a.server_1rtt_after_client_1rtt
    assert a.client_initial_datagrams_ns == [t0, t0 + 20_000, t0 + 26 * g.MS]
    assert qt.anomalies == []


def test_retransmissions_counted_from_crypto_offsets(tmp_path):
    t0 = 5_000 * g.MS
    frames = g.quic_handshake(g.C6, g.S6, 40000, t0, initial_retx_ms=(300, 900, 2100), server_answers=False)
    qt = analyse(_timeline(frames, tmp_path).other_udp)
    a = qt.attempts[0]
    assert not a.completed and a.first_server_ns is None
    assert a.initial_retransmits == 3
    assert a.retransmission_times_ns == [t0 + 300 * g.MS, t0 + 900 * g.MS, t0 + 2100 * g.MS]
    assert [e["pn"] for e in a.client_initials] == [0, 1, 2, 3]


def test_separate_attempts_per_port_and_dcid(tmp_path):
    t0 = 1_000 * g.MS
    frames = (g.quic_handshake(g.C6, g.S6, 40000, t0, server_answers=False)
              + g.quic_handshake(g.C6, g.S6, 40002, t0 + 250 * g.MS, dcid=b"\x22" * 8, server_answers=False)
              + g.quic_handshake(g.C4, g.S4, 40004, t0 + 300 * g.MS, dcid=b"\x33" * 8, scid=b"\x44" * 8))
    qt = analyse(_timeline(sorted(frames), tmp_path).other_udp)
    assert [(a.family, a.sport, a.completed) for a in qt.attempts] == [
        ("v6", 40000, False), ("v6", 40002, False), ("v4", 40004, True)]


def test_oversize_datagram_and_short_client_initial_are_anomalies(tmp_path):
    big = g.quic_short(b"\x5e" * 8, 3000)
    dcid = bytes(range(8))
    small = g.quic_initial(dcid, b"s" * 8, g.crypto_frame(0, g.client_hello(200)), pad_to=None)
    frames = [(1, g.ip_udp(g.C4, g.S4, 1, 443, small)), (2, g.ip_udp(g.S4, g.C4, 443, 1, big))]
    qt = analyse(_timeline(frames, tmp_path).other_udp)
    text = " ".join(qt.anomalies)
    assert "below 1200" in text and "larger than the link MTU" in text


def test_retry_and_version_negotiation_counted(tmp_path):
    t0 = 1_000 * g.MS
    frames = g.quic_handshake(g.C4, g.S4, 1234, t0, server_answers=False)
    retry = bytes([0xF0]) + V1.to_bytes(4, "big") + b"\x08" + b"\xc1" * 8 + b"\x04abcd" + b"tok" + bytes(16)
    frames.append((t0 + 20 * g.MS, g.ip_udp(g.S4, g.C4, 443, 1234, retry)))
    qt = analyse(_timeline(frames, tmp_path).other_udp)
    assert qt.retry_packets == 1 and qt.attempts[0].retry_packets == 1
    assert qt.attempts[0].key_dcid == b"abcd"
