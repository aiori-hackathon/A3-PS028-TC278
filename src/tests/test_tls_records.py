"""TLS record reassembly (analysis/tls_records.py) and the HTTPS metrics in analysis/metrics.py.

The fixtures tls13_curl_relay_chunks.json and tls13_chromium_relay_chunks.json hold the bytes of one real TLS 1.3 exchange (curl 8.5.0 /
OpenSSL 3.0.13 against the lab nginx config with the lab certificate, recorded through a localhost TCP
relay on 2026-12-05): [t_ns, "c"|"s", hex] per read. Only public data and encrypted lab traffic; no key.
Timing in these tests is synthetic (pcapgen.tls_exchange); only the bytes are real.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from analysis import metrics
from analysis.parse_pcap import analyse, read_pcap
from analysis.tls_records import (APPLICATION_DATA, CHANGE_CIPHER_SPEC, HANDSHAKE, analyse_connection,
                                  reassemble, split_records)
from tests import pcapgen as g
from tests.pcapgen import C4, C6, MS, S4, S6

FIXTURE = Path(__file__).parent / "fixtures" / "tls13_curl_relay_chunks.json"
# Chromium 156 (Playwright 1.64.1) loading chromium.html from the same nginx config, recorded the same way
# on 2026-12-05 with the lab CA trusted through the runner's NSS store (no certificate override).
CHROMIUM_FIXTURE = Path(__file__).parent / "fixtures" / "tls13_chromium_relay_chunks.json"
T0 = 1_000_000 * MS


def real_chunks(fixture: Path = FIXTURE) -> list[tuple[str, bytes]]:
    return [(d, bytes.fromhex(h)) for _, d, h in json.loads(fixture.read_text())]


def timeline(frames, tmp_path):
    path = tmp_path / "t.pcap"
    path.write_bytes(g.pcap(sorted(frames, key=lambda f: f[0]), nanosecond=True))
    return analyse(*read_pcap(path))


def run(frames, tmp_path):
    tl = timeline(frames, tmp_path)
    return tl, metrics.compute(tl, metrics.TLS_PORT, tls=True)


def synthetic(ch_size=512, version=0x0304, hrr=False, early=False, request=True, response=True):
    """ClientHello, server flight, client CCS + Finished-sized record, request, response."""
    chunks = []
    if early:
        chunks.append(("c", g.tls_record(HANDSHAKE, g.client_hello(ch_size)) + g.tls_record(APPLICATION_DATA, bytes(40))))
    else:
        chunks.append(("c", g.tls_record(HANDSHAKE, g.client_hello(ch_size))))
    if hrr:
        chunks += [("s", g.tls_record(HANDSHAKE, g.server_hello(hrr=True))),
                   ("c", g.tls_record(HANDSHAKE, g.client_hello(ch_size)))]
    flight = g.tls_record(HANDSHAKE, g.server_hello(version=version))
    if version == 0x0304:
        flight += g.tls_record(CHANGE_CIPHER_SPEC, b"\x01") + g.tls_record(APPLICATION_DATA, bytes(700))
    chunks.append(("s", flight))
    chunks.append(("c", g.tls_record(CHANGE_CIPHER_SPEC, b"\x01") + g.tls_record(APPLICATION_DATA, bytes(53))))
    if request:
        chunks.append(("c", g.tls_record(APPLICATION_DATA, bytes(96))))
    if response:
        chunks.append(("s", g.tls_record(APPLICATION_DATA, bytes(161))))
    return chunks


# --- the real recording -------------------------------------------------------------------------

def test_real_curl_exchange_records_version_and_secure_time(tmp_path):
    tl, m = run(g.tls_exchange(T0, C6, S6, 40000, real_chunks()), tmp_path)
    c = m.tls
    assert m.winning_family == "v6"
    assert m.tcp_setup_time_ms == 20.03                       # unchanged definition: SYN -> handshake ACK
    assert c.version == "TLS 1.3" and not c.hello_retry_request and not c.early_data
    assert c.server_hello["cipher_suite"] == "TLS_AES_256_GCM_SHA384"
    assert c.server_hello["key_exchange_group"] == "x25519"
    assert c.client_hello_bytes == 512 and c.client_hello_segments == 1
    assert c.client_hello_info["server_name"] == "www.hl.test"
    # the client's records as seen: ClientHello; CCS + a 69-byte encrypted record; request; close_notify-sized
    assert [(r.type_name, r.length) for r in c.client_records] == [
        ("handshake", 512), ("change_cipher_spec", 1), ("application_data", 69),
        ("application_data", 96), ("application_data", 19)]
    # ClientHello at +20.06 ms, server flight one RTT later (+40.06), client answers in the next segment slot
    assert c.client_hello_ns - T0 == 20_060_000
    assert c.server_hello_ns - T0 == 40_060_000
    assert c.first_client_encrypted_ns - T0 == 40_110_000
    assert m.time_to_secure_connection_ms == 40.11
    assert c.server_answered_after_request
    ttsc, block = metrics.tls_fields(m)
    assert ttsc == {"value": 40.11, "status": "computed"}
    assert block["version"] == {"value": "TLS 1.3", "status": "computed"}
    assert block["connections_with_client_hello"]["value"] == 1


def test_real_chromium_exchange_records_version_and_secure_time(tmp_path):
    tl, m = run(g.tls_exchange(T0, C6, S6, 40000, real_chunks(CHROMIUM_FIXTURE)), tmp_path)
    c = m.tls
    assert c.version == "TLS 1.3" and not c.hello_retry_request and not c.early_data
    assert c.client_hello_bytes == 1978 and c.client_hello_segments == 2   # larger than one 1448-byte segment
    assert c.client_hello_info["server_name"] == "www.hl.test"
    assert c.server_hello["key_exchange_group"] == "x25519"
    assert [(r.type_name, r.length) for r in c.client_records] == [
        ("handshake", 1978), ("change_cipher_spec", 1), ("application_data", 53), ("application_data", 676)]
    assert m.tcp_setup_time_ms == 20.03
    assert c.first_client_encrypted_ns == c.client_records[2].start_ns
    assert c.server_answered_after_request


@pytest.mark.parametrize("fixture", [FIXTURE, CHROMIUM_FIXTURE], ids=["curl", "chromium"])
def test_secure_time_skips_the_plaintext_change_cipher_spec(fixture, tmp_path):
    """Both real clients send CCS (type 20) before their first encrypted record. The metric ends at the
    first application_data record after the ServerHello, never at the CCS, even when both share a segment."""
    _, m = run(g.tls_exchange(T0, C6, S6, 40000, real_chunks(fixture)), tmp_path)
    recs = m.tls.client_records
    ccs = [r for r in recs if r.content_type == CHANGE_CIPHER_SPEC]
    first23 = next(r for r in recs if r.content_type == APPLICATION_DATA and r.start_ns > m.tls.server_hello_end_ns)
    assert len(ccs) == 1 and ccs[0].offset < first23.offset
    assert m.tls.first_client_encrypted_ns == first23.start_ns
    # time comes from the record header's byte: same segment as the CCS here, so same timestamp
    assert first23.start_ns == ccs[0].start_ns


def test_secure_time_uses_the_record_time_when_ccs_arrives_alone(tmp_path):
    """CCS and the first encrypted record in separate segments: the metric takes the later one."""
    chunks = [("c", g.tls_record(HANDSHAKE, g.client_hello(512))),
              ("s", g.tls_record(HANDSHAKE, g.server_hello()) + g.tls_record(CHANGE_CIPHER_SPEC, b"\x01")
               + g.tls_record(APPLICATION_DATA, bytes(700))),
              ("c", g.tls_record(CHANGE_CIPHER_SPEC, b"\x01")),
              ("c", g.tls_record(APPLICATION_DATA, bytes(53)))]
    _, m = run(g.tls_exchange(T0, C4, S4, 40000, chunks), tmp_path)
    ccs, fin = m.tls.client_records[1], m.tls.client_records[2]
    assert ccs.content_type == CHANGE_CIPHER_SPEC and fin.content_type == APPLICATION_DATA
    assert fin.start_ns > ccs.start_ns
    assert m.tls.first_client_encrypted_ns == fin.start_ns


def test_real_exchange_cross_check_agrees_without_seeing_the_http_status(tmp_path):
    _, m = run(g.tls_exchange(T0, C4, S4, 40000, real_chunks()), tmp_path)
    outcome = {"success": True, "http_status": 200}
    cc = metrics.cross_check(outcome, {"remote_ip": S4}, m)
    assert cc == {"status": "agree", "conflicts": []}
    assert m.winner.http_status is None                        # encrypted: never read from the pcap


# --- reassembly ---------------------------------------------------------------------------------

def test_reassembly_keeps_first_transmission_time_and_stops_at_a_gap():
    segs = [(100, 1, b"abc"), (200, 4, b"def"), (300, 1, b"abc"), (400, 10, b"xyz")]
    data, times, idx, problem = reassemble(segs, 1)
    assert data == b"abcdef" and times == [100] * 3 + [200] * 3 and idx == [0, 0, 0, 1, 1, 1]
    assert "gap in the byte stream at offset 6" in problem


def test_split_records_refuses_non_tls_bytes():
    data = b"GET / HTTP/1.1\r\n\r\n"
    recs, problem = split_records("client", data, [0] * len(data))
    assert recs == [] and "not a TLS record header" in problem


def test_large_client_hello_spans_two_segments(tmp_path):
    _, m = run(g.tls_exchange(T0, C4, S4, 40000, synthetic(ch_size=1800), mss=1448), tmp_path)
    assert m.tls.client_hello_bytes == 1800 and m.tls.client_hello_segments == 2
    assert m.time_to_secure_connection_ms is not None


def test_retransmitted_client_hello_keeps_the_first_time(tmp_path):
    frames = g.tls_exchange(T0, C4, S4, 40000, synthetic())
    first_data = next(f for f in frames if f[0] > T0 + 20_050_000)
    frames.append((first_data[0] + 5 * MS, first_data[1]))   # same bytes again, 5 ms later
    _, m = run(frames, tmp_path)
    assert m.tls.client_hello_ns == first_data[0]


def test_hello_retry_request_is_recorded_and_noted(tmp_path):
    _, m = run(g.tls_exchange(T0, C4, S4, 40000, synthetic(hrr=True)), tmp_path)
    assert m.tls.hello_retry_request and m.tls.client_hellos == 2
    assert m.time_to_secure_connection_ms is not None
    assert "HelloRetryRequest" in m.tls_note


def test_tls12_server_hello_means_no_secure_time(tmp_path):
    _, m = run(g.tls_exchange(T0, C4, S4, 40000, synthetic(version=0x0303)), tmp_path)
    assert m.tls.version == "TLS 1.2"
    assert m.time_to_secure_connection_ms is None and "not TLS 1.3" in m.tls_note
    ttsc, _ = metrics.tls_fields(m)
    assert ttsc["status"] == "not_observed"


def test_early_data_means_no_secure_time(tmp_path):
    _, m = run(g.tls_exchange(T0, C4, S4, 40000, synthetic(early=True)), tmp_path)
    assert m.tls.early_data and m.time_to_secure_connection_ms is None


def test_no_server_answer_after_request_is_a_conflict_when_the_client_says_success(tmp_path):
    _, m = run(g.tls_exchange(T0, C4, S4, 40000, synthetic(response=False)), tmp_path)
    cc = metrics.cross_check({"success": True, "http_status": 200}, {"remote_ip": S4}, m)
    assert cc["status"] == "conflict" and cc["conflicts"][0]["field"] == "success"


def test_client_hello_on_two_connections_picks_the_secured_one(tmp_path):
    """Both families get a ClientHello, only IPv6 gets past the ServerHello: IPv6 wins, with a note."""
    v4 = g.tls_exchange(T0, C4, S4, 40001, [("c", g.tls_record(HANDSHAKE, g.client_hello()))])
    v6 = g.tls_exchange(T0 + 1 * MS, C6, S6, 40002, synthetic())
    _, m = run(v4 + v6, tmp_path)
    assert m.winning_family == "v6" and not m.ambiguous
    assert any("only one on which the client sent encrypted records" in n for n in m.notes)
    _, block = metrics.tls_fields(m)
    assert block["connections_with_client_hello"]["value"] == 2


def test_port_80_attempt_is_unexpected_in_an_https_run(tmp_path):
    frames = g.tls_exchange(T0, C4, S4, 40000, synthetic()) + g.handshake(T0 + 2 * MS, C6, S6, 40001, data=False)
    _, m = run(frames, tmp_path)
    assert any("port 80" in u for u in m.unexpected_traffic)


@pytest.mark.parametrize("tls", [False, True])
def test_http_compute_is_unchanged_by_the_tls_option(tmp_path, tls):
    """A plain-HTTP capture: tls=False gives what compute always gave; the TLS fields stay empty."""
    tl = timeline(g.handshake(T0, C4, S4, 40000), tmp_path)
    m = metrics.compute(tl)
    assert (m.winning_family, m.tcp_setup_time_ms, m.tls_mode, m.tls) == ("v4", 20.03, False, None)
    if tls:   # the same packets read as an HTTPS run: port 80 is not the target, so nothing wins
        m2 = metrics.compute(tl, metrics.TLS_PORT, tls=True)
        assert m2.winner is None and m2.unexpected_traffic


def test_no_bytes_on_winner_gives_a_reason(tmp_path):
    _, m = run(g.handshake(T0, C4, S4, 40000, data=False), tmp_path)
    assert m.time_to_secure_connection_ms is None and m.tls_note
