"""QUIC run metrics (analysis/quic_metrics.py): winner, quic_setup_time_ms, quic_inter_family_attempt_delay_ms."""

from analysis import quic_metrics as qm
from analysis.parse_pcap import parse
from tests import pcapgen as g

MS = g.MS
SERVERS = (g.S4, g.S6)


def _dns(t0: int, aaaa_delay_ms: float = 0.0) -> list:
    qa, q6 = g.dns_query(1, "www.hl.test", "A"), g.dns_query(2, "www.hl.test", "AAAA")
    return [(t0, g.ip_udp(g.C4, g.S4, 33000, 53, qa)), (t0 + 10_000, g.ip_udp(g.C4, g.S4, 33001, 53, q6)),
            (t0 + 1 * MS, g.ip_udp(g.S4, g.C4, 53, 33000, g.dns_reply(qa, g.S4))),
            (t0 + int((1 + aaaa_delay_ms) * MS), g.ip_udp(g.S4, g.C4, 53, 33001, g.dns_reply(q6, g.S6)))]


def _metrics(frames, tmp_path):
    p = tmp_path / "run.pcap"
    p.write_bytes(g.pcap(sorted(frames, key=lambda f: f[0]), nanosecond=True))
    return qm.compute(parse(p), SERVERS)


def test_c0_like_ipv6_wins(tmp_path):
    t0 = 1_000 * MS
    m = _metrics(_dns(t0) + g.quic_handshake(g.C6, g.S6, 40000, t0 + 2 * MS, rtt_ms=20), tmp_path)
    assert m.winning_family == "v6" and not m.ambiguous
    assert m.quic_setup_time_ms == 26.0                # 20 ms RTT + 6 ms client overhead
    assert m.quic_inter_family_attempt_delay_ms is None
    assert m.dns_time_ms == 1.0
    assert m.unexpected_traffic == []
    obs, met = qm.record_fields(m)
    assert met["quic_setup_time_ms"] == {"value": 26.0, "status": "computed"}
    assert met["quic_inter_family_attempt_delay_ms"]["status"] == "not_observed"
    assert met["tcp_setup_time_ms"]["status"] == "not_applicable"
    assert met["inter_family_attempt_delay_ms"]["status"] == "not_applicable"
    assert obs["winning_family"]["value"] == "v6"
    assert obs["attempts"]["value"][0]["result"] == "won"
    assert obs["failed_or_abandoned_attempts"]["value"] == 0
    cc = qm.cross_check({"success": True}, {"remote_ip": g.S6}, m)
    assert cc["status"] == "agree"


def test_s1_like_fallback_to_ipv4(tmp_path):
    """Two unanswered IPv6 attempts (the second 250 ms in), then IPv4 at 300 ms wins."""
    t0 = 1_000 * MS
    frames = (_dns(t0)
              + g.quic_handshake(g.C6, g.S6, 40000, t0 + 2 * MS, server_answers=False, initial_retx_ms=(200,))
              + g.quic_handshake(g.C6, g.S6, 40002, t0 + 252 * MS, dcid=b"\x22" * 8, server_answers=False)
              + g.quic_handshake(g.C4, g.S4, 40004, t0 + 302 * MS, dcid=b"\x33" * 8, scid=b"\x44" * 8))
    m = _metrics(frames, tmp_path)
    assert m.winning_family == "v4"
    assert m.quic_inter_family_attempt_delay_ms == 300.0
    assert m.quic_setup_time_ms == 326.0
    assert [r for _, r in m.results] == ["abandoned", "abandoned", "won"]
    assert m.results[0][0].initial_retransmits == 1
    obs, _ = qm.record_fields(m)
    assert obs["failed_or_abandoned_attempts"]["value"] == 2


def test_failed_load_is_a_valid_outcome(tmp_path):
    """Hypothesis B for S1: Initials to IPv6 only, never answered. No winner, no setup time, no error."""
    t0 = 1_000 * MS
    frames = _dns(t0) + g.quic_handshake(g.C6, g.S6, 40000, t0 + 2 * MS, server_answers=False,
                                          initial_retx_ms=(300, 900, 2100, 4500))
    m = _metrics(frames, tmp_path)
    assert m.winner is None and m.quic_setup_time_ms is None
    assert [r for _, r in m.results] == ["no_reply"]
    obs, met = qm.record_fields(m)
    assert met["quic_setup_time_ms"]["status"] == "not_observed"
    assert obs["winning_family"]["status"] == "not_observed"
    assert obs["attempts"]["value"][0]["initial_retransmits"] == 4
    block = qm.quic_block(m)
    detail = block["attempts_detail"]["value"][0]
    assert detail["initial_retransmission_ms"] == [300.0, 900.0, 2100.0, 4500.0]
    assert qm.cross_check({"success": False}, {}, m)["status"] == "agree"
    assert qm.cross_check({"success": True}, {"remote_ip": g.S6}, m)["status"] == "conflict"


def test_s6_dns_time_counts_the_delayed_aaaa(tmp_path):
    t0 = 1_000 * MS
    m = _metrics(_dns(t0, aaaa_delay_ms=300) + g.quic_handshake(g.C6, g.S6, 40000, t0 + 303 * MS), tmp_path)
    assert m.dns_time_ms == 301.0 and m.quic_setup_time_ms == 26.0


def test_two_completed_attempts_are_ambiguous(tmp_path):
    t0 = 1_000 * MS
    frames = (g.quic_handshake(g.C6, g.S6, 40000, t0)
              + g.quic_handshake(g.C4, g.S4, 40004, t0 + 5 * MS, dcid=b"\x33" * 8, scid=b"\x44" * 8))
    m = _metrics(frames, tmp_path)
    assert m.ambiguous and m.winner is None
    obs, met = qm.record_fields(m)
    assert met["quic_setup_time_ms"]["status"] == "not_yet_computed"
    assert obs["failed_or_abandoned_attempts"]["status"] == "not_yet_computed"
    assert met["quic_inter_family_attempt_delay_ms"]["value"] == 5.0


def test_tcp_retry_and_foreign_address_are_unexpected(tmp_path):
    t0 = 1_000 * MS
    frames = g.quic_handshake(g.C6, g.S6, 40000, t0)
    frames.append((t0 + 1, g.ip_tcp(g.C4, g.S4, 50000, 443, g.SYN)))
    frames += g.quic_handshake(g.C4, "198.51.100.7", 40010, t0 + 2 * MS, dcid=b"\x55" * 8, server_answers=False)
    retry = bytes([0xF0]) + (1).to_bytes(4, "big") + b"\x08" + b"\xc1" * 8 + b"\x04abcd" + b"tok" + bytes(16)
    frames.append((t0 + 3 * MS, g.ip_udp(g.S6, g.C6, 443, 40000, retry)))
    m = _metrics(frames, tmp_path)
    text = " | ".join(m.unexpected_traffic)
    assert "TCP attempt" in text and "not a lab server address" in text and "Retry" in text
    assert qm.cross_check({"success": True}, {"remote_ip": g.S6}, m)["status"] == "conflict"


def test_resumption_checks_from_decrypted_hellos(tmp_path):
    t0 = 1_000 * MS
    m = _metrics(g.quic_handshake(g.C6, g.S6, 40000, t0), tmp_path)
    rc = qm.resumption_checks(m, seen_dcids=set())
    assert rc["no_client_0rtt_packets"]["value"] is True
    assert rc["client_hello_without_pre_shared_key"]["value"] is True
    assert rc["server_hello_without_pre_shared_key"]["value"] is True
    assert rc["original_dcids_new_in_session"]["value"] is True
    seen = {m.qt.attempts[0].original_dcid.hex()}
    assert qm.resumption_checks(m, seen_dcids=seen)["original_dcids_new_in_session"]["value"] is False
