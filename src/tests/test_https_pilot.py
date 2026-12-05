"""The pilot check (analysis/https_pilot.py): record roles and the hl_dns log reader."""

from __future__ import annotations

from analysis import https_pilot as hp
from analysis.tls_records import analyse_connection
from tests import pcapgen as g
from tests.pcapgen import C6, S6
from tests.test_parse_pcap import CTL_C, CTL_S
from tests.test_tls_records import CHROMIUM_FIXTURE, FIXTURE, T0, real_chunks, run


def _sequence(fixture, tmp_path):
    _, m = run(g.tls_exchange(T0, C6, S6, 40000, real_chunks(fixture)), tmp_path)
    return m, hp.client_record_sequence(analyse_connection(m.winner), m.first_syn_ns)


def test_sequence_marks_ccs_skipped_and_first_encrypted_record_as_the_end(tmp_path):
    for fixture in (FIXTURE, CHROMIUM_FIXTURE):
        m, rows = _sequence(fixture, tmp_path)
        assert [r["type"] for r in rows][:3] == [22, 20, 23]
        assert rows[1]["role"].startswith("skipped: ChangeCipherSpec")
        assert rows[2]["role"].startswith("END of time to secure connection")
        assert rows[2]["t_ms"] == m.time_to_secure_connection_ms
        assert sum(r["role"].startswith("END") for r in rows) == 1
        assert all(r["role"] == "later encrypted record" for r in rows[3:])


def test_hl_dns_log_counts_queries_and_skips_non_json_lines(tmp_path):
    (tmp_path / "S_dns.log").write_text(
        '{"event": "listening"}\n'
        '{"qname": "www.hl.test.", "qtype": "HTTPS", "rcode": "NOERROR", "answers": []}\n'
        '{"qname": "www.hl.test.", "qtype": "A", "rcode": "NOERROR", "answers": ["192.0.2.2"]}\n'
        '{"qname": "www.hl.test.", "qtype": "HTTPS", "rcode": "NOERROR", "answers": []}\n'
        "\nSession terminated, killing shell... ...killed.\n", encoding="utf-8")
    c = hp.hl_dns_log("S", tmp_path)
    assert c == {("www.hl.test.", "HTTPS", "NOERROR", 0): 2, ("www.hl.test.", "A", "NOERROR", 1): 1}


def test_dns_queries_lists_type_rcode_and_answer_count_in_send_order(tmp_path):
    """An HTTPS (type 65) query answered NOERROR with no data, as hl_dns answers it, next to A and AAAA."""
    frames = []
    for i, (qtype, answer) in enumerate((("A", "192.0.2.2"), ("AAAA", "2001:db8:28:6::2"), ("HTTPS", None))):
        q = g.dns_query(10 + i, "www.hl.test", qtype)
        t = T0 - 5 * g.MS + i * 100_000
        frames += [(t, g.ip_udp(CTL_C, CTL_S, 50000 + i, 53, q)),
                   (t + g.MS, g.ip_udp(CTL_S, CTL_C, 53, 50000 + i, g.dns_reply(q, answer)))]
    frames += g.tls_exchange(T0, C6, S6, 40000, real_chunks())
    tl, _ = run(frames, tmp_path)
    assert hp.dns_queries(tl) == [
        {"qname": "www.hl.test.", "qtype": "A", "rcode": "NOERROR", "answers": 1, "answered_ms": 1.0},
        {"qname": "www.hl.test.", "qtype": "AAAA", "rcode": "NOERROR", "answers": 1, "answered_ms": 1.0},
        {"qname": "www.hl.test.", "qtype": "HTTPS", "rcode": "NOERROR", "answers": 0, "answered_ms": 1.0}]


def test_dns_timing_and_s6_table(tmp_path):
    """Query order, times from the first target query, IPv4 SYN presence and first SYN minus each answer."""
    frames = []
    for i, (qtype, answer, ans_ms) in enumerate((("HTTPS", None, 0.5), ("AAAA", "2001:db8:28:6::2", 300.0),
                                                  ("A", "192.0.2.2", 0.8))):
        q = g.dns_query(10 + i, "www.hl.test", qtype)
        t = T0 - 302 * g.MS + i * 100_000
        frames += [(t, g.ip_udp(CTL_C, CTL_S, 50000 + i, 53, q)),
                   (t + int(ans_ms * g.MS), g.ip_udp(CTL_S, CTL_C, 53, 50000 + i, g.dns_reply(q, answer)))]
    frames += g.tls_exchange(T0, C6, S6, 40000, real_chunks())
    tl, _ = run(frames, tmp_path)
    dt = hp.dns_timing(tl, 443)
    assert dt["order"] == ["HTTPS", "AAAA", "A"]
    assert [(q["qtype"], q["sent_ms"], q["answer_ms"]) for q in dt["queries"]] == [
        ("HTTPS", 0.0, 0.5), ("AAAA", 0.1, 300.1), ("A", 0.2, 1.0)]
    assert dt["ipv4_syn"] is False and dt["first_syn_family"] == "v6"
    assert dt["first_syn_minus_a_answer_ms"] == 301.0 and dt["first_syn_minus_aaaa_answer_ms"] == 1.9
    rows = [{"run_id": "x_S6_chromium_r01", "client": "chromium", "scheme": s, "scenario": "S6", "dns_timing": dt}
            for s in ("https", "http")] + [{"run_id": "y", "client": "curl", "scheme": "http", "scenario": "C0",
                                             "dns_timing": dt}]
    table = hp.s6_table(rows).splitlines()
    assert len(table) == 4                                     # title, header, two S6 rows; C0 left out
    assert " http " in table[2] and " https " in table[3]       # http before https for the same client
    assert hp.s6_table(rows[2:]) == ""
