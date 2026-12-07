"""Metrics for QUIC runs (schema 0.8), from analysis/quic_packets.py's packet-level timeline.

New names; the fixed TCP metrics (TCP setup time, inter-family attempt delay) are not redefined, and in a
QUIC record they are 'not_applicable'.

  quic_setup_time_ms                  the run's first client Initial to the first client 1-RTT
                                      (short-header) packet on the winning attempt. DNS is separate.
  quic_inter_family_attempt_delay_ms  the second family's first client Initial minus the first family's;
                                      'not_observed' if only one family sent an Initial.

Rules (docs/run_record_schema.md, "QUIC runs (0.8)"):
- Attempt: one client 4-tuple plus the client's original DCID.
- Winner: the attempt that carries client 1-RTT packets. Two such attempts make the run ambiguous and
  nothing is picked.
- Results: won; failed (an ICMP error from the attempt's server address, or an Initial CONNECTION_CLOSE
  from the server); abandoned (any other attempt when there is a winner); no_reply (otherwise).
- Unexpected traffic: any TCP, UDP other than DNS and QUIC on the target port, QUIC to an address that is
  not a lab server address, and any Retry, Version Negotiation or 0-RTT packet.
- DNS time: as for TCP runs, with the run's first client Initial in place of the first SYN.

Values are milliseconds rounded to the microsecond.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from analysis.metrics import TARGET_NAME, _ms, _name, _wrapped, same_address
from analysis.parse_pcap import Timeline
from analysis.quic_packets import EVIDENCE, HIDDEN, QUIC_PORT, VERSION_NAMES, QuicAttempt, QuicTimeline
from analysis.quic_packets import analyse as analyse_quic

QUIC_SETUP = "quic_setup_time_ms"
QUIC_INTER = "quic_inter_family_attempt_delay_ms"
NOT_APPLICABLE_TCP = "QUIC run: no TCP (see quic_setup_time_ms and quic_inter_family_attempt_delay_ms)"


@dataclass
class QuicRunMetrics:
    qt: QuicTimeline
    winner: QuicAttempt | None
    results: list[tuple[QuicAttempt, str]]
    first_initial_ns: int | None
    quic_setup_time_ms: float | None
    quic_inter_family_attempt_delay_ms: float | None
    dns_time_ms: float | None
    families_tried: list[str]
    notes: list[str] = field(default_factory=list)
    ambiguous: bool = False
    unexpected_traffic: list[str] = field(default_factory=list)
    dns_note: str | None = None

    @property
    def winning_family(self) -> str | None:
        return self.winner.family if self.winner else None

    @property
    def failed_or_abandoned(self) -> int:
        return sum(1 for _, r in self.results if r != "won")


def compute(tl: Timeline, server_addrs: tuple[str, ...] = (), port: int = QUIC_PORT,
            target_name: str | None = TARGET_NAME) -> QuicRunMetrics:
    qt = analyse_quic(tl.other_udp, port)
    attempts = qt.attempts
    notes: list[str] = []
    done = [a for a in attempts if a.completed]
    ambiguous = len(done) > 1
    winner = done[0] if len(done) == 1 else None
    if ambiguous:
        notes.append(f"{len(done)} attempts carried client 1-RTT packets: ambiguous, no winner picked")
    results = []
    for a in attempts:
        if a is winner:
            r = "won"
        elif _failed(a, tl):
            r = "failed"
        elif winner is not None:
            r = "abandoned"
        else:
            r = "no_reply"
        results.append((a, r))
    first = min((a.first_initial_ns for a in attempts), default=None)
    setup = _ms(winner.first_client_1rtt_ns - first) if winner is not None and first is not None else None

    first_by_family: dict[str, int] = {}
    for a in attempts:
        first_by_family.setdefault(a.family, a.first_initial_ns)
    families = sorted(first_by_family, key=first_by_family.get)
    inter = _ms(first_by_family[families[1]] - first_by_family[families[0]]) if len(families) >= 2 else None

    dns_time, dns_note = _dns_time(tl, first, target_name, notes)
    return QuicRunMetrics(qt=qt, winner=winner, results=results, first_initial_ns=first,
                          quic_setup_time_ms=setup, quic_inter_family_attempt_delay_ms=inter,
                          dns_time_ms=dns_time, families_tried=families, notes=notes, ambiguous=ambiguous,
                          unexpected_traffic=unexpected_traffic(tl, qt, server_addrs, port), dns_note=dns_note)


def _failed(a: QuicAttempt, tl: Timeline) -> bool:
    if a.connection_close is not None and a.connection_close["from"] == "server":
        return True
    return any(p.family == a.family and same_address(p.src, a.dst) for p in tl.icmp_errors)


def _dns_time(tl: Timeline, first: int | None, target_name: str | None, notes: list[str]):
    before = [d for d in tl.dns if first is None or d.query_ns <= first]
    queries = [d for d in before if target_name is None or _name(d.qname) == _name(target_name)]
    others = sorted({_name(d.qname) for d in before if d not in queries})
    note = None
    if others:
        note = (f"only {target_name} queries counted; {len(before) - len(queries)} queries for other names "
                f"before the first Initial not counted: {', '.join(others)}")
    if not queries:
        return None, note
    answered = [d.response_ns for d in queries if d.response_ns is not None]
    if len(answered) != len(queries):
        notes.append("a DNS query before the first Initial got no answer; DNS time not computed")
        return None, note
    return _ms(max(answered) - min(d.query_ns for d in queries)), note


def unexpected_traffic(tl: Timeline, qt: QuicTimeline, server_addrs: tuple[str, ...], port: int) -> list[str]:
    out = [f"TCP attempt to {a.dst} port {a.dport} (a QUIC run has no TCP)" for a in tl.attempts]
    for p in tl.other_udp:
        if port not in (p.sport, p.dport):
            out.append(f"UDP {p.src}:{p.sport} -> {p.dst}:{p.dport} (not DNS, not QUIC on {port})")
    if server_addrs:
        for a in qt.attempts:
            if not any(same_address(a.dst, s) for s in server_addrs):
                out.append(f"QUIC attempt to {a.dst}, not a lab server address")
    if qt.retry_packets:
        out.append(f"{qt.retry_packets} Retry packet(s): the server asked for address validation")
    if qt.version_negotiation_packets:
        out.append(f"{qt.version_negotiation_packets} Version Negotiation packet(s) in the run")
    if qt.zero_rtt_packets:
        out.append(f"{qt.zero_rtt_packets} 0-RTT packet(s): early data in a run that must have none")
    return out


# --- record blocks ----------------------------------------------------------------------------

def _ns_ms(t: int | None, t0: int | None) -> float | None:
    return None if t is None or t0 is None else _ms(t - t0)


def attempt_summary(a: QuicAttempt, result: str) -> dict:
    """packet_observations.attempts entry for a QUIC attempt (schema 0.8)."""
    return {"family": a.family, "dst": a.dst, "src_port": a.sport, "original_dcid": a.original_dcid.hex(),
            "first_initial_ns": a.first_initial_ns, "initial_retransmits": a.initial_retransmits,
            "result": result}


def attempt_detail(a: QuicAttempt, result: str, t0: int | None) -> dict:
    """The quic block's per-attempt detail; times in ms after the run's first client Initial."""
    ch, sh = a.client_hello, a.server_hello
    return {
        **attempt_summary(a, result),
        "version": VERSION_NAMES.get(a.version, f"0x{a.version:08x}" if a.version is not None else None),
        "server_scids": [s.hex() for s in a.server_scids],
        "client_datagrams": a.client_datagrams, "server_datagrams": a.server_datagrams,
        "client_initial_datagrams_ms": [_ns_ms(t, t0) for t in a.client_initial_datagrams_ns],
        "initial_retransmission_ms": [_ns_ms(t, t0) for t in a.retransmission_times_ns],
        "first_server_packet_ms": _ns_ms(a.first_server_ns, t0),
        "first_server_initial_ms": _ns_ms(a.first_server_initial_ns, t0),
        "first_server_handshake_ms": _ns_ms(a.first_server_handshake_ns, t0),
        "first_client_handshake_ms": _ns_ms(a.first_client_handshake_ns, t0),
        "first_client_1rtt_ms": _ns_ms(a.first_client_1rtt_ns, t0),
        "first_server_1rtt_ms": _ns_ms(a.first_server_1rtt_ns, t0),
        "last_client_packet_ms": _ns_ms(a.last_client_ns, t0),
        "client_initials": [{**e, "ms": _ns_ms(e["ts_ns"], t0)} for e in a.client_initials],
        "server_initials": [{**e, "ms": _ns_ms(e["ts_ns"], t0)} for e in a.server_initials],
        "client_hello": None if ch is None else {k: ch.get(k) for k in (
            "bytes", "server_name", "alpn", "offered_versions", "key_share_groups", "pre_shared_key",
            "early_data", "psk_key_exchange_modes", "quic_transport_parameters", "extensions")},
        "server_hello": sh,
        "connection_close": a.connection_close,
        "zero_rtt_packets": a.zero_rtt_packets, "retry_packets": a.retry_packets,
        "version_negotiation_packets": a.version_negotiation_packets,
        "decrypt_errors": a.decrypt_errors,
    }


def resumption_checks(m: QuicRunMetrics, seen_dcids: set[str] | None = None) -> dict:
    """Per-run evidence that nothing carried over (all packet-level). Each value is a wrapped boolean:
    True = the check holds; not_observed when the evidence is missing (e.g. no decryptable Initial)."""
    atts = m.qt.attempts

    def check(values: list[bool | None], what: str) -> dict:
        if not values or any(v is None for v in values):
            return _wrapped(None, "not_observed", f"{what}: not every attempt had a decrypted hello")
        return _wrapped(all(values))
    hellos = [a.client_hello for a in atts]
    server = [a.server_hello for a in atts if a.server_hello is not None]
    out = {
        "no_client_0rtt_packets": _wrapped(m.qt.zero_rtt_packets == 0),
        "client_hello_without_pre_shared_key": check(
            [None if h is None else not h["pre_shared_key"] for h in hellos], "ClientHello"),
        "client_hello_without_early_data": check(
            [None if h is None else not h["early_data"] for h in hellos], "ClientHello"),
        "server_hello_without_pre_shared_key": (_wrapped(all(not s["pre_shared_key"] for s in server)) if server
                                                else _wrapped(None, "not_observed", "no ServerHello in the capture")),
    }
    if seen_dcids is not None:
        dcids = [a.original_dcid.hex() for a in atts]
        out["original_dcids_new_in_session"] = (_wrapped(not any(d in seen_dcids for d in dcids)) if dcids
                                                else _wrapped(None, "not_observed", "no client Initial"))
    return out


def record_fields(m: QuicRunMetrics) -> tuple[dict, dict]:
    """(packet_observations, metrics) for a schema 0.8 record."""
    review = "; ".join(m.notes) if m.notes else None
    if m.ambiguous:
        pending = _wrapped(None, "not_yet_computed", review)
        winning = setup = pending
    else:
        none_why = ("no attempt carried client 1-RTT packets" if m.qt.attempts else "no client Initial in capture")
        winning = _wrapped(m.winning_family, note="QUIC rule: the family of the attempt carrying client 1-RTT "
                                                  "packets (schema 0.8)") if m.winner else _wrapped(
            None, "not_observed", none_why)
        setup = (_wrapped(m.quic_setup_time_ms) if m.quic_setup_time_ms is not None
                 else _wrapped(None, "not_observed", none_why))
    attempts = [attempt_summary(a, r) for a, r in m.results]
    obs = {
        "winning_family": winning,
        "attempts": _wrapped(attempts) if attempts else _wrapped(None, "not_observed", "no client Initial in capture"),
        "failed_or_abandoned_attempts": (_wrapped(None, "not_yet_computed", review) if m.ambiguous
                                         else _wrapped(m.failed_or_abandoned)),
    }
    if m.quic_inter_family_attempt_delay_ms is not None:
        inter = _wrapped(m.quic_inter_family_attempt_delay_ms)
    else:
        inter = _wrapped(None, "not_observed", f"only one family sent an Initial ({', '.join(m.families_tried) or 'none'})")
    metrics = {
        "dns_time_ms": (_wrapped(m.dns_time_ms, note=m.dns_note) if m.dns_time_ms is not None
                        else _wrapped(None, "not_observed", "; ".join(
                            x for x in ("no complete DNS exchange before the first Initial", m.dns_note) if x))),
        "tcp_setup_time_ms": _wrapped(None, "not_applicable", NOT_APPLICABLE_TCP),
        "inter_family_attempt_delay_ms": _wrapped(None, "not_applicable", NOT_APPLICABLE_TCP),
        "scenario_penalty_ms": _wrapped(None, "not_applicable", "per-scenario aggregate; see scenario summary"),
        QUIC_SETUP: setup,
        QUIC_INTER: inter,
    }
    return obs, metrics


def quic_block(m: QuicRunMetrics, seen_dcids: set[str] | None = None, context: dict | None = None) -> dict:
    """The record's quic block: packet-level detail plus the run's server and client QUIC settings."""
    t0 = m.first_initial_ns
    versions = sorted({a.version for a in m.qt.attempts if a.version is not None})
    return {
        "port": QUIC_PORT,
        "evidence": EVIDENCE,
        "hidden_by_protection": HIDDEN,
        "version": (_wrapped(", ".join(VERSION_NAMES.get(v, f"0x{v:08x}") for v in versions)) if versions
                    else _wrapped(None, "not_observed", "no client Initial")),
        "attempts_detail": _wrapped([attempt_detail(a, r, t0) for a, r in m.results]) if m.results
        else _wrapped(None, "not_observed", "no client Initial"),
        "retry_packets": m.qt.retry_packets,
        "version_negotiation_packets": m.qt.version_negotiation_packets,
        "zero_rtt_packets": m.qt.zero_rtt_packets,
        "resumption_checks": resumption_checks(m, seen_dcids),
        "datagram_anomalies": m.qt.anomalies,
        "notes": m.notes,
        **(context or {}),
    }


def cross_check(outcome: dict, client_report: dict | None, m: QuicRunMetrics) -> dict:
    """Client log against the capture. The HTTP status is encrypted, so the pcap side of success is: an
    attempt carried client 1-RTT packets and the server sent 1-RTT packets after the client's first one."""
    conflicts = []

    def conflict(fld, log_value, pcap_value, note):
        conflicts.append({"field": fld, "log_value": log_value, "pcap_value": pcap_value, "note": note})
    pcap_success = m.winner is not None and m.winner.server_1rtt_after_client_1rtt
    what = ("QUIC attempt with client 1-RTT packets followed by server 1-RTT packets (the HTTP status itself "
            "is encrypted)")
    if m.ambiguous:
        conflict("winner", None, None, "capture is ambiguous (more than one attempt carried client 1-RTT packets)")
    elif outcome.get("success") and not pcap_success:
        conflict("success", True, False, f"client reports success but the capture has no {what}")
    elif outcome.get("success") is False and pcap_success:
        conflict("success", False, True, f"client reports failure but the capture shows a {what}")
    remote_ip = (client_report or {}).get("remote_ip")
    if remote_ip and m.winner is not None and not same_address(remote_ip, m.winner.dst):
        conflict("remote_ip", remote_ip, m.winner.dst,
                 "client's connected address differs from the winning QUIC attempt's destination")
    elif not remote_ip and outcome.get("success") and client_report is not None:
        conflict("remote_ip", None, m.winner.dst if m.winner else None,
                 "client reported success without a connected address; winning family unchecked")
    if m.unexpected_traffic:
        conflict("unexpected_traffic", None, m.unexpected_traffic,
                 "traffic other than DNS and QUIC to the lab server addresses, or a Retry, Version Negotiation "
                 "or 0-RTT packet")
    return {"status": "conflict" if conflicts else "agree", "conflicts": conflicts}
