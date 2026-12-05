"""Metrics from a reconstructed packet timeline, exactly as fixed in CLAUDE.md.

Fixed definitions (do not redefine):
- TCP setup time = first SYN of the run to the ACK completing the winning handshake.
  DNS time is separate.
- Inter-family attempt delay = second family's first SYN minus first family's first SYN;
  "not observed" if only one family is tried.
- Scenario penalty = client's median setup time in a scenario minus its own median in C0.

Project addition (see oracle_baseline): oracle setup = the winning family's pre-run measured RTT;
cost of racing = TCP setup time minus that. It reads existing records and changes no fixed metric.

Project addition for HTTPS runs (compute(..., tls=True); docs/run_record_schema.md, schema 0.6):
- Time to secure connection = the run's first SYN (the same start as TCP setup time) to the first
  byte of the first TLS record of outer type application_data (23) that the client sends on the
  winning connection after the server's ServerHello. Packet-level: record headers are plaintext.
  Computed only when the ServerHello selects TLS 1.3 and the client sent no encrypted record before
  it (no early data). That this record is the client's Finished is an interpretation (encrypted).
  TCP setup time is unchanged: it still ends at the ACK completing the winning TCP handshake.

Project rules used here (documented in docs/run_record_schema.md):
- Winning attempt: the completed handshake on which the client sent data. If several
  connections carried data the run is ambiguous and nothing is picked.
- Attempt results: won; failed (server answered with RST); abandoned (any other
  attempt when a winner exists); no_reply (no SYN-ACK and no winner at all).
- Only TCP attempts to the target port (80, or 443 for HTTPS runs) count as attempts. Any TCP
  attempt to another port, and any UDP traffic on 443 (QUIC), is "unexpected traffic".
- DNS time: first DNS query to the last DNS answer, among queries for the target name
  (www.hl.test) sent before the first SYN. Queries for other names are listed in notes.

Values are milliseconds rounded to the microsecond (pcap resolution).
Runner/client logs are never overwritten by packet data: disagreements are reported
by cross_check() and left for a person to resolve.
"""

from __future__ import annotations

import ipaddress
import math
import random
import statistics
from dataclasses import dataclass, field

from analysis.parse_pcap import Attempt, Timeline
from analysis.tls_records import TLS13, TlsConnection, analyse_connection

TARGET_PORT = 80
TLS_PORT = 443
TARGET_NAME = "www.hl.test"
WATCHED_PORTS = (443,)  # QUIC (UDP) and HTTPS upgrade (TCP): must never appear in a run


def _name(qname: str) -> str:
    return qname.rstrip(".").lower()


def same_address(a: str | None, b: str | None) -> bool:
    """Compare addresses canonically ('[2001:DB8::2]' == '2001:db8::2')."""
    if a is None or b is None:
        return False

    def canon(x: str) -> str:
        x = x.strip()
        if x.startswith("[") and x.endswith("]"):
            x = x[1:-1]
        try:
            return str(ipaddress.ip_address(x))
        except ValueError:
            return x
    return canon(a) == canon(b)


def _ms(ns: int) -> float:
    return round(ns / 1_000_000, 3)


def _wrapped(value=None, status="computed", note=None) -> dict:
    out = {"value": value, "status": status}
    if note:
        out["note"] = note
    return out


@dataclass
class RunMetrics:
    winner: Attempt | None
    results: list[tuple[Attempt, str]]
    first_syn_ns: int | None
    tcp_setup_time_ms: float | None
    inter_family_attempt_delay_ms: float | None
    dns_time_ms: float | None
    families_tried: list[str]
    notes: list[str] = field(default_factory=list)
    ambiguous: bool = False
    unexpected_traffic: list[str] = field(default_factory=list)
    dns_note: str | None = None
    # HTTPS runs only (compute(..., tls=True)); all None/empty for plain HTTP
    tls_mode: bool = False
    tls: TlsConnection | None = None                   # the winning connection's TLS records
    tls_connections: list[TlsConnection] = field(default_factory=list)   # every attempt that carried bytes
    time_to_secure_connection_ms: float | None = None
    tls_note: str | None = None

    @property
    def winning_family(self) -> str | None:
        return self.winner.family if self.winner else None

    @property
    def failed_or_abandoned(self) -> int:
        return sum(1 for _, r in self.results if r != "won")


def classify(attempts: list[Attempt], secured=None
             ) -> tuple[Attempt | None, list[tuple[Attempt, str]], list[str], bool]:
    """Return (winner, [(attempt, result)], notes, ambiguous).

    secured (HTTPS runs only): attempt -> bool, whether the client sent encrypted records after the
    ServerHello on it. Used only when several connections carried client data (each with a
    ClientHello, say): if exactly one of them was secured, it is the winner. Plain HTTP never passes it.
    """
    notes: list[str] = []
    used = [a for a in attempts if a.handshake_completed and a.client_data_bytes > 0]
    completed = [a for a in attempts if a.handshake_completed]
    ambiguous = False
    narrowed = [a for a in used if secured(a)] if secured is not None and len(used) > 1 else []
    if len(used) == 1:
        winner = used[0]
    elif len(narrowed) == 1:
        winner = narrowed[0]
        notes.append(f"{len(used)} connections carried client data (TLS); the winner is the only one on which "
                     "the client sent encrypted records after the ServerHello")
    elif len(used) > 1:
        winner, ambiguous = None, True
        notes.append(f"ambiguous: {len(used)} connections carried client data; "
                     "capture probably spans more than one run (pass a time window)")
    elif completed:
        winner = completed[0]
        notes.append("no connection carried client data; winner is the first completed handshake")
    else:
        winner = None

    results = []
    for a in attempts:
        if a is winner:
            r = "won"
        elif a.server_rst_ns is not None and not a.handshake_completed:
            r = "failed"
        elif winner is not None or ambiguous or a.handshake_completed:
            r = "abandoned"
        else:
            r = "no_reply"
        results.append((a, r))
    return winner, results, notes, ambiguous


def unexpected_traffic(tl: Timeline, target_port: int = TARGET_PORT) -> list[str]:
    out = []
    for a in tl.attempts:
        if a.dport != target_port:
            out.append(f"TCP attempt to {a.dst} port {a.dport} (not the target port {target_port})")
    for p in tl.other_udp:
        if p.sport in WATCHED_PORTS or p.dport in WATCHED_PORTS:
            out.append(f"UDP {p.src}:{p.sport} -> {p.dst}:{p.dport} (QUIC port)")
    return out


def compute(tl: Timeline, target_port: int = TARGET_PORT, target_name: str | None = TARGET_NAME,
            tls: bool = False) -> RunMetrics:
    """tls=True: an HTTPS run (pass target_port=TLS_PORT). The TLS records of every attempt are read
    and time to secure connection is computed; every fixed metric is computed exactly as for HTTP."""
    attempts = [a for a in tl.attempts if a.dport == target_port]
    conns = {id(a): analyse_connection(a) for a in attempts} if tls else {}
    secured = (lambda a: conns[id(a)] is not None and conns[id(a)].handshake_seen) if tls else None
    winner, results, notes, ambiguous = classify(attempts, secured)
    first_syn = min((a.first_syn_ns for a in attempts), default=None)
    unexpected = unexpected_traffic(tl, target_port)

    setup = None
    if winner is not None and first_syn is not None:
        setup = _ms(winner.handshake_ack_ns - first_syn)

    first_by_family: dict[str, int] = {}
    for a in attempts:
        first_by_family.setdefault(a.family, a.first_syn_ns)  # attempts are sorted by first SYN
    families = sorted(first_by_family, key=first_by_family.get)
    inter = None
    if len(families) >= 2:
        inter = _ms(first_by_family[families[1]] - first_by_family[families[0]])

    dns_time = None
    before = [d for d in tl.dns if first_syn is None or d.query_ns <= first_syn]
    queries = [d for d in before if target_name is None or _name(d.qname) == _name(target_name)]
    others = sorted({_name(d.qname) for d in before if d not in queries})
    dns_note = None
    if others:
        n_other = sum(1 for d in before if d not in queries)
        dns_note = (f"only {target_name} queries counted; {n_other} queries for other names "
                    f"before the first SYN not counted: {', '.join(others)}")
    if queries:
        answered = [d.response_ns for d in queries if d.response_ns is not None]
        if len(answered) == len(queries):
            dns_time = _ms(max(answered) - min(d.query_ns for d in queries))
        else:
            notes.append("a DNS query before the first SYN got no answer; DNS time not computed")

    m = RunMetrics(winner=winner, results=results, first_syn_ns=first_syn,
                   tcp_setup_time_ms=setup, inter_family_attempt_delay_ms=inter,
                   dns_time_ms=dns_time, families_tried=families, notes=notes,
                   ambiguous=ambiguous, unexpected_traffic=unexpected, dns_note=dns_note)
    if tls:
        m.tls_mode = True
        m.tls_connections = [c for c in conns.values() if c is not None]
        m.tls = conns.get(id(winner)) if winner is not None else None
        m.time_to_secure_connection_ms, m.tls_note = _secure_time(m)
    return m


def _secure_time(m: RunMetrics) -> tuple[float | None, str | None]:
    """Time to secure connection (ms) for the winning connection, or (None, why not)."""
    if m.winner is None or m.first_syn_ns is None:
        return None, "no winning connection"
    c = m.tls
    if c is None:
        return None, "the client sent no bytes on the winning connection"
    if c.server_hello is None:
        return None, "no ServerHello on the winning connection" + (f" ({'; '.join(c.problems)})" if c.problems else "")
    if c.version != TLS13:
        return None, f"the ServerHello selected {c.version}, not TLS 1.3: the definition does not apply"
    if c.early_data:
        return None, "the client sent an encrypted record before the ServerHello ended (early data?): not computed"
    if c.first_client_encrypted_ns is None:
        return None, "the client sent no encrypted record after the ServerHello"
    note = "after a HelloRetryRequest (one extra round trip)" if c.hello_retry_request else None
    return _ms(c.first_client_encrypted_ns - m.first_syn_ns), note


TLS_EVIDENCE = ("packet-level (pcap): TCP payload reassembled per direction; TLS record headers (outer content "
                "type, length) and the plaintext ClientHello and ServerHello. Which encrypted record is which "
                "message (for example that the client's first encrypted record is its Finished) is interpretation.")
TLS_HIDDEN = ("TLS 1.3 encrypts everything after the ServerHello: EncryptedExtensions (so the ALPN result), the "
              "server's Certificate, CertificateVerify and Finished, the client's Finished, the HTTP request and "
              "response (so the HTTP status), post-handshake messages and alerts. Their real record types are "
              "hidden too (all are outer type application_data). The capture cannot confirm the HTTP status.")


def tls_fields(m: RunMetrics) -> tuple[dict, dict]:
    """(time_to_secure_connection_ms field, packet-level part of the record's tls block) for an HTTPS run."""
    if m.ambiguous:
        pending = _wrapped(None, "not_yet_computed", "; ".join(m.notes))
        ttsc = pending
    elif m.time_to_secure_connection_ms is not None:
        ttsc = _wrapped(m.time_to_secure_connection_ms, note=m.tls_note)
    else:
        ttsc = _wrapped(None, "not_observed", m.tls_note)
    c = m.tls
    none = _wrapped(None, "not_observed", m.tls_note or "no TLS on the winning connection")

    def of(value):
        return none if c is None or value is None else _wrapped(value)
    sh = (c.server_hello or {}) if c else {}
    ch = (c.client_hello_info or {}) if c else {}
    conn = None
    if c is not None:
        conn = {"client_hello_ns": c.client_hello_ns, "server_hello_ns": c.server_hello_ns,
                "server_flight_last_byte_ns": c.server_flight_last_byte_ns,
                "client_first_encrypted_record_ns": c.first_client_encrypted_ns,
                "client_records": [[r.type_name, r.length, r.start_ns] for r in c.client_records],
                "server_records": [[r.type_name, r.length, r.start_ns] for r in c.server_records],
                "offered_key_share_groups": ch.get("key_share_groups"),
                "server_name": ch.get("server_name"),
                "plaintext_alerts": [list(x) for x in c.plaintext_alerts],
                "early_data": c.early_data, "problems": c.problems}
    block = {
        "version": of(sh.get("version")),
        "cipher_suite": of(sh.get("cipher_suite")),
        "key_exchange_group": of(sh.get("key_exchange_group")),
        "hello_retry_request": none if c is None or c.server_hello is None else _wrapped(c.hello_retry_request),
        "client_hello_bytes": of(c.client_hello_bytes if c else None),
        "client_hello_segments": of(c.client_hello_segments if c else None),
        "connections_with_client_hello": _wrapped(sum(1 for x in m.tls_connections if x.client_hellos)),
        "winning_connection": none if conn is None else _wrapped(conn),
        "evidence": TLS_EVIDENCE,
        "hidden_by_encryption": TLS_HIDDEN,
    }
    return ttsc, block


def record_fields(m: RunMetrics, tl: Timeline) -> tuple[dict, dict]:
    """Return (packet_observations, metrics) blocks for a run record."""
    review = "; ".join(m.notes) if m.notes else None
    if m.ambiguous:
        pending = _wrapped(None, "not_yet_computed", review)
        winning = setup = pending
    else:
        winning = (_wrapped(m.winning_family) if m.winner
                   else _wrapped(None, "not_observed", "no completed handshake in capture"))
        setup = (_wrapped(m.tcp_setup_time_ms) if m.tcp_setup_time_ms is not None
                 else _wrapped(None, "not_observed", "no completed handshake in capture"))

    attempts = [{"family": a.family, "dst": a.dst, "src_port": a.sport,
                 "first_syn_ns": a.first_syn_ns, "syn_retransmits": a.syn_retransmits,
                 "result": r} for a, r in m.results]
    obs = {
        "winning_family": winning,
        "attempts": _wrapped(attempts) if attempts else _wrapped(None, "not_observed", "no SYN in capture"),
        "failed_or_abandoned_attempts": (_wrapped(None, "not_yet_computed", review) if m.ambiguous
                                         else _wrapped(m.failed_or_abandoned)),
    }
    if m.inter_family_attempt_delay_ms is not None:
        inter = _wrapped(m.inter_family_attempt_delay_ms)
    else:
        tried = ", ".join(m.families_tried) or "none"
        inter = _wrapped(None, "not_observed", f"only one family tried ({tried})")
    metrics = {
        "dns_time_ms": (_wrapped(m.dns_time_ms, note=m.dns_note) if m.dns_time_ms is not None
                        else _wrapped(None, "not_observed", "; ".join(
                            x for x in ("no complete DNS exchange before the first SYN", m.dns_note) if x))),
        "tcp_setup_time_ms": setup,
        "inter_family_attempt_delay_ms": inter,
        "scenario_penalty_ms": _wrapped(None, "not_applicable",
                                        "per-scenario aggregate; see scenario summary"),
    }
    return obs, metrics


def scenario_penalty(setup_times_ms: list[float], c0_setup_times_ms: list[float]) -> float | None:
    """Median setup time in a scenario minus the same client's median in C0 (None if either is empty)."""
    if not setup_times_ms or not c0_setup_times_ms:
        return None
    return round(statistics.median(setup_times_ms) - statistics.median(c0_setup_times_ms), 3)


ORACLE_EVIDENCE = ("derived: packet-level TCP setup time (pcap) minus the winning family's RTT measured by "
                   "the lab verify step before the run (ping median)")


def oracle_baseline(winning_family: str | None, tcp_setup_time_ms: float | None,
                    measured_rtt_ms: dict | None, families_tried: list[str] | None = None,
                    dns_delay_ms: dict | None = None) -> dict:
    """Oracle baseline for one run (project metric, added alongside the fixed ones, not replacing them).

    oracle_setup_ms   = the measured RTT of the family that won this run
                        (the record's scenario.measured_rtt_ms[winning_family]; never a modelled constant)
    cost_of_racing_ms = tcp_setup_time_ms - oracle_setup_ms

    measured_rtt_ms is the record block: {family: {"value", "status", ...}}. Both outputs use the
    record's {"value", "status", "note"} convention. Nothing is clamped: a negative cost (setup faster
    than the pre-run ping median) is reported as it is. Cases handled explicitly:
      - no winning family, or no setup time       -> not_observed
      - winning family's RTT not computed/missing -> not_available, with the RTT's own status
      - only one family tried                     -> computed, single_family=True, with a note:
                                                     no race took place, the value is handshake
                                                     time against ping RTT only
      - a configured DNS answer delay             -> computed, with a note: TCP setup excludes DNS,
                                                     so that delay is not in cost_of_racing_ms
    """
    tried = list(families_tried or [])
    single = len(set(tried)) == 1 if tried else None
    notes = []
    if single:
        notes.append(f"only {tried[0]} was tried: no race took place, so this is the handshake time "
                     "minus the pre-run ping RTT, not a cost of racing")
    delayed = {t: v for t, v in (dns_delay_ms or {}).items() if v}
    if delayed:
        what = ", ".join(f"{t} {v} ms" for t, v in sorted(delayed.items()))
        notes.append(f"DNS answer delay configured ({what}); TCP setup excludes DNS, so that delay is not "
                     "in cost_of_racing_ms and shows in dns_time_ms instead")

    def out(oracle, cost):
        return {"oracle_setup_ms": oracle, "cost_of_racing_ms": cost, "single_family": single,
                "evidence": ORACLE_EVIDENCE}

    if winning_family is None:
        nw = _wrapped(None, "not_observed", "no winning family in this run")
        return out(nw, nw)
    rtt = (measured_rtt_ms or {}).get(winning_family)
    if not rtt or rtt.get("status") != "computed" or rtt.get("value") is None:
        status = rtt.get("status", "missing") if rtt else "missing"
        na = _wrapped(None, "not_available",
                      f"measured RTT for the winning family {winning_family} is {status}")
        return out(na, na)
    oracle = _wrapped(round(float(rtt["value"]), 3), note="; ".join(notes) or None)
    if tcp_setup_time_ms is None:
        return out(oracle, _wrapped(None, "not_observed", "no TCP setup time in this run"))
    cost = _wrapped(round(tcp_setup_time_ms - float(rtt["value"]), 3), note="; ".join(notes) or None)
    return out(oracle, cost)


# --- bootstrap CI on the median and the adaptive stopping rule -----------------------------

BOOT_LEVEL = 0.95
BOOT_RESAMPLES = 10_000
BOOT_SEED = 0          # fixed, so a CI can be recomputed exactly from the same values
BOOT_METHOD = "percentile bootstrap of the median"


def bootstrap_median_ci(values: list[float], level: float = BOOT_LEVEL, resamples: int = BOOT_RESAMPLES,
                        seed: int = BOOT_SEED) -> dict | None:
    """Percentile bootstrap confidence interval for the median. None with fewer than 2 values.

    Resamples the values with replacement `resamples` times (seeded, so it is reproducible), takes
    each resample's median, and returns the (1-level)/2 and (1+level)/2 percentiles of those medians.
    With few values (about 10 or fewer) a percentile bootstrap tends to give intervals that are too
    narrow, and the interval can only take values near the observed order statistics; read it as a
    description of spread, not an exact coverage guarantee. It is not a significance test.
    """
    v = [float(x) for x in values if x is not None]
    if len(v) < 2:
        return None
    rng = random.Random(seed)
    n = len(v)
    meds = sorted(statistics.median(rng.choices(v, k=n)) for _ in range(resamples))
    lo_i = int((1 - level) / 2 * resamples)
    hi_i = min(resamples - 1, int((1 + level) / 2 * resamples) - 1)
    lo, hi = meds[lo_i], meds[hi_i]
    return {"lo": round(lo, 3), "hi": round(hi, 3), "width": round(hi - lo, 3), "level": level, "n": n,
            "resamples": resamples, "seed": seed, "method": BOOT_METHOD}


STOP_CI = "ci_width_reached"
STOP_MAX = "max_reps_reached"

# How the stopping rule treats a run with no TCP setup time (no winning handshake, e.g. the client
# hit its own time limit). EXCLUDED is the original 0.3/0.4 rule and is kept so that those sessions
# replay exactly; it drops the slowest runs, so it biases the median low and can stop early.
# RANKED (0.5 sessions) keeps every run: a run without a setup time is ranked above every observed
# one (it took longer than the client allowed), so the median and its CI cover all runs.
# Wherever a no-winner (failure) count or rate is reported. The rate depends on each client's own
# time limit (curl --max-time, Playwright's navigation timeout), which the runner sets differently.
FAILURE_RATE_CAVEAT = ("no-winner runs end at the client's own time limit, which differs between clients "
                       "(curl --max-time 10 s, Chromium: Playwright navigation timeout 15 s); the no-winner "
                       "rate is therefore not comparable between clients and says nothing about Happy Eyeballs")
FAILED_EXCLUDED = "excluded"
FAILED_RANKED = "ranked_highest"
FAILED_MODES = (FAILED_EXCLUDED, FAILED_RANKED)


def _finite(x: float) -> float | None:
    return None if math.isinf(x) else round(x, 3)


def bootstrap_median_ci_ranked(values: list[float | None], level: float = BOOT_LEVEL,
                               resamples: int = BOOT_RESAMPLES, seed: int = BOOT_SEED) -> dict | None:
    """bootstrap_median_ci over every run, a run without a value (None) ranked above all values.

    The same seeded resampling as bootstrap_median_ci, so with no None the numbers are identical.
    An end of the interval that falls on an unranked run has no value: it is null, the width is
    null and "unbounded" is true, so the interval can never count as narrow enough.
    None with fewer than 2 runs.
    """
    v = [math.inf if x is None else float(x) for x in values]
    if len(v) < 2:
        return None
    rng = random.Random(seed)
    n = len(v)
    meds = sorted(statistics.median(rng.choices(v, k=n)) for _ in range(resamples))
    lo_i = int((1 - level) / 2 * resamples)
    hi_i = min(resamples - 1, int((1 + level) / 2 * resamples) - 1)
    lo, hi = meds[lo_i], meds[hi_i]
    bounded = not (math.isinf(lo) or math.isinf(hi))
    return {"lo": _finite(lo), "hi": _finite(hi), "width": round(hi - lo, 3) if bounded else None,
            "level": level, "n": n, "resamples": resamples, "seed": seed, "method": BOOT_METHOD,
            "unbounded": not bounded, "n_without_value": sum(1 for x in values if x is None)}


WILSON_Z = 1.959963984540054   # two-sided 95%
WIN_FAMILY = "v6"              # the win fraction is the share of runs IPv6 won (no winner counts as not won)


def wilson_ci(k: int, n: int, z: float = WILSON_Z) -> dict | None:
    """95% Wilson score interval for k successes in n trials (None for n = 0).

    Used for the fraction of runs a family won. Unlike the normal approximation it stays inside
    [0, 1] and is not zero-width at k = 0 or k = n. A description of precision, not a test.
    """
    if n <= 0:
        return None
    p = k / n
    den = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / den
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    lo, hi = max(0.0, centre - half), min(1.0, centre + half)
    return {"lo": round(lo, 4), "hi": round(hi, 4), "width": round(hi - lo, 4), "level": 0.95, "n": n,
            "method": "Wilson score interval"}


def win_state(winners: list[str | None], family: str = WIN_FAMILY) -> dict:
    """Runs won by one family so far, with the Wilson interval on the fraction.

    Every run is in the denominator. outcomes splits all n runs three ways (IPv6 won, IPv4 won,
    no winner), each with its own Wilson interval; a run with no winner is never dropped."""
    n, k = len(winners), sum(1 for w in winners if w == family)
    counts = {"v6": sum(1 for w in winners if w == "v6"), "v4": sum(1 for w in winners if w == "v4"),
              "none": sum(1 for w in winners if w is None)}
    return {"family": family, "wins": k, "n": n, "fraction": round(k / n, 4) if n else None, "ci": wilson_ci(k, n),
            "outcomes": {o: {"n": c, "ci": wilson_ci(c, n)} for o, c in counts.items()}}


def adaptive_decision(setup_times_ms: list[float | None], min_reps: int, max_reps: int, ci_width_ms: float,
                      resamples: int = BOOT_RESAMPLES, seed: int = BOOT_SEED,
                      winners: list[str | None] | None = None, win_ci_width: float | None = None,
                      failed_runs: str = FAILED_EXCLUDED) -> dict:
    """Stopping rule after the runs so far (one entry per run; None where no TCP setup time was observed).

    - fewer than min_reps runs: continue
    - CI on the median of the observed setup times no wider than ci_width_ms, and, if win_ci_width
      is given, the Wilson CI on the fraction of runs IPv6 won no wider than win_ci_width:
      stop (ci_width_reached)
    - otherwise, max_reps runs reached: stop (max_reps_reached)
    - otherwise: continue
    The rule looks only at interval widths and the run count, never at the median's value or the
    fraction itself, so it cannot stop on a convenient result. Runs without a setup time count
    towards max_reps but not towards the median CI. With winners (the winning family per run) the
    state also carries the win fraction, whether or not win_ci_width is used to decide; without
    winners and win_ci_width the rule and its output are exactly what they were before.

    failed_runs says how runs without a setup time enter the median (FAILED_EXCLUDED: dropped, the
    original rule; FAILED_RANKED: kept and ranked above every observed value, so a median CI that
    reaches them is unbounded and the rule does not stop on it).
    """
    if failed_runs not in FAILED_MODES:
        raise ValueError(f"failed_runs must be one of {FAILED_MODES}, got {failed_runs!r}")
    if not (1 <= min_reps <= max_reps):
        raise ValueError(f"need 1 <= min_reps <= max_reps, got {min_reps}, {max_reps}")
    if not ci_width_ms > 0:
        raise ValueError(f"ci_width_ms must be positive, got {ci_width_ms}")
    if win_ci_width is not None:
        if not 0 < win_ci_width < 1:
            raise ValueError(f"win_ci_width must be between 0 and 1, got {win_ci_width}")
        if winners is None:
            raise ValueError("win_ci_width needs the winning family of every run")
    if winners is not None and len(winners) != len(setup_times_ms):
        raise ValueError("winners and setup times must have one entry per run")
    n_runs = len(setup_times_ms)
    values = [x for x in setup_times_ms if x is not None]
    if failed_runs == FAILED_RANKED:
        ci = bootstrap_median_ci_ranked(setup_times_ms, resamples=resamples, seed=seed)
        ranked = [math.inf if x is None else x for x in setup_times_ms]
        median = _finite(statistics.median(ranked)) if ranked else None
    else:
        ci = bootstrap_median_ci(values, resamples=resamples, seed=seed)
        median = round(statistics.median(values), 3) if values else None
    win = win_state(winners) if winners is not None else None
    median_ok = ci is not None and ci["width"] is not None and ci["width"] <= ci_width_ms
    win_ok = win_ci_width is None or (win["ci"] is not None and win["ci"]["width"] <= win_ci_width)
    if n_runs < min_reps:
        decision, reason = "continue", None
    elif median_ok and win_ok:
        decision, reason = "stop", STOP_CI
    elif n_runs >= max_reps:
        decision, reason = "stop", STOP_MAX
    else:
        decision, reason = "continue", None
    out = {"n_runs": n_runs, "n_values": len(values), "median_ms": median,
           "ci": ci, "decision": decision, "reason": reason}
    if failed_runs == FAILED_RANKED:
        out["failed_runs"] = FAILED_RANKED   # median_ms null: half or more of the runs had no setup time
    if win is not None:
        out["win"] = win
    return out


def cross_check(outcome: dict, client_report: dict | None, m: RunMetrics) -> dict:
    """Compare what the client/runner logs say with the capture. Never picks a side.

    outcome: the record's outcome block (success, http_status).
    client_report: optional extra values the client printed, e.g. {"remote_ip": "192.0.2.2"}.
    Returns {"status": "agree" | "conflict", "conflicts": [...]}.
    """
    conflicts = []

    def conflict(fld, log_value, pcap_value, note):
        conflicts.append({"field": fld, "log_value": log_value, "pcap_value": pcap_value, "note": note})

    if m.tls_mode:
        # The HTTP status is encrypted: the capture can show only that the TLS handshake finished and
        # that the server sent encrypted data after the client's second encrypted record (its request).
        pcap_success = m.winner is not None and m.tls is not None and m.tls.server_answered_after_request
        what = ("completed TLS connection on which the server sent encrypted data after the client's "
                "request (the HTTP status itself is encrypted)")
        no_note = f"client reports success but the capture has no {what}"
        yes_note = f"client reports failure but the capture shows a {what}"
    else:
        pcap_success = m.winner is not None and m.winner.http_status is not None
        no_note = ("client reports success but the capture has no "
                   "completed connection with an HTTP response")
        yes_note = "client reports failure but the capture shows an HTTP response"
    if m.ambiguous:
        conflict("winner", None, None, "capture is ambiguous (more than one connection carried data)")
    elif outcome.get("success") and not pcap_success:
        conflict("success", True, False, no_note)
    elif outcome.get("success") is False and pcap_success:
        conflict("success", False, True, yes_note)

    pcap_status = m.winner.http_status if m.winner and not m.tls_mode else None
    log_status = outcome.get("http_status")
    if log_status is not None and pcap_status is not None and log_status != pcap_status:
        conflict("http_status", log_status, pcap_status, "HTTP status differs")

    remote_ip = (client_report or {}).get("remote_ip")
    if remote_ip and m.winner is not None and not same_address(remote_ip, m.winner.dst):
        conflict("remote_ip", remote_ip, m.winner.dst,
                 "client's connected address differs from the winning handshake's destination")
    elif not remote_ip and outcome.get("success") and client_report is not None:
        conflict("remote_ip", None, m.winner.dst if m.winner else None,
                 "client reported success without a connected address; winning family unchecked")

    if m.unexpected_traffic:
        conflict("unexpected_traffic", None, m.unexpected_traffic,
                 "traffic other than DNS and TCP to the target port (QUIC/HTTPS upgrade not off, "
                 "or another connection)")

    return {"status": "conflict" if conflicts else "agree", "conflicts": conflicts}
