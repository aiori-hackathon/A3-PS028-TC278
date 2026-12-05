"""Pilot check for HTTPS (and HTTP) sessions: DNS query types and the client's TLS record sequence.

For each run of the given sessions, re-read the capture in the run's own window and print:

- DNS (Packet-level (pcap)): every query the client sent, by name and type, with the response code and
  answer count seen on the wire; then, per session, how hl_dns logged each (name, type) (Client log:
  the runner's DNS server log).
- TLS (HTTPS runs only, Packet-level (pcap)): the client's records on the winning connection in order,
  outer type and length, time from the first SYN. The ChangeCipherSpec (type 20, plaintext) is marked
  as skipped; the first application_data (23) record after the ServerHello is marked as the end of
  time to secure connection. That it is the client's Finished is an Interpretation (it is encrypted).
  The recomputed value is compared with the one stored in the record.

Usage (from the repo root, no sudo):
    .venv/bin/python src/analysis/https_pilot.py <session id> [<session id> ...] [--runs-only]
"""

from __future__ import annotations

import argparse
import collections
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from analysis.metrics import TLS_PORT, compute  # noqa: E402
from analysis.parse_pcap import parse  # noqa: E402
from analysis.tls_records import APPLICATION_DATA, CHANGE_CIPHER_SPEC, analyse_connection  # noqa: E402
from analysis.validate_record import record_scheme  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
RUNS = REPO / "data" / "generated" / "runs"
LAB = REPO / "data" / "generated" / "lab"
TARGET = "www.hl.test"


def session_records(session: str, runs: Path = RUNS) -> list[dict]:
    recs = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(runs.glob("*.json"))]
    return sorted((r for r in recs if r.get("environment", {}).get("session_id") == session),
                  key=lambda r: r["run_id"])


def _window(rec: dict) -> tuple[int, int]:
    ts = rec["timestamps"]
    return ts["client_start_epoch_ns"], ts["capture_end_epoch_ns"]


def dns_queries(tl) -> list[dict]:
    """Every DNS query in the window, in send order (packet-level)."""
    return [{"qname": d.qname, "qtype": d.qtype, "rcode": d.rcode, "answers": len(d.answers),
             "answered_ms": None if d.response_ns is None else round((d.response_ns - d.query_ns) / 1e6, 3)}
            for d in sorted(tl.dns, key=lambda d: d.query_ns)]


def dns_timing(tl, port: int, target: str = TARGET) -> dict:
    """Packet-level: queries for the target name in send order, with send and answer times from the first
    target query; whether any IPv4 SYN to the port appears; first SYN minus the first A answer (raw ns)."""
    name = target.rstrip(".") + "."
    ex = sorted((d for d in tl.dns if d.qname == name), key=lambda d: d.query_ns)
    syns = sorted((a for a in tl.attempts if a.dport == port), key=lambda a: a.first_syn_ns)
    out = {"order": [d.qtype for d in ex], "queries": [], "ipv4_syn": any(a.family == "v4" for a in syns),
           "first_syn_family": syns[0].family if syns else None, "first_syn_minus_a_answer_ms": None,
           "first_syn_minus_aaaa_answer_ms": None}
    if not ex:
        return out
    t0 = ex[0].query_ns
    ms = lambda ns: None if ns is None else round((ns - t0) / 1e6, 3)   # noqa: E731
    out["queries"] = [{"qtype": d.qtype, "sent_ms": ms(d.query_ns), "answer_ms": ms(d.response_ns),
                       "rcode": d.rcode, "answers": len(d.answers)} for d in ex]
    if syns:
        for qt, key in (("A", "first_syn_minus_a_answer_ms"), ("AAAA", "first_syn_minus_aaaa_answer_ms")):
            ans = [d.response_ns for d in ex if d.qtype == qt and d.response_ns is not None]
            if ans:
                out[key] = round((syns[0].first_syn_ns - min(ans)) / 1e6, 3)
    return out


def client_record_sequence(tc, first_syn_ns: int) -> list[dict]:
    """The client's records on one connection, each marked by its role in time to secure connection."""
    rows, ended = [], False
    for r in tc.client_records:
        if r.content_type == CHANGE_CIPHER_SPEC:
            role = "skipped: ChangeCipherSpec (type 20, plaintext), not counted"
        elif (r.content_type == APPLICATION_DATA and not ended and tc.server_hello_end_ns is not None
              and r.start_ns > tc.server_hello_end_ns):
            role = "END of time to secure connection (first type 23 after the ServerHello; Interpretation: Finished)"
            ended = True
        elif r.content_type == APPLICATION_DATA:
            role = "later encrypted record" if ended else "encrypted before the ServerHello ended (early data)"
        else:
            role = r.type_name
        rows.append({"type": r.content_type, "length": r.length,
                     "t_ms": round((r.start_ns - first_syn_ns) / 1e6, 3), "role": role})
    return rows


def run_report(rec: dict, repo: Path = REPO) -> dict:
    scheme = record_scheme(rec)
    tl = parse(repo / rec["evidence"]["pcap_path"], _window(rec))
    out = {"run_id": rec["run_id"], "client": rec["client"]["name"], "scheme": scheme, "dns": dns_queries(tl),
           "scenario": rec["scenario"]["id"],
           "dns_timing": dns_timing(tl, TLS_PORT if scheme == "https" else 80)}
    if scheme != "https":
        return out
    m = compute(tl, TLS_PORT, TARGET, tls=True)
    out["tls_version"] = m.tls.version if m.tls else None
    stored = rec["metrics"].get("time_to_secure_connection_ms", {}).get("value")
    out["ttsc_stored_ms"], out["ttsc_recomputed_ms"] = stored, m.time_to_secure_connection_ms
    if m.winner is not None and m.first_syn_ns is not None:
        tc = analyse_connection(m.winner)
        out["client_records"] = client_record_sequence(tc, m.first_syn_ns) if tc else []
        out["server_hello_end_ms"] = (round((tc.server_hello_end_ns - m.first_syn_ns) / 1e6, 3)
                                      if tc and tc.server_hello_end_ns else None)
    return out


def hl_dns_log(session: str, lab: Path = LAB) -> collections.Counter:
    """(qname, qtype, rcode, answer count) as hl_dns logged them for this session (runner log)."""
    c: collections.Counter = collections.Counter()
    path = lab / f"{session}_dns.log"
    if not path.is_file():
        return c
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue   # blank or non-JSON lines (e.g. a shutdown message)
        if isinstance(e, dict) and "qtype" in e:
            c[(e["qname"], e["qtype"], e["rcode"], len(e.get("answers", [])))] += 1
    return c


def print_session(session: str, runs_only: bool = False) -> list[dict]:
    recs = session_records(session)
    if not recs:
        print(f"== {session}: no records")
        return []
    reports = [run_report(r) for r in recs]
    head = reports[0]
    print(f"== session {session}: {head['client']} over {head['scheme']}, {len(reports)} run(s)")
    for rp in reports:
        print(f"  {rp['run_id']}")
        print("    DNS (Packet-level (pcap)): " + "; ".join(
            f"{q['qname']} {q['qtype']} -> {q['rcode'] or 'no response'}, {q['answers']} answer(s)"
            for q in rp["dns"]))
        if rp["scheme"] == "https":
            print(f"    TLS (Packet-level (pcap)): version {rp['tls_version']}, ServerHello ends at "
                  f"{rp.get('server_hello_end_ms')} ms after the first SYN")
            for row in rp.get("client_records", []):
                print(f"      client record type {row['type']:>2} len {row['length']:>5} at {row['t_ms']:>9.3f} ms  "
                      f"{row['role']}")
            same = rp["ttsc_stored_ms"] == rp["ttsc_recomputed_ms"]
            print(f"    time to secure connection: record {rp['ttsc_stored_ms']} ms, recomputed "
                  f"{rp['ttsc_recomputed_ms']} ms ({'same' if same else 'DIFFERENT'})")
    if not runs_only:
        types = collections.Counter((q["qname"], q["qtype"], q["rcode"], q["answers"])
                                    for rp in reports for q in rp["dns"])
        print("  DNS queries in this session, Packet-level (pcap): name type -> rcode, answers: count")
        for (n, t, rc, a), k in sorted(types.items()):
            print(f"    {n} {t} -> {rc}, {a}: {k}")
        print("  The same, as hl_dns logged them (Client log, runner's DNS server):")
        for (n, t, rc, a), k in sorted(hl_dns_log(session).items()):
            print(f"    {n} {t} -> {rc}, {a}: {k}")
    return reports


def s6_table(reports: list[dict]) -> str:
    """S6 runs side by side (http and https): target-name query order and times, IPv4 SYN, first SYN - A answer.
    All Packet-level (pcap); times in ms from the first query for www.hl.test."""
    rows = sorted((r for r in reports if r["scenario"] == "S6"), key=lambda r: (r["client"], r["scheme"], r["run_id"]))
    if not rows:
        return ""
    lines = ["S6 (AAAA answer delayed): DNS for www.hl.test and the first SYN, Packet-level (pcap). "
             "ms from the first query for www.hl.test; sent/answered.",
             f"  {'client':8} {'scheme':6} {'run':>4}  {'order':16} {'A':>15} {'AAAA':>15} {'HTTPS (65)':>15}  "
             f"{'IPv4 SYN':8} {'1st SYN':7} {'SYN - A ans':>11} {'SYN - AAAA ans':>14}"]
    for r in rows:
        dt = r["dns_timing"]
        q = {x["qtype"]: x for x in dt["queries"]}
        cell = lambda k: "-" if k not in q else f"{q[k]['sent_ms']}/{q[k]['answer_ms']}"   # noqa: E731
        lines.append(f"  {r['client']:8} {r['scheme']:6} {r['run_id'][-3:]:>4}  {','.join(dt['order']):16} "
                     f"{cell('A'):>15} {cell('AAAA'):>15} {cell('HTTPS'):>15}  {'yes' if dt['ipv4_syn'] else 'no':8} "
                     f"{str(dt['first_syn_family']):7} {str(dt['first_syn_minus_a_answer_ms']):>11} "
                     f"{str(dt['first_syn_minus_aaaa_answer_ms']):>14}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("sessions", nargs="+")
    p.add_argument("--runs-only", action="store_true", help="per-run lines only, no session tallies")
    a = p.parse_args(argv)
    reports = []
    for s in a.sessions:
        reports += print_session(s, a.runs_only)
    table = s6_table(reports)
    if table:
        print(table)
    return 0


if __name__ == "__main__":
    sys.exit(main())
