"""Replay: re-parse a run's capture with the existing parser and give one happylab-probe/1 object per run.

No sudo, no lab. Only reads files. The numbers come from the capture, through exactly the calls the
orchestrator makes when it writes a record (parse_pcap.parse over the run's window, metrics.compute,
metrics.record_fields). Given a record, the capture must match its pcap_sha256, and the re-derived blocks
are compared with the record's: record_check says whether they are identical.

Inputs:
  - a run record (.json): its capture is looked for beside it (<run_id>.pcap), then at evidence.pcap_path
    from the repository root. A capture that is present but does not match the record is refused.
  - a capture (.pcap) with <stem>.json beside it: as for that record.
  - a capture on its own ("pcap-only"): the whole capture is the window, the port comes from the scheme
    the caller names (default http, port 80), and nothing that needs the record is given: scenario,
    client, the lab's measured RTT, so no oracle or cost of racing, and no client log values.

QUIC records (schema 0.8, scheme quic) are refused: happylab-probe/1 does not cover them.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from analysis import metrics
from analysis.dashboard import TAG_LABEL
from analysis.parse_pcap import PcapError, parse
from analysis.validate_record import SUPPORTED_VERSIONS, TLS_METRIC, record_scheme, validate

REPO = Path(__file__).resolve().parents[2]

PROBE_SCHEMA = "happylab-probe/1"
PROBE_SCHEMA_ID = ("https://github.com/aiori-hackathon/A3-PS028-TC278/blob/main/schemas/"
                   "happylab-probe-1.schema.json")
SCHEMA_FILE = REPO / "schemas" / "happylab-probe-1.schema.json"

# The evidence tags, with the wording of dashboard.TAG_LABEL (the minus in Derived is U+2212).
# Interpretation is never emitted: a probe object holds no interpretation.
PACKET = TAG_LABEL["packet"]
CLIENT = TAG_LABEL["client"]
DERIVED = TAG_LABEL["derived"]

SCHEMES = ("http", "https")
QUIC_REFUSAL = ("QUIC records (schema 0.8, scheme quic) are not supported in happylab-probe/1; "
                "use the record itself (docs/run_record_schema.md)")
DEMO_SESSION_PREFIX = "demo-"
NOT_CERTIFIED = ("a probe object never certifies a run: only a dataset manifest (docs/datasets/) does, "
                 "and only through summarise.load_runs")


class ProbeError(Exception):
    """An input the probe refuses. Nothing is emitted for it."""


# --- helpers ---------------------------------------------------------------------------------------

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def tagged(field: dict, evidence: str) -> dict:
    """A record-style wrapped value {value, status[, note]} with its evidence tag added."""
    out = {"value": field.get("value"), "status": field["status"]}
    if field.get("note"):
        out["note"] = field["note"]
    out["evidence"] = evidence
    return out


def _w(value=None, status="computed", note=None) -> dict:
    return metrics._wrapped(value, status, note)


def _shown(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(REPO))
    except ValueError:
        return str(path)


def is_quic(record: dict) -> bool:
    env = record.get("environment") if isinstance(record.get("environment"), dict) else {}
    return (record_scheme(record) == "quic" or record.get("schema_version") == "0.8"
            or env.get("scheme") == "quic")


# --- re-deriving -----------------------------------------------------------------------------------

@dataclass
class Derived:
    """What the parser gives for one capture and window."""
    observations: dict
    metrics: dict
    families_tried: list[str]


def derive(pcap: Path, window: tuple[int, int] | None, scheme: str) -> Derived:
    """The orchestrator's own calls (orchestrate.build_record): parse, compute, record_fields."""
    try:
        tl = parse(pcap, window)
    except PcapError as exc:
        raise ProbeError(f"{_shown(pcap)}: {exc}") from exc
    https = scheme == "https"
    m = metrics.compute(tl, metrics.TLS_PORT, tls=True) if https else metrics.compute(tl)
    obs, met = metrics.record_fields(m, tl)
    if https:
        met[TLS_METRIC] = metrics.tls_fields(m)[0]
    return Derived(obs, met, list(m.families_tried))


def first_syn_by_family(attempts_field: dict) -> tuple[dict, dict]:
    """(ms from the run's first SYN, epoch ns) of each family's first SYN, both as wrapped values."""
    if attempts_field.get("status") != "computed" or not attempts_field.get("value"):
        nf = _w(None, attempts_field.get("status", "not_observed"), attempts_field.get("note") or "no SYN in capture")
        return nf, nf
    attempts = sorted(attempts_field["value"], key=lambda a: a["first_syn_ns"])
    t0 = attempts[0]["first_syn_ns"]
    ns: dict[str, int] = {}
    for a in attempts:
        ns.setdefault(a["family"], a["first_syn_ns"])
    ms = {f: round((v - t0) / 1e6, 3) for f, v in ns.items()}
    return _w(ms), _w(ns)


def oracle(winning: dict, setup: dict, record: dict | None, families: list[str]) -> tuple[dict, dict]:
    """Oracle setup time and cost of racing (metrics.oracle_baseline, as export_csv calls it)."""
    if record is None:
        na = _w(None, "not_available", "pcap-only replay: no lab RTT measured before the run is known")
        return na, na
    v = lambda w: w.get("value") if w.get("status") == "computed" else None  # noqa: E731
    o = metrics.oracle_baseline(v(winning), v(setup), record["scenario"].get("measured_rtt_ms"), families,
                                (record["scenario"].get("dns") or {}).get("delay_ms"))
    return o["oracle_setup_ms"], o["cost_of_racing_ms"]


# --- the probe object ------------------------------------------------------------------------------

def _compared(record: dict, d: Derived) -> list[str]:
    """Paths whose re-derived value differs from the record's: every observation, and every metric the
    parser gives (the record's metrics block may hold nothing else)."""
    out = [f"packet_observations.{k}" for k in sorted(set(d.observations) | set(record["packet_observations"]))
           if d.observations.get(k) != record["packet_observations"].get(k)]
    out += [f"metrics.{k}" for k in sorted(d.metrics) if d.metrics[k] != record["metrics"].get(k)]
    return out


def probe_object(*, pcap: Path, record: dict | None, record_path: Path | None, d: Derived, scheme: str,
                 mode: str = "replay") -> dict:
    obs, met = d.observations, d.metrics
    first_ms, first_ns = first_syn_by_family(obs["attempts"])
    oracle_ms, cost_ms = oracle(obs["winning_family"], met["tcp_setup_time_ms"], record, d.families_tried)

    m = {
        "winning_family": tagged(obs["winning_family"], PACKET),
        "first_syn_ms_by_family": tagged(first_ms, PACKET),
        "first_syn_epoch_ns_by_family": tagged(first_ns, PACKET),
        "inter_family_attempt_delay_ms": tagged(met["inter_family_attempt_delay_ms"], PACKET),
        "tcp_setup_time_ms": tagged(met["tcp_setup_time_ms"], PACKET),
        "dns_time_ms": tagged(met["dns_time_ms"], PACKET),
        "attempts": tagged(obs["attempts"], PACKET),
        "failed_or_abandoned_attempts": tagged(obs["failed_or_abandoned_attempts"], PACKET),
    }
    if scheme == "https":
        m["time_to_secure_connection_ms"] = tagged(met[TLS_METRIC], PACKET)
    if record is None:
        nc = _w(None, "not_available", "pcap-only replay: no client log")
        m["success"] = tagged(nc, CLIENT)
        m["http_status"] = tagged(nc, CLIENT)
    else:
        out = record["outcome"]
        m["success"] = tagged(_w(bool(out["success"])), CLIENT)
        m["http_status"] = tagged(_w(out["http_status"]) if out.get("http_status") is not None
                                  else _w(None, "not_observed", "the client reported no HTTP status"), CLIENT)
    m["oracle_setup_ms"] = tagged(oracle_ms, DERIVED)
    m["cost_of_racing_ms"] = tagged(cost_ms, DERIVED)

    if record is None:
        check = {"status": "no_record", "differences": []}
        prov = {"kind": "pcap-only", "certified": False, "note": NOT_CERTIFIED}
        run = {"run_id": None, "session_id": None, "scenario": None, "client": None}
    else:
        diffs = _compared(record, d)
        check = {"status": "identical" if not diffs else "differs", "differences": diffs}
        sid = record["environment"].get("session_id")
        demo = isinstance(sid, str) and sid.startswith(DEMO_SESSION_PREFIX)
        prov = {"kind": "demo" if demo else "record", "certified": False,
                "note": ("demo run (data/demo/): never part of a dataset; " if demo else "") + NOT_CERTIFIED}
        cl = record["client"]
        run = {
            "run_id": record["run_id"],
            "session_id": sid,
            "scenario": {"id": record["scenario"]["id"], "label": record["scenario"]["label"],
                         "repetition": record["scenario"]["repetition"]},
            "client": {"name": cl["name"], "variant": cl.get("variant"), "version": cl["version"]},
        }
    return {
        "schema": PROBE_SCHEMA,
        "mode": mode,
        **run,
        "scheme": scheme,
        "source": {
            "record_path": _shown(record_path) if record_path else None,
            "record_schema_version": record["schema_version"] if record else None,
            "pcap_path": _shown(pcap),
            "pcap_sha256": sha256_file(pcap),
        },
        "provenance": prov,
        "record_check": check,
        "cross_checks_status": record["cross_checks"]["status"] if record else None,
        "measurements": m,
    }


# --- inputs ----------------------------------------------------------------------------------------

def load_record(path: Path) -> dict:
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ProbeError(f"{_shown(path)}: could not read JSON: {exc}") from exc
    if not isinstance(record, dict):
        raise ProbeError(f"{_shown(path)}: not a run record (not a JSON object)")
    if is_quic(record):
        raise ProbeError(f"{_shown(path)}: {QUIC_REFUSAL}")
    version = record.get("schema_version")
    if version not in SUPPORTED_VERSIONS:
        raise ProbeError(f"{_shown(path)}: run record schema version {version!r} is not one this probe reads")
    problems = validate(record)
    if problems:
        raise ProbeError(f"{_shown(path)}: not a valid run record: {problems[0]}"
                         + (f" (and {len(problems) - 1} more)" if len(problems) > 1 else ""))
    return record


def find_capture(record: dict, record_path: Path, repo: Path = REPO) -> Path:
    """The record's capture: beside the record first, then evidence.pcap_path. A present capture whose
    SHA-256 is not the record's is refused, never skipped for another."""
    want = record["evidence"]["pcap_sha256"]
    candidates = [record_path.parent / f"{record['run_id']}.pcap", repo / record["evidence"]["pcap_path"]]
    for path in candidates:
        if path.is_file():
            if sha256_file(path) != want:
                raise ProbeError(f"{_shown(path)}: SHA-256 does not match the record's pcap_sha256 ({want}); "
                                 "refusing to replay a capture that is not the run's")
            return path
    raise ProbeError(f"{record['run_id']}: capture not found (looked at "
                     + ", ".join(_shown(p) for p in candidates) + ")")


def replay_record(record_path: Path, repo: Path = REPO, mode: str = "replay") -> dict:
    record = load_record(record_path)
    pcap = find_capture(record, record_path, repo)
    ts = record["timestamps"]
    window = (ts["client_start_epoch_ns"], ts["capture_end_epoch_ns"])
    scheme = record_scheme(record)
    d = derive(pcap, window, scheme)
    return probe_object(pcap=pcap, record=record, record_path=record_path, d=d, scheme=scheme, mode=mode)


def replay_pcap(pcap: Path, scheme: str = "http") -> dict:
    """A capture: through its record if <stem>.json lies beside it, else pcap-only."""
    sibling = pcap.with_suffix(".json")
    if sibling.is_file():
        return replay_record(sibling)
    if scheme == "quic":
        raise ProbeError(f"{_shown(pcap)}: {QUIC_REFUSAL}")
    if scheme not in SCHEMES:
        raise ProbeError(f"{_shown(pcap)}: scheme must be one of {', '.join(SCHEMES)}, got {scheme!r}")
    d = derive(pcap, None, scheme)
    return probe_object(pcap=pcap, record=None, record_path=None, d=d, scheme=scheme)


def expand(paths: list[Path]) -> list[Path]:
    """Files to replay, in order: a directory gives its records, then its captures that have no record."""
    out: list[Path] = []
    for p in paths:
        if p.is_dir():
            records = sorted(p.glob("*.json"))
            out += records
            out += sorted(c for c in p.glob("*.pcap") if not c.with_suffix(".json").is_file())
        else:
            out.append(p)
    return out


def replay_path(path: Path, scheme: str = "http") -> dict:
    if not path.is_file():
        raise ProbeError(f"{path}: no such file")
    if path.suffix == ".json":
        return replay_record(path)
    if path.suffix in (".pcap", ".pcapng", ".cap"):
        return replay_pcap(path, scheme)
    raise ProbeError(f"{_shown(path)}: give a run record (.json) or a capture (.pcap)")


def dumps(obj: dict) -> str:
    """One JSON Lines line. UTF-8, not ASCII-escaped, so the Derived tag's minus reads as U+2212."""
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
