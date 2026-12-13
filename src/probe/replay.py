"""Replay: re-parse a run's capture with the existing parser and give one happylab-probe/1 object per run.

No sudo, no lab. Only reads files. The numbers come from the capture, through exactly the calls the
orchestrator makes when it writes a record (parse_pcap.parse over the run's window, metrics.compute,
metrics.record_fields). The capture must match the record's pcap_sha256, and the re-derived blocks are
compared with the record's: record_check says whether they are identical.

Scope of happylab-probe/1: plain-HTTP runs over the veth lab from the five original datasets, the ones
the deck counts (REPLAYABLE_DATASETS). A record is replayed only if its own fields place it there:
  - not QUIC (no quic block, environment.scheme not quic, schema_version not 0.8),
  - not HTTPS (no tls block, environment.scheme not https, schema_version not 0.6),
  - not wifi-sim (no link block other than veth, schema_version not 0.7),
  - not wifi-real (link wifi-real, schema_version 0.9: the real-radio testbed, refused exactly as wifi-sim is),
  - its environment.session_id, client label and scenario.id form a row of one of the five manifests
    (the lookup summarise.load_runs makes). Every other session is refused: later datasets (https-core,
    wifi-sim, veth-control-43, quic, quic-hev3, and any added later, realnet and wifi-real included), pilots, aborted
    and test sessions. Demo runs are refused here; `happylab run` accepts its own demo record only.
A capture without its record is refused: nothing in a capture places it in a dataset.

Inputs: a run record (.json), whose capture is looked for beside it (<run_id>.pcap), then at
evidence.pcap_path from the repository root; or a capture (.pcap) with its record (<stem>.json) beside it.
A capture that is present but does not match the record is refused.
"""

from __future__ import annotations

import functools
import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path

from analysis import metrics
from analysis.dashboard import TAG_LABEL
from analysis.names import label_of
from analysis.parse_pcap import PcapError, parse
from analysis.summarise import DATASETS_DIR, DatasetError, dataset_path, load_dataset
from analysis.validate_record import SUPPORTED_VERSIONS, record_link, record_scheme, validate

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

# The five original certified datasets, the ones the deck counts (pinned in src/tests/test_deck.py by PR #36).
# All five are plain HTTP over veth. Any dataset added later is not replayable in happylab-probe/1.
REPLAYABLE_DATASETS = ("core", "variant-control", "jitter-loss", "latency-sweep", "he-sweep")
# Record schema versions a replayable record can have: 0.6 is HTTPS, 0.7 wifi-hwsim, 0.8 QUIC, 0.9 wifi-real.
REPLAYABLE_VERSIONS = ("0.1", "0.2", "0.3", "0.4", "0.5")

UNSUPPORTED = "not supported in happylab-probe/1"
QUIC_REFUSAL = (f"QUIC records (schema 0.8, scheme quic) are {UNSUPPORTED}; "
                "use the record itself (docs/run_record_schema.md)")
HTTPS_REFUSAL = (f"HTTPS records (schema 0.6, scheme https) are {UNSUPPORTED}; "
                 "use the record itself (docs/run_record_schema.md)")
WIFI_REFUSAL = (f"wifi-sim records (schema 0.7, link wifi-hwsim) are {UNSUPPORTED}; "
                "use the record itself (docs/run_record_schema.md)")
WIFI_REAL_REFUSAL = (f"wifi-real records (schema 0.9 and 0.10, links wifi-real and wifi-real-v2: two real radios) are {UNSUPPORTED}; "
                     "use the record itself (docs/run_record_schema.md)")
LONE_PCAP_REFUSAL = (f"a capture without its run record ({{stem}}.json beside it) is {UNSUPPORTED}: "
                     "nothing in a capture places it in a replayable dataset")
REPLAYABLE_TEXT = ", ".join(REPLAYABLE_DATASETS)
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


# --- scope: which records happylab-probe/1 replays -------------------------------------------------

def _env(record: dict) -> dict:
    env = record.get("environment")
    return env if isinstance(env, dict) else {}


def is_quic(record: dict) -> bool:
    return (record_scheme(record) == "quic" or record.get("schema_version") == "0.8"
            or _env(record).get("scheme") == "quic")


def is_https(record: dict) -> bool:
    return (record_scheme(record) == "https" or record.get("schema_version") == "0.6"
            or _env(record).get("scheme") == "https")


def is_wifi_real(record: dict) -> bool:
    return record_link(record) in ("wifi-real", "wifi-real-v2") or record.get("schema_version") in ("0.9", "0.10")


def is_wifi(record: dict) -> bool:
    return record_link(record) != "veth" or record.get("schema_version") == "0.7"


@functools.lru_cache(maxsize=1)
def replayable_cells() -> dict[str, tuple[str, str, str]]:
    """session id -> (dataset, client label, scenario), from the five manifests (summarise.load_dataset
    checks each one against its declared shape). Each must be plain HTTP over veth."""
    out: dict[str, tuple[str, str, str]] = {}
    for name in REPLAYABLE_DATASETS:
        m = load_dataset(name)
        if m.shape.scheme != "http" or m.shape.link != "veth":
            raise ProbeError(f"dataset {name} is {m.shape.scheme} over {m.shape.link}; "
                             "happylab-probe/1 replays plain HTTP over veth only")
        for client, scenario, sid in m.sessions:
            if sid in out:
                raise ProbeError(f"session {sid} is listed in both {out[sid][0]} and {name}: cannot place it")
            out[sid] = (name, client, scenario)
    return out


_SESSION_IN_TABLE = re.compile(r"^\|[^|\n]*\|[^|\n]*\|[^|\n]*\|\s*`(\d{8}T\d{6}Z)`", re.M)


@functools.lru_cache(maxsize=1)
def later_sessions() -> dict[str, str]:
    """session id -> dataset name for every other manifest in docs/datasets/. Used only to name the
    dataset in a refusal; refusal itself does not depend on it (anything not in replayable_cells is refused)."""
    out: dict[str, str] = {}
    for path in sorted(DATASETS_DIR.glob("*.md")):
        if path.stem == "README" or path.stem in REPLAYABLE_DATASETS:
            continue
        for sid in _SESSION_IN_TABLE.findall(path.read_text(encoding="utf-8")):
            out[sid] = path.stem
    return out


def check_scope(record: dict, where: str, allow_demo: bool = False) -> str | None:
    """Refuse a record outside happylab-probe/1. Returns the dataset that lists the run (None for a demo run,
    which only `happylab run` may pass with allow_demo)."""
    if is_quic(record):
        raise ProbeError(f"{where}: {QUIC_REFUSAL}")
    if is_https(record):
        raise ProbeError(f"{where}: {HTTPS_REFUSAL}")
    if is_wifi_real(record):
        raise ProbeError(f"{where}: {WIFI_REAL_REFUSAL}")
    if is_wifi(record):
        raise ProbeError(f"{where}: {WIFI_REFUSAL}")
    version = record.get("schema_version")
    if version not in REPLAYABLE_VERSIONS:
        known = "a version this probe does not read" if version not in SUPPORTED_VERSIONS else "not plain HTTP"
        raise ProbeError(f"{where}: run record schema version {version!r} is {known}; {UNSUPPORTED}")
    sid = _env(record).get("session_id")
    if not isinstance(sid, str) or not sid:
        raise ProbeError(f"{where}: the record has no environment.session_id, so it cannot be placed in a "
                         f"dataset; {UNSUPPORTED}")
    if sid.startswith(DEMO_SESSION_PREFIX):
        if allow_demo:
            return None
        raise ProbeError(f"{where}: demo session {sid} is in no dataset; replaying demo runs is {UNSUPPORTED} "
                         "(happylab run gives the object of its own demo run)")
    cell = replayable_cells().get(sid)
    if cell is None:
        later = later_sessions().get(sid)
        if later:
            raise ProbeError(f"{where}: session {sid} belongs to the dataset {later} "
                             f"(docs/datasets/{later}.md), added after the original five; records of later "
                             f"datasets are {UNSUPPORTED} (replayable: {REPLAYABLE_TEXT})")
        raise ProbeError(f"{where}: session {sid} is in none of the replayable datasets ({REPLAYABLE_TEXT}); "
                         f"pilots, other sessions and later datasets (realnet included) are {UNSUPPORTED}")
    name, client, scenario = cell
    try:
        label = label_of(record["client"])
        scen = record["scenario"]["id"]
    except (KeyError, TypeError) as exc:
        raise ProbeError(f"{where}: not a valid run record: missing {exc}") from exc
    if (label, scen) != (client, scenario):
        raise ProbeError(f"{where}: session {sid} is {client}/{scenario} in {_shown(dataset_path(name))}, "
                         f"but the record says {label}/{scen}; refusing it")
    return name


# --- re-deriving -----------------------------------------------------------------------------------

@dataclass
class Derived:
    """What the parser gives for one capture and window."""
    observations: dict
    metrics: dict
    families_tried: list[str]


def derive(pcap: Path, window: tuple[int, int]) -> Derived:
    """The orchestrator's own calls for a plain-HTTP run (orchestrate.build_record): parse, compute,
    record_fields."""
    try:
        tl = parse(pcap, window)
    except PcapError as exc:
        raise ProbeError(f"{_shown(pcap)}: {exc}") from exc
    m = metrics.compute(tl)
    obs, met = metrics.record_fields(m, tl)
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


def oracle(winning: dict, setup: dict, record: dict, families: list[str]) -> tuple[dict, dict]:
    """Oracle setup time and cost of racing (metrics.oracle_baseline, as export_csv calls it)."""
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


def probe_object(*, pcap: Path, record: dict, record_path: Path, d: Derived, dataset: str | None,
                 mode: str = "replay") -> dict:
    obs, met = d.observations, d.metrics
    first_ms, first_ns = first_syn_by_family(obs["attempts"])
    oracle_ms, cost_ms = oracle(obs["winning_family"], met["tcp_setup_time_ms"], record, d.families_tried)
    out = record["outcome"]
    m = {
        "winning_family": tagged(obs["winning_family"], PACKET),
        "first_syn_ms_by_family": tagged(first_ms, PACKET),
        "first_syn_epoch_ns_by_family": tagged(first_ns, PACKET),
        "inter_family_attempt_delay_ms": tagged(met["inter_family_attempt_delay_ms"], PACKET),
        "tcp_setup_time_ms": tagged(met["tcp_setup_time_ms"], PACKET),
        "dns_time_ms": tagged(met["dns_time_ms"], PACKET),
        "attempts": tagged(obs["attempts"], PACKET),
        "failed_or_abandoned_attempts": tagged(obs["failed_or_abandoned_attempts"], PACKET),
        "success": tagged(_w(bool(out["success"])), CLIENT),
        "http_status": tagged(_w(out["http_status"]) if out.get("http_status") is not None
                              else _w(None, "not_observed", "the client reported no HTTP status"), CLIENT),
        "oracle_setup_ms": tagged(oracle_ms, DERIVED),
        "cost_of_racing_ms": tagged(cost_ms, DERIVED),
    }
    diffs = _compared(record, d)
    sid = record["environment"]["session_id"]
    demo = dataset is None
    cl = record["client"]
    return {
        "schema": PROBE_SCHEMA,
        "mode": mode,
        "run_id": record["run_id"],
        "session_id": sid,
        "scenario": {"id": record["scenario"]["id"], "label": record["scenario"]["label"],
                     "repetition": record["scenario"]["repetition"]},
        "client": {"name": cl["name"], "variant": cl.get("variant"), "version": cl["version"]},
        "scheme": "http",
        "source": {
            "record_path": _shown(record_path),
            "record_schema_version": record["schema_version"],
            "pcap_path": _shown(pcap),
            "pcap_sha256": sha256_file(pcap),
        },
        "provenance": {
            "kind": "demo" if demo else "record",
            "dataset": dataset,
            "certified": False,
            "note": ("demo run (data/demo/): never part of a dataset; " if demo
                     else f"session listed in the {dataset} manifest; ") + NOT_CERTIFIED,
        },
        "record_check": {"status": "identical" if not diffs else "differs", "differences": diffs},
        "cross_checks_status": record["cross_checks"]["status"],
        "measurements": m,
    }


# --- inputs ----------------------------------------------------------------------------------------

def load_record(path: Path, allow_demo: bool = False) -> tuple[dict, str | None]:
    """(record, dataset) for a record inside happylab-probe/1's scope; refused otherwise."""
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ProbeError(f"{_shown(path)}: could not read JSON: {exc}") from exc
    if not isinstance(record, dict):
        raise ProbeError(f"{_shown(path)}: not a run record (not a JSON object)")
    try:
        dataset = check_scope(record, _shown(path), allow_demo)
    except DatasetError as exc:   # a replayable manifest that does not load: never guess around it
        raise ProbeError(f"{_shown(path)}: cannot read the replayable datasets: {exc}") from exc
    problems = validate(record)
    if problems:
        raise ProbeError(f"{_shown(path)}: not a valid run record: {problems[0]}"
                         + (f" (and {len(problems) - 1} more)" if len(problems) > 1 else ""))
    return record, dataset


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


def replay_record(record_path: Path, repo: Path = REPO, mode: str = "replay", allow_demo: bool = False) -> dict:
    record, dataset = load_record(record_path, allow_demo)
    pcap = find_capture(record, record_path, repo)
    ts = record["timestamps"]
    d = derive(pcap, (ts["client_start_epoch_ns"], ts["capture_end_epoch_ns"]))
    return probe_object(pcap=pcap, record=record, record_path=record_path, d=d, dataset=dataset, mode=mode)


def replay_pcap(pcap: Path) -> dict:
    """A capture replays only through its record, <stem>.json beside it."""
    sibling = pcap.with_suffix(".json")
    if not sibling.is_file():
        raise ProbeError(f"{_shown(pcap)}: " + LONE_PCAP_REFUSAL.format(stem=pcap.stem))
    return replay_record(sibling)


def expand(paths: list[Path]) -> list[Path]:
    """Files to replay, in order: a directory gives its records, then its captures that have no record
    (which are refused, so that nothing in the directory is passed over silently)."""
    out: list[Path] = []
    for p in paths:
        if p.is_dir():
            out += sorted(p.glob("*.json"))
            out += sorted(c for c in p.glob("*.pcap") if not c.with_suffix(".json").is_file())
        else:
            out.append(p)
    return out


def replay_path(path: Path) -> dict:
    if not path.is_file():
        raise ProbeError(f"{path}: no such file")
    if path.suffix == ".json":
        return replay_record(path)
    if path.suffix in (".pcap", ".pcapng", ".cap"):
        return replay_pcap(path)
    raise ProbeError(f"{_shown(path)}: give a run record (.json) or a capture (.pcap) with its record")


def dumps(obj: dict) -> str:
    """One JSON Lines line. UTF-8, not ASCII-escaped, so the Derived tag's minus reads as U+2212."""
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
