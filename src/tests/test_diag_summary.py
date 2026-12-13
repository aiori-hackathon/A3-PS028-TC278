"""src/lab/diag/diag_summary.py on made-up log and tcpdump lines (no capture, no lab)."""

import importlib.util
from pathlib import Path

import pytest

PATH = Path(__file__).resolve().parents[1] / "lab" / "diag" / "diag_summary.py"
spec = importlib.util.spec_from_file_location("diag_summary", PATH)
ds = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ds)


def _log() -> str:
    out = []
    for n, (fast, slow, h0, h20) in enumerate([(1.0, 2.0, 2.0, 22.5), (2.0, 1.5, 1.5, 21.6), (1.0, 1.3, 1.0, 22.0)], 1):
        out += [f"== round {n}",
                f"ARM netem0/0 v4 int=0.02 start=1.5 n=500 sent=500 median_ms={fast} p95_ms=9",
                f"ARM netem0/0 v4 int=0.2 start=1.5 n=100 sent=100 median_ms={slow} p95_ms=9",
                "ARM netem10/0(ifb only) v4 int=0.1 start=1.5 n=200 sent=200 median_ms=11 p95_ms=9",
                f"ARM hold0 v4 int=0.1 start=1.5 UDP hold_ms=0 gap_s=0.1 min=1 p25=1 median={h0} p75=3",
                f"ARM hold20 v4 int=0.1 start=1.5 UDP hold_ms=20 gap_s=0.1 min=1 p25=1 median={h20} p75=3"]
    return "\n".join(out + ["== no qdisc at all on the AP interface",
                            "ARM noqdisc v4 int=0.1 start=1.5 n=200 sent=200 median_ms=1.4 p95_ms=9"])


def test_arms_and_rule_measures():
    rows = ds.arms(_log())
    assert len(rows) == 16 and rows[2]["test"] == "netem10/0" and rows[-1]["round"] is None
    assert ds.measures(rows) == {"a": [1.0, -0.5, 0.3], "b": [0.5, 0.1, 1.0]}


def test_legs_of_ping_and_udp_packets():
    def icmp(t, kind, seq):
        return f"{t} IP 192.0.2.1 > 192.0.2.2: ICMP echo {kind}, id 7, seq {seq}, length 64"

    req, rep = "IP 192.0.2.1.5000 > 192.0.2.2.45999: UDP, length 56", "IP 192.0.2.2.45999 > 192.0.2.1.5000: UDP, length 56"
    fl = ds.flows({
        "hl-rsta": "\n".join([icmp(1.000, "request", 1), icmp(1.0225, "reply", 1), icmp(2.0, "request", 2),
                              f"3.000 {req}", f"3.002 {rep}"]),
        "hl-rap": "\n".join([icmp(1.0005, "request", 1), icmp(1.0215, "reply", 1), f"3.0005 {req}", f"3.001 {rep}"]),
        "hl-ifbr": icmp(1.0110, "request", 1)})
    assert len(fl) == 2
    ping, udp = ds.legs(fl[0]), ds.legs(fl[1])
    assert len(ping) == 1   # the unanswered request has no legs
    assert ping[0] == pytest.approx({"uplink": 0.5, "server": 21.0, "downlink": 1.0, "netem_up": 10.5,
                                     "netem_down": 10.5}, abs=1e-3)
    assert udp[0]["netem_up"] is None and udp[0]["server"] == pytest.approx(0.5, abs=1e-3)


def test_isorefs_keep_one_line_per_family_and_percentile_index():
    line = "ISOREF v4 median_ms=24.45 min_ms=21.30 max_ms=25.50 loss_pct=0"
    assert ds.isorefs(f"    {line} FAIL\n{line} FAIL") == [{"median_ms": 24.45, "min_ms": 21.3, "max_ms": 25.5}]
    assert ds.percentile(range(1, 101), .95) == 96 and ds.percentile([1, 2], 1.0) == 2
