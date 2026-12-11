"""The wifi-hwsim lab variant, as the orchestrator sees it: link names, parsing of src/lab/wifi_state.sh
output, and the record's link block (schema 0.7). Pure functions, tested in src/tests/test_wifi_lab.py.

The veth lab writes no link block, so its records are exactly what they were (schema 0.5 for plain
HTTP); a record without a link block is a veth record (analysis.link.record_link).
"""

from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
WIFI_STATE = REPO / "src" / "lab" / "wifi_state.sh"
WIFI_ISOREF = REPO / "src" / "lab" / "wifi_isoref.sh"
# wifi_isoref.sh runs two full C0 verifies, each with 50 extra pings at 0.1 s
ISOREF_TIMEOUT_S = 120

# --link on the command line -> the link type in records, manifests and batch checks. wifi-real is the
# real-radio testbed (src/lab/wifi_real_setup.sh; runner/wifi_real_lab.py), schema 0.9.
LINK_CHOICES = {"veth": "veth", "wifi": "wifi-hwsim", "wifi-real": "wifi-real"}
WIFI = "wifi-hwsim"
WIFI_REAL = "wifi-real"
LINK_LABEL = "Simulated 802.11 (mac80211_hwsim)"
LIMITATION = ("mac80211_hwsim is an ideal medium: in-kernel frame delivery without wmediumd, so no "
              "interference, fading, contention, loss or airtime model. DNS goes over the ctl veth, not the "
              "802.11 link. Station power save is off. This shows whether the Linux 802.11 stack and a shared "
              "dual-stack link change the race, not how a real radio behaves.")
BANDS = ("default", "v4", "v6")
PHYS = ("hl-phyap", "hl-physta")
# Printed by run_matrix and wifi_pilot before a wifi campaign or pilot starts.
OPERATOR_NOTE = ("While this runs, do not toggle Wi-Fi, airplane mode or any rfkill switch on this host: rfkill "
                 "is global, so blocking the host's Wi-Fi also blocks the lab's hwsim radios, and every run "
                 "checks that both are unblocked (a blocked radio fails the run and stops the session).")
_INT = re.compile(r"^-?\d+$")


DRIVER = "mac80211_hwsim"
DRIVER_KEYS = ("phy_ap_driver", "phy_sta_driver")


def driver_problem(static: dict) -> str | None:
    """None if both lab phys are hwsim radios (wifi_state.sh static, read in each phy's namespace)."""
    bad = {k: static.get(k) for k in DRIVER_KEYS if static.get(k) != DRIVER}
    return None if not bad else f"radio driver is not {DRIVER}: {bad}"


def cmd_state(static: bool = False) -> list[str]:
    return [str(WIFI_STATE)] + (["static"] if static else [])


def cmd_isoref(label: str) -> list[str]:
    """The session's C0 reference for verify.sh's isolation check (run at the baseline, before any scenario)."""
    return [str(WIFI_ISOREF), label]


def parse_isoref(text: str) -> dict[str, str]:
    """wifi_isoref.sh output -> flat link.static keys: isolation_ref_v4_median_ms, ..._sd_ms, ..._sent,
    the same for v6, and isolation_ref_utc. Raises ValueError unless both families and PASS are there."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[0] == "ISOREF" and parts[1] in ("v4", "v6"):
            kv = dict(p.split("=", 1) for p in parts[2:] if "=" in p)
            for k in ("median_ms", "sd_ms", "sent", "loss_pct"):
                if k in kv:
                    out[f"isolation_ref_{parts[1]}_{k}"] = kv[k]
        elif parts[:2] == ["ISOREF", "PASS"]:
            kv = dict(p.split("=", 1) for p in parts[2:] if "=" in p)
            out["isolation_ref_utc"] = kv.get("measured_utc", "")
    need = ("isolation_ref_v4_median_ms", "isolation_ref_v6_median_ms", "isolation_ref_utc")
    if not all(out.get(k) for k in need):
        raise ValueError("wifi_isoref.sh did not report a reference for both families")
    return out


def cmd_link_probe(ns_server: str, ap_if: str) -> list[str]:
    """Exit 0 if the wifi AP interface exists in hl-server (the wifi lab is up), as hl_link_type does."""
    return ["ip", "-n", ns_server, "link", "show", "dev", ap_if]


def parse_static(text: str) -> dict[str, str]:
    """wifi_state.sh static: one key=value per line, the value is the rest of the line."""
    out = {}
    for line in text.splitlines():
        key, sep, value = line.strip().partition("=")
        if sep and re.fullmatch(r"[a-z0-9_]+", key):
            out[key] = value.strip()
    return out


def _kv(tokens: list[str]) -> dict:
    out = {}
    for t in tokens:
        k, sep, v = t.partition("=")
        if sep:
            out[k] = int(v) if _INT.match(v) else v
    return out


def parse_snapshot(text: str) -> dict:
    """wifi_state.sh (per run): {"ap_counts": {...}, "ifb_counts": {...}, "client_qdisc": {"kinds": [...]},
    "client_qdisc_stats": {...}, "stations": [{...}], "power_save": "off"}."""
    out: dict = {"stations": []}
    for line in text.splitlines():
        parts = line.split()
        if not parts:
            continue
        head, rest = parts[0], _kv(parts[1:])
        if head in ("ap_counts", "ifb_counts", "client_qdisc_stats"):
            out[head] = rest
        elif head == "client_qdisc":
            kinds = str(rest.get("kinds", ""))
            out["client_qdisc"] = {"kinds": [k for k in kinds.split(",") if k]}
        elif head == "station":
            out["stations"].append(rest)
        elif head == "power_save":
            out["power_save"] = rest.get("state", "NA")
        elif head == "rfkill" and "phy" in rest:
            out.setdefault("rfkill", {})[rest["phy"]] = {k: str(rest.get(k, "NA")) for k in ("rfkill", "name", "soft", "hard")}
    return out


def band_deltas(pre: dict, post: dict) -> dict:
    """Per-band intake over the capture window on the AP interface and its ifb: post minus pre."""
    out = {}
    for dev in ("ap", "ifb"):
        a, b = pre.get(f"{dev}_counts") or {}, post.get(f"{dev}_counts") or {}
        out[dev] = {band: (b[band] - a[band]) if isinstance(a.get(band), int) and isinstance(b.get(band), int)
                    else None for band in BANDS}
    return out


def _connected(snap: dict) -> int | None:
    st = snap.get("stations") or []
    v = st[0].get("connected_time_s") if len(st) == 1 else None
    return v if isinstance(v, int) else None


def checks(pre: dict, post: dict, phys: tuple = PHYS) -> dict:
    """The per-run link checks. Each is True when the run is clean on that point.

    default_band_quiet  no packet entered the unimpaired default band during the capture (everything
                        on the link was IPv4 or IPv6 and went to its family's band)
    client_qdisc_clean  the client interface's qdiscs dropped nothing during the capture
    no_reassociation    one station before and after, its connected time grew
    power_save_off      station power save off before and after
    rfkill_unblocked    both lab radios' rfkill switches soft- and hard-unblocked before and after
    phys: the lab phy names (wifi-hwsim's by default; wifi_real_lab passes the wifi-real ones).
    """
    d = band_deltas(pre, post)
    drops_pre = (pre.get("client_qdisc_stats") or {}).get("drops")
    drops_post = (post.get("client_qdisc_stats") or {}).get("drops")
    c0, c1 = _connected(pre), _connected(post)
    return {
        "default_band_quiet": all(d[dev]["default"] == 0 for dev in ("ap", "ifb")),
        "client_qdisc_clean": isinstance(drops_pre, int) and isinstance(drops_post, int) and drops_post == drops_pre,
        "no_reassociation": c0 is not None and c1 is not None and c1 >= c0,
        "power_save_off": pre.get("power_save") == "off" and post.get("power_save") == "off",
        "rfkill_unblocked": all(((snap.get("rfkill") or {}).get(phy) or {}).get(k) == "unblocked"
                                for snap in (pre, post) for phy in phys for k in ("soft", "hard")),
    }


def link_block(static: dict, pre_text: str, post_text: str) -> dict:
    pre, post = parse_snapshot(pre_text), parse_snapshot(post_text)
    return {"type": WIFI, "label": LINK_LABEL, "limitation": LIMITATION, "static": static,
            "pre_capture": pre, "post_capture": post, "band_deltas": band_deltas(pre, post),
            "checks": checks(pre, post)}
