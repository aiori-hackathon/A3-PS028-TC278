"""The wifi-real testbed (two real radios, src/lab/wifi_real_setup.sh), as the orchestrator sees it: commands,
the session's characterisation and its excess E, the verify targets on this link (nominal + E), the per-run
air counters and the record's link block (schema 0.9). Pure functions, tested in src/tests/test_wifi_real_runner.py.

Design, rules and the prediction: docs/findings/wifi_real.md. In short:
  - every session starts with src/lab/wifi_real_char.sh: with both families' netem at 0 ms it measures each
    family's median excess E over the ctl veth, and the session stops unless the pre-registered rule passes;
  - point verify targets become nominal + E (to 0.1 ms; "blackhole" unchanged). netem is never compensated;
  - the isolation reference (src/lab/wifi_real_isoref.sh) is measured inside a C0 verify, as for wifi-hwsim;
  - around each capture src/lab/wifi_real_state.sh is read: the wifi-hwsim snapshot lines plus the AP's
    counters for the lab station. Their deltas are air_retries and air_failed (new metric names; NA from the
    driver is None here, never 0). They are recorded, never used to adjust a result.
The per-run link checks are wifi-hwsim's five, with the wifi-real phy names.
"""

from __future__ import annotations

import re
from pathlib import Path

from runner import wifi_lab

REPO = Path(__file__).resolve().parents[2]
LAB = REPO / "src" / "lab"
STATE = LAB / "wifi_real_state.sh"
CHAR = LAB / "wifi_real_char.sh"
ISOREF = LAB / "wifi_real_isoref.sh"
VERIFY = LAB / "wifi_real_verify.sh"
# wifi_real_char.sh: 2 x (500 pings at 0.02 s) + 2 x 10 idle pings after 10 s, then the baseline verify.
CHAR_TIMEOUT_S = 600
ISOREF_TIMEOUT_S = 180

WIFI_REAL = "wifi-real"
LINK_LABEL = "Real 802.11 radios (isolated lab BSS)"
LIMITATION = ("Two real radios over the air in one laptop: an isolated lab BSS on one channel, 20 MHz 802.11n, "
              "one position, power save off. The channel is shared with unknown neighbours (counted once per "
              "session, not controlled); the drivers' rate control and retries are recorded, not controlled. "
              "DNS goes over the ctl veth, not the air. Verify targets are nominal + the session's characterised "
              "excess E; netem is never compensated. Not lab data: never certified like it.")
PHYS = ("hl-phyrap", "hl-phyrsta")
# Read from src/lab/lab.env by the tests, so the two cannot drift apart.
AP_DRIVER = "rtw88_8821au"
STA_DRIVER = "rtw89_8852bte"
DRIVERS = {"phy_ap_driver": AP_DRIVER, "phy_sta_driver": STA_DRIVER}
KERNEL = "7.0.0-43-generic"
AIR_KEYS = ("air_retries", "air_failed", "rx_drop_misc", "beacon_loss")
_AIR_SOURCE = {"air_retries": "tx_retries", "air_failed": "tx_failed", "rx_drop_misc": "rx_drop_misc",
               "beacon_loss": "beacon_loss"}
OPERATOR_NOTE = ("While this runs, do not toggle Wi-Fi, airplane mode or any rfkill switch on this host, and do not "
                 "move the dongle: rfkill is global, so blocking Wi-Fi blocks both lab radios, and every run "
                 "checks that both are unblocked (a blocked radio fails the run and stops the session).")
_NUM = r"-?\d+(\.\d+)?"


def cmd_state(static: bool = False) -> list[str]:
    return [str(STATE)] + (["static"] if static else [])


def cmd_char(label: str) -> list[str]:
    return [str(CHAR), label]


def cmd_isoref(label: str) -> list[str]:
    return [str(ISOREF), label]


def cmd_link_probe(ns_server: str, ap_if: str) -> list[str]:
    """Exit 0 if the wifi-real AP interface exists in hl-server (the testbed is up), as hl_link_type does."""
    return ["ip", "-n", ns_server, "link", "show", "dev", ap_if]


# --- characterisation -------------------------------------------------------------------------------

def _kv(text: str) -> dict[str, str]:
    return dict(t.split("=", 1) for t in text.split() if "=" in t)


def parse_char(text: str) -> dict:
    """wifi_real_char.sh output -> {"verdict", "label", "measured_utc", "v4": {...}, "v6": {...}}.

    Per family: "radio", "ctl", "idle" (hlr_ping_summary fields, as strings) and "rule" (verdict and the
    rule's fields). Raises ValueError if the output has no verdict line or lacks a family's rule line."""
    out: dict = {"v4": {}, "v6": {}}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[0] == "CHAR" and parts[1] in ("v4", "v6"):
            fam = parts[1]
            if parts[2] in ("radio", "ctl", "idle"):
                out[fam][parts[2]] = _kv(" ".join(parts[3:]))
            elif parts[2] == "RULE" and len(parts) >= 4:
                out[fam]["rule"] = {"verdict": parts[3], **_kv(" ".join(parts[4:]))}
        elif parts[:2] == ["CHAR", "VERDICT"] and len(parts) >= 3:
            out["verdict"] = parts[2]
            out.update({k: v for k, v in _kv(" ".join(parts[3:])).items() if k in ("label", "measured_utc")})
    if out.get("verdict") not in ("PASS", "FAIL"):
        raise ValueError("wifi_real_char.sh printed no CHAR VERDICT line")
    for fam in ("v4", "v6"):
        if "rule" not in out[fam]:
            raise ValueError(f"wifi_real_char.sh printed no rule line for {fam}")
    return out


def char_problem(char: dict) -> str | None:
    """Why the session must not start: the characterisation did not pass both families."""
    if char.get("verdict") != "PASS":
        why = "; ".join(f"{f}: {char[f]['rule'].get('verdict')}" for f in ("v4", "v6"))
        return (f"characterisation FAIL ({why}): no wifi-real run before the numbers are reviewed "
                "(docs/findings/wifi_real.md, characterisation rule)")
    for fam in ("v4", "v6"):
        r = char[fam]["rule"]
        if r.get("verdict") != "PASS" or not re.fullmatch(_NUM, str(r.get("excess_ms", ""))):
            return f"characterisation: {fam} has no passing rule line with an excess"
    return None


def excess_ms(char: dict) -> dict[str, float]:
    """E per family (ms): the characterised median excess over the ctl veth (link_excess_ms)."""
    return {fam: float(char[fam]["rule"]["excess_ms"]) for fam in ("v4", "v6")}


def char_static(char: dict) -> dict[str, str]:
    """Flat link.static keys for the session's characterisation (strings, as the rest of link.static)."""
    out = {"char_verdict": char["verdict"], "char_measured_utc": char.get("measured_utc", "")}
    for fam in ("v4", "v6"):
        for part in ("radio", "ctl", "idle"):
            for k, v in (char[fam].get(part) or {}).items():
                out[f"char_{fam}_{part}_{k}"] = v
        for k, v in char[fam]["rule"].items():
            out[f"char_{fam}_rule_{k}"] = v
    return out


def effective_target(nominal, excess: float):
    """A point verify target on this link: nominal + E to 0.1 ms; 'blackhole' is unchanged. Band targets
    (dicts) are not used on this link and are refused. wifi_real.sh hlr_target_plus computes the same."""
    if nominal == "blackhole":
        return "blackhole"
    if isinstance(nominal, bool) or not isinstance(nominal, (int, float)):
        raise ValueError(f"wifi-real verify targets are numbers or 'blackhole', got {nominal!r}")
    return round(nominal + excess, 1)


def effective_targets(nominal: tuple, excess: dict[str, float]) -> tuple:
    return effective_target(nominal[0], excess["v4"]), effective_target(nominal[1], excess["v6"])


def cmd_verify(targets: tuple, nominal: tuple, verify_arg) -> list[str]:
    """wifi_real_verify.sh up with the effective targets and the nominal ones (the latter decide which
    family is at the baseline, for the isolation check). verify_arg is orchestrate.verify_arg."""
    return [str(VERIFY), "up", verify_arg(targets[0]), verify_arg(targets[1]),
            "--nominal", verify_arg(nominal[0]), verify_arg(nominal[1])]


def cmd_verify_reachability() -> list[str]:
    """wifi_real_verify.sh up without targets: the testbed checks and reachability only (before E exists)."""
    return [str(VERIFY), "up"]


# --- per run ---------------------------------------------------------------------------------------

def parse_air(text: str) -> dict:
    """The "air" line of wifi_real_state.sh -> {"tx_retries": int|None, ...} (NA -> None)."""
    for line in text.splitlines():
        parts = line.split()
        if parts and parts[0] == "air":
            kv = _kv(" ".join(parts[1:]))
            return {k: (int(v) if re.fullmatch(r"\d+", v) else None) for k, v in kv.items() if k != "signal_dbm"} | {
                "signal_dbm": (float(kv["signal_dbm"]) if re.fullmatch(_NUM, kv.get("signal_dbm", "")) else None)}
    return {}


def air_deltas(pre: dict, post: dict) -> dict:
    """Per-run deltas of the AP's station counters over the capture window. None if either side is NA or
    the counter went down (a reset, e.g. after a reassociation, which a link check also catches)."""
    out = {}
    for key, src in _AIR_SOURCE.items():
        a, b = pre.get(src), post.get(src)
        out[key] = b - a if isinstance(a, int) and isinstance(b, int) and b >= a else None
    return out


def snapshot(text: str) -> dict:
    """wifi_lab.parse_snapshot plus the air counters."""
    snap = wifi_lab.parse_snapshot(text)
    snap["air"] = parse_air(text)
    return snap


def checks(pre: dict, post: dict) -> dict:
    """The per-run link checks: wifi-hwsim's five, for the wifi-real phys."""
    return wifi_lab.checks(pre, post, phys=PHYS)


def link_block(static: dict, excess: dict[str, float], pre_text: str, post_text: str) -> dict:
    pre, post = snapshot(pre_text), snapshot(post_text)
    return {"type": WIFI_REAL, "label": LINK_LABEL, "limitation": LIMITATION, "static": static,
            "link_excess_ms": {f: excess[f] for f in ("v4", "v6")},
            "pre_capture": pre, "post_capture": post, "band_deltas": wifi_lab.band_deltas(pre, post),
            "air": air_deltas(pre["air"], post["air"]), "checks": checks(pre, post)}


# --- session start ---------------------------------------------------------------------------------

def driver_problem(static: dict) -> str | None:
    bad = {k: static.get(k) for k, want in DRIVERS.items() if static.get(k) != want}
    return None if not bad else f"radio driver is not the testbed's ({DRIVERS}): {bad}"


def kernel_problem(running: str) -> str | None:
    if running == KERNEL:
        return None
    return (f"kernel is {running}, the wifi-real campaign runs on {KERNEL} only (the kernel wifi-sim ran on): "
            "boot it from GRUB")
