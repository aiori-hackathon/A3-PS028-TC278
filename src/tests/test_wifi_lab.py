"""The wifi-hwsim lab variant, without sudo, radios or network: script syntax, the per-family netem
command lines (tc stubbed), the text parsers, the daemon configs, the hwsim netlink encoding, and the
orchestrator-side link block. The veth lab's commands are pinned in test_lab_lib.py and must not change.
"""

import re
import struct
import subprocess
from pathlib import Path

import pytest

from analysis import validate_record
from runner import wifi_lab
from runner.child_env import child_env

REPO = Path(__file__).resolve().parents[2]
LAB = REPO / "src" / "lab"
WIFI_SCRIPTS = ["wifi_state.sh", "wifi_char.sh", "wifi_diag_capture.sh", "hwsim_netns_check.sh", "wifi_isoref.sh"]


def bash(snippet: str, stdin: str = "") -> subprocess.CompletedProcess:
    return subprocess.run(["bash", "-c", f'set -euo pipefail; source "{LAB}/lib.sh"; source "{LAB}/wifi.sh"; {snippet}'],
                          input=stdin, capture_output=True, text=True, env=child_env())


def call(fn: str, *args: str, stdin: str = "") -> subprocess.CompletedProcess:
    """Call a lab function with positional arguments (no quoting needed)."""
    return subprocess.run(["bash", "-c", f'source "{LAB}/lib.sh"; source "{LAB}/wifi.sh"; {fn} "$@"', "_", *args],
                          input=stdin, capture_output=True, text=True, env=child_env())


# --- scripts ---------------------------------------------------------------------------------

@pytest.mark.parametrize("name", WIFI_SCRIPTS + ["wifi.sh", "family_netem.sh", "setup.sh", "teardown.sh", "verify.sh"])
def test_bash_syntax(name):
    out = subprocess.run(["bash", "-n", str(LAB / name)], capture_output=True, text=True)
    assert out.returncode == 0, out.stderr


@pytest.mark.parametrize("name", WIFI_SCRIPTS)
def test_strict_mode_and_root_check(name):
    text = (LAB / name).read_text()
    assert "set -euo pipefail" in text and "need_root" in text


def test_setup_rejects_unknown_link_before_anything():
    # need_root comes first, so as a normal user the script stops there; the argument check is in the text.
    text = (LAB / "setup.sh").read_text()
    assert '--link:wifi) link=wifi-hwsim ;;' in text and 'usage: $0 [--link veth|wifi]' in text
    assert "run sudo src/lab/teardown.sh before setting up" in text   # never switch variants in place


def test_hostapd_config_never_sets_a_country_and_never_rekeys():
    out = bash("hl_hostapd_conf")
    assert out.returncode == 0, out.stderr
    conf = out.stdout
    keys = {ln.split("=", 1)[0] for ln in conf.splitlines() if "=" in ln and not ln.startswith("#")}
    assert "country_code" not in keys and "ieee80211d" not in keys   # the regulatory domain is global
    for line in ("interface=hl-wap", "channel=1", "hw_mode=g", "wpa=2", "rsn_pairwise=CCMP",
                 "wpa_group_rekey=0", "wpa_ptk_rekey=0", "skip_inactivity_poll=1", "ieee80211n=1"):
        assert line in conf.splitlines(), line


def test_wpa_supplicant_config_has_no_bgscan_and_one_frequency():
    conf = "\n".join(ln for ln in bash("hl_wpa_conf").stdout.splitlines() if not ln.startswith("#"))
    assert "bgscan" not in conf and "autoscan" not in conf
    assert "freq_list=2412" in conf and "scan_freq=2412" in conf and "ctrl_interface=/run/hl-wifi/wpa_supplicant" in conf


def test_wpa_supplicant_never_on_dbus():
    text = (LAB / "wifi.sh").read_text()
    start = text.index("wpa_supplicant -B")
    assert " -u" not in text[start:start + 200]


def test_radios_are_created_by_name_inside_the_lab():
    text = (LAB / "wifi.sh").read_text()
    assert "modprobe mac80211_hwsim radios=0" in text
    assert 'hl_hwsim_radio "$NS_SERVER" new "$WIFI_PHY_S"' in text
    assert 'iw phy "$WIFI_PHY_C" set netns name "$NS_CLIENT"' in text


# --- per-family netem (family_netem.sh), tc stubbed -------------------------------------------

def test_fam_plumb_commands():
    out = bash('tc() { :; }; hl_fam_plumb hl-server hl-wap hl-ifbw netem delay 10ms')
    assert out.returncode == 0, out.stderr
    pm = " ".join(["0"] * 16)
    tree = lambda dev: [  # noqa: E731
        f"+ tc -n hl-server qdisc replace dev {dev} root handle 1: prio bands 3 priomap {pm}",
        f"+ tc -n hl-server qdisc replace dev {dev} parent 1:1 handle 10: pfifo",
        f"+ tc -n hl-server qdisc replace dev {dev} parent 1:2 handle 20: netem delay 10ms",
        f"+ tc -n hl-server qdisc replace dev {dev} parent 1:3 handle 30: netem delay 10ms",
        f"+ tc -n hl-server filter add dev {dev} parent 1: protocol ip prio 1 matchall classid 1:2",
        f"+ tc -n hl-server filter add dev {dev} parent 1: protocol ipv6 prio 2 matchall classid 1:3",
    ]
    assert out.stdout.splitlines() == tree("hl-wap") + tree("hl-ifbw") + [
        "+ tc -n hl-server qdisc add dev hl-wap handle ffff: ingress",
        "+ tc -n hl-server filter add dev hl-wap parent ffff: protocol all prio 1 matchall action mirred egress redirect dev hl-ifbw",
    ]


def test_fam_set_touches_only_that_family_band_on_both_devices():
    out = bash("tc() { :; }; hl_fam_set hl-server hl-wap hl-ifbw v6 netem delay 310ms; "
               "hl_fam_set hl-server hl-wap hl-ifbw v4 netem delay 10ms loss 100%")
    assert out.stdout.splitlines() == [
        "+ tc -n hl-server qdisc replace dev hl-wap parent 1:3 handle 30: netem delay 310ms",
        "+ tc -n hl-server qdisc replace dev hl-ifbw parent 1:3 handle 30: netem delay 310ms",
        "+ tc -n hl-server qdisc replace dev hl-wap parent 1:2 handle 20: netem delay 10ms loss 100%",
        "+ tc -n hl-server qdisc replace dev hl-ifbw parent 1:2 handle 20: netem delay 10ms loss 100%",
    ]
    assert call("hl_fam_set", "hl-server", "hl-wap", "hl-ifbw", "ctl", "netem").returncode == 2


@pytest.mark.parametrize("args,band", [("v6 10 100", "parent 1:3 handle 30: netem delay 10ms loss 100%"),
                                       ("v4 310 0", "parent 1:2 handle 20: netem delay 310ms"),
                                       ("v6 72.5 0 50", "parent 1:3 handle 30: netem delay 72.5ms 50ms distribution normal")])
def test_set_link_on_wifi_uses_the_same_netem_arguments_in_the_family_band(args, band):
    out = bash(f"tc() {{ :; }}; hl_link_type() {{ echo wifi-hwsim; }}; hl_set_link {args}")
    assert out.returncode == 0, out.stderr
    assert out.stdout.splitlines() == [f"+ tc -n hl-server qdisc replace dev hl-wap {band}",
                                       f"+ tc -n hl-server qdisc replace dev hl-ifbw {band}"]


def test_set_link_on_veth_is_unchanged_when_the_type_is_veth():
    out = bash("tc() { :; }; hl_link_type() { echo veth; }; hl_set_link v6 10 100")
    assert out.stdout.splitlines() == [
        "+ tc -n hl-server qdisc replace dev hl-v6s root netem delay 10ms loss 100%",
        "+ tc -n hl-server qdisc replace dev hl-ifb6 root netem delay 10ms loss 100%",
    ]


def test_set_link_validates_before_dispatch():
    out = bash("tc() { :; }; hl_link_type() { echo wifi-hwsim; }; hl_set_link v6 1.25 0")
    assert out.returncode == 2 and "+ tc" not in out.stdout


TC_S = """qdisc prio 1: root refcnt 5 bands 3 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
 Sent 9000 bytes 60 pkt (dropped 10, overlimits 0 requeues 0)
 backlog 196b 2p requeues 0
qdisc pfifo 10: parent 1:1 limit 1000p
 Sent 0 bytes 0 pkt (dropped 0, overlimits 0 requeues 0)
 backlog 0b 0p requeues 0
qdisc netem 20: parent 1:2 limit 1000 delay 10ms
 Sent 4200 bytes 40 pkt (dropped 0, overlimits 0 requeues 0)
 backlog 98b 1p requeues 0
qdisc netem 30: parent 1:3 limit 1000 delay 10ms loss 100%
 Sent 2000 bytes 20 pkt (dropped 10, overlimits 0 requeues 0)
 backlog 98b 1p requeues 0
"""


def test_fam_counts_sent_plus_dropped_plus_backlog():
    out = bash("hl_fam_counts", TC_S)
    assert out.stdout.strip() == "default=0 v4=41 v6=31"


def test_fam_counts_missing_band_fails():
    out = bash("hl_fam_counts", "qdisc noqueue 0: root refcnt 2\n Sent 0 bytes 0 pkt (dropped 0, overlimits 0 requeues 0)\n")
    assert out.returncode == 1 and "bands_missing" in out.stdout


@pytest.mark.parametrize("fam,sent,before,after,ok", [
    ("v4", "10", "default=0 v4=0 v6=5", "default=0 v4=10 v6=5", True),
    ("v4", "10", "default=0 v4=0 v6=5", "default=0 v4=9 v6=5", False),      # a request missing from the band
    ("v4", "10", "default=0 v4=0 v6=5", "default=0 v4=10 v6=6", False),     # an IPv6 packet in the window
    ("v6", "10", "default=3 v4=0 v6=0", "default=4 v4=0 v6=10", False),     # something in the default band
    ("v6", "0", "default=0 v4=7 v6=0", "default=0 v4=7 v6=0", True),        # AP side of a blackhole: no replies
    ("v6", "10", "default=0 v4=7 v6=0", "default=0 v4=7 v6=12", True),      # more than the minimum is fine
])
def test_fam_class_check(fam, sent, before, after, ok):
    out = call("hl_fam_class_check", "ifb", fam, sent, before, after)
    assert (out.returncode == 0) == ok, out.stdout
    assert out.stdout.startswith("PASS " if ok else "FAIL ")
    assert "default_band_delta=" in out.stdout


@pytest.mark.parametrize("kinds,ok", [("noqueue", True), ("mq fq_codel fq_codel fq_codel fq_codel", True),
                                      ("pfifo_fast", True), ("netem", False), ("mq netem", False),
                                      ("tbf", False), ("", False)])
def test_client_qdisc_allow_list(kinds, ok):
    assert (call("hl_client_qdisc_ok", kinds).returncode == 0) == ok


def test_qdisc_kinds_and_drops():
    text = ("qdisc mq 0: root\n Sent 10 bytes 2 pkt (dropped 3, overlimits 0 requeues 1)\n backlog 0b 0p requeues 1\n"
            "qdisc fq_codel 0: parent :1 limit 10240p\n Sent 6 bytes 1 pkt (dropped 2, overlimits 4 requeues 1)\n"
            " backlog 0b 0p requeues 1\n"
            "qdisc fq_codel 0: parent :2 limit 10240p\n Sent 4 bytes 1 pkt (dropped 1, overlimits 0 requeues 0)\n"
            " backlog 60b 1p requeues 0\n")
    assert bash("hl_qdisc_kinds", text).stdout.strip() == "mq fq_codel fq_codel"
    # the mq root's counters are the sum of its children, so they are not counted again
    assert bash("hl_qdisc_drops", text).stdout.strip() == "drops=3 requeues=1 overlimits=4 backlog_pkts=1"
    noq = "qdisc noqueue 0: root refcnt 2 \n Sent 0 bytes 0 pkt (dropped 0, overlimits 0 requeues 0) \n backlog 0b 0p requeues 0\n"
    assert bash("hl_qdisc_drops", noq).stdout.strip() == "drops=0 requeues=0 overlimits=0 backlog_pkts=0"


# --- association parsers (wifi.sh) -----------------------------------------------------------

STATION_DUMP = """Station 02:68:6c:0a:00:01 (on hl-wap)
\tinactive time:\t120 ms
\trx bytes:\t5000
\tauthorized:\tyes
\tauthenticated:\tyes
\tassociated:\tyes
\tconnected time:\t42 seconds
"""


def test_station_dump():
    assert bash("hl_station_dump", STATION_DUMP).stdout.strip() == \
        "station mac=02:68:6c:0a:00:01 connected_time_s=42 authorized=yes associated=yes"
    assert bash("hl_station_dump", "").stdout == ""


def test_wpa_status_and_power_save():
    st = "bssid=02:68:6c:0a:00:02\nfreq=2412\nssid=hl-lab\nid=0\nmode=station\npairwise_cipher=CCMP\n" \
         "group_cipher=CCMP\nkey_mgmt=WPA2-PSK\nwpa_state=COMPLETED\nip_address=192.0.2.1\n"
    assert bash("hl_wpa_status", st).stdout.strip() == ("sta wpa_state=COMPLETED bssid=02:68:6c:0a:00:02 freq=2412 "
                                                        "ssid=hl-lab key_mgmt=WPA2-PSK pairwise_cipher=CCMP")
    assert bash("hl_power_save", "Power save: off\n").stdout.strip() == "off"
    assert bash("hl_power_save", "").stdout.strip() == "NA"


# --- hwsim netlink (hwsim_radio.py) ----------------------------------------------------------

def _hwsim():
    import importlib.util
    spec = importlib.util.spec_from_file_location("hwsim_radio", LAB / "hwsim_radio.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_hwsim_message_encoding():
    h = _hwsim()
    attrs = h.nla_str(h.HWSIM_ATTR_RADIO_NAME, "hl-phyap") + h.nla(h.HWSIM_ATTR_NO_VIF)
    # name: 4-byte header + 9 bytes ("hl-phyap\0") padded to 16; NO_VIF flag: header only
    assert attrs[:4] == struct.pack("=HH", 13, 17) and attrs[4:13] == b"hl-phyap\0" and len(attrs) == 16 + 4
    assert attrs[16:] == struct.pack("=HH", 4, 18)
    msg = h.genl_msg(0x20, h.HWSIM_CMD_NEW_RADIO, 1, attrs, h.NLM_F_REQUEST | h.NLM_F_ACK, 7)
    length, fam, flags, seq, pid = struct.unpack_from("=IHHII", msg)
    assert (length, fam, flags, seq, pid) == (len(msg), 0x20, 5, 7, 0)
    assert msg[16:20] == struct.pack("=BBH", 4, 1, 0)


def test_hwsim_reply_decoding():
    h = _hwsim()
    payload = struct.pack("=BBH", 6, 1, 0) + h.nla(h.HWSIM_ATTR_RADIO_ID, struct.pack("=I", 3)) + \
        h.nla_str(h.HWSIM_ATTR_RADIO_NAME, "hl-physta")
    buf = struct.pack("=IHHII", 16 + len(payload), 0x20, 2, 9, 0) + payload
    buf += struct.pack("=IHHII", 20, h.NLMSG_DONE, 2, 9, 0) + struct.pack("=i", 0)
    msgs = h.parse_messages(buf)
    assert [(t, s) for t, s, _ in msgs] == [(0x20, 9), (h.NLMSG_DONE, 9)]
    assert h.radio_from_attrs(h.parse_attrs(msgs[0][2][4:])) == {"id": 3, "name": "hl-physta"}
    assert h.error_code(struct.pack("=i", -17)) == -17


@pytest.mark.parametrize("name,ok", [("hl-phyap", True), ("hl-physta", True), ("phy0", False),
                                     ("wlp1s0", False), ("hl-" + "x" * 40, False), ("hl-a b", False)])
def test_hwsim_names_are_lab_only(name, ok):
    h = _hwsim()
    if ok:
        assert h.check_name(name) == name
    else:
        with pytest.raises(ValueError):
            h.check_name(name)


# --- orchestrator side: snapshot parsing and the link block ----------------------------------

SNAP_PRE = """ap_counts default=0 v4=100 v6=50
ifb_counts default=0 v4=110 v6=60
client_qdisc kinds=noqueue
client_qdisc_stats drops=0 requeues=0 overlimits=0 backlog_pkts=0
station mac=02:68:6c:0a:00:01 connected_time_s=40 authorized=yes associated=yes
power_save state=off
rfkill phy=hl-phyap rfkill=rfkill7 name=hl-phyap soft=unblocked hard=unblocked
rfkill phy=hl-physta rfkill=rfkill8 name=hl-physta soft=unblocked hard=unblocked
"""
SNAP_POST = SNAP_PRE.replace("v4=100", "v4=106").replace("v6=60", "v6=63").replace("connected_time_s=40", "connected_time_s=42")


def test_parse_snapshot_and_deltas():
    pre = wifi_lab.parse_snapshot(SNAP_PRE)
    assert pre["ap_counts"] == {"default": 0, "v4": 100, "v6": 50}
    assert pre["client_qdisc"] == {"kinds": ["noqueue"]} and pre["power_save"] == "off"
    assert pre["stations"] == [{"mac": "02:68:6c:0a:00:01", "connected_time_s": 40, "authorized": "yes",
                                "associated": "yes"}]
    b = wifi_lab.link_block({"link": "wifi-hwsim"}, SNAP_PRE, SNAP_POST)
    assert b["band_deltas"] == {"ap": {"default": 0, "v4": 6, "v6": 0}, "ifb": {"default": 0, "v4": 0, "v6": 3}}
    assert b["checks"] == {"default_band_quiet": True, "client_qdisc_clean": True, "no_reassociation": True,
                           "power_save_off": True, "rfkill_unblocked": True}
    assert b["type"] == "wifi-hwsim" and b["label"] == "Simulated 802.11 (mac80211_hwsim)"


@pytest.mark.parametrize("change,check", [
    (("ifb_counts default=0", "ifb_counts default=2"), "default_band_quiet"),
    (("drops=0 requeues", "drops=1 requeues"), "client_qdisc_clean"),
    (("connected_time_s=42", "connected_time_s=1"), "no_reassociation"),
    (("state=off", "state=on"), "power_save_off"),
])
def test_link_checks_fail(change, check):
    post = SNAP_POST.replace(*change)
    checks = wifi_lab.link_block({}, SNAP_PRE, post)["checks"]
    assert checks[check] is False and sum(not v for v in checks.values()) == 1


def test_two_stations_is_not_a_clean_association():
    post = SNAP_POST + "station mac=02:00:00:00:00:09 connected_time_s=1 authorized=yes associated=yes\n"
    assert wifi_lab.link_block({}, SNAP_PRE, post)["checks"]["no_reassociation"] is False


def test_parse_static_keeps_the_rest_of_the_line():
    s = wifi_lab.parse_static("link=wifi-hwsim\nmedium=mac80211_hwsim in-kernel, no wmediumd\nNot a pair\nfreq_mhz=2412\n")
    assert s == {"link": "wifi-hwsim", "medium": "mac80211_hwsim in-kernel, no wmediumd", "freq_mhz": "2412"}


def test_pilot_picks_out_isolation_and_class_lines():
    from runner.wifi_pilot import wifi_lines
    out = ("PASS RTT v4 median_ms=20.3\nPASS isolation v4 unimpaired while the other family is at 620: median_ms=20.3\n"
           "PASS class ifb v4 window: v4_band_delta=10 v6_band_delta=0 default_band_delta=0\n"
           "FAIL class ap v6 window: v6_band_delta=0 v4_band_delta=1 default_band_delta=0 (packets in the v4 band during the v6 window)\n")
    w = wifi_lines(out)
    assert [e["verdict"] for e in w["isolation"]] == ["PASS"]
    assert [e["verdict"] for e in w["class"]] == ["PASS", "FAIL"]


# --- pilot review fixes (5 Dec 2026): radio driver, settle, labels, link metadata, verify down -----

def stubbed(tmp_path: Path, snippet: str, stubs: dict[str, str], stdin: str = "",
            extra_env: dict | None = None) -> subprocess.CompletedProcess:
    """Run a lab snippet with stub commands first on PATH (each stub is a bash script body)."""
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    for name, body in stubs.items():
        f = bindir / name
        f.write_text("#!/usr/bin/env bash\n" + body + "\n")
        f.chmod(0o755)
    env = child_env()
    env["PATH"] = f"{bindir}:{env.get('PATH', '/usr/bin:/bin')}"
    env.update(extra_env or {})
    return subprocess.run(["bash", "-c", f'set -euo pipefail; source "{LAB}/lib.sh"; source "{LAB}/wifi.sh"; {snippet}'],
                          input=stdin, capture_output=True, text=True, env=env)


IP_STUB = '''echo "$*" >> "$STUB_LOG"
if [[ "$*" == "netns exec hl-server "*" readlink /sys/class/ieee80211/hl-phyap/device/driver" ]]; then
    echo ../../../../bus/platform/drivers/mac80211_hwsim
elif [[ "$*" == "netns exec hl-client "*" ethtool -i hl-wsta" ]]; then
    printf 'driver: mac80211_hwsim\\nversion: 7.0.0-43-generic\\nbus-info: \\n'
else
    exit 1
fi'''


def test_phy_driver_is_read_inside_the_phys_namespace(tmp_path):
    # /sys/class/ieee80211 is namespace-tagged: the host's sysfs never lists a lab phy (the pilot's
    # "got 'none'"), so the driver must be read through ip netns exec, which mounts the namespace's sysfs.
    log = tmp_path / "ip.log"
    out = stubbed(tmp_path, "hl_phy_driver hl-server hl-phyap; hl_phy_driver hl-client hl-physta",
                  {"ip": IP_STUB}, extra_env={"STUB_LOG": str(log)})
    assert out.returncode == 0, out.stderr
    assert out.stdout.splitlines() == ["mac80211_hwsim", ""]      # a phy not in that namespace: empty, never a guess
    assert log.read_text().splitlines()[0].startswith("netns exec hl-server env -i PATH=")
    for name in ("verify.sh", "wifi_state.sh"):
        text = (LAB / name).read_text()
        assert 'hl_phy_driver "$phy")' not in text and 'hl_phy_driver "$WIFI_PHY_' not in text
    assert 'hl_phy_driver "$ns" "$phy"' in (LAB / "verify.sh").read_text()
    st = (LAB / "wifi_state.sh").read_text()
    assert 'hl_phy_driver "$NS_SERVER" "$WIFI_PHY_S"' in st and 'hl_phy_driver "$NS_CLIENT" "$WIFI_PHY_C"' in st


def test_interface_driver_from_ethtool(tmp_path):
    out = stubbed(tmp_path, "hl_if_driver hl-client hl-wsta; hl_if_driver hl-server hl-wap", {"ip": IP_STUB},
                  extra_env={"STUB_LOG": str(tmp_path / "ip.log")})
    assert out.stdout.splitlines() == ["mac80211_hwsim", "NA"]


def test_class_check_says_what_the_counters_show():
    out = call("hl_fam_class_check", "ifb", "v4", "10", "default=0 v4=0 v6=0", "default=0 v4=10 v6=2")
    assert out.returncode == 1
    assert out.stdout.strip().endswith("(packets in the v6 band during the v4 window)")
    out = call("hl_fam_class_check", "ap", "v4", "0", "default=0 v4=0 v6=0", "default=2 v4=10 v6=0")
    assert out.stdout.strip().endswith("(packets in the default band during the v4 window)")
    assert "v4 packets in" not in (LAB / "family_netem.sh").read_text()


TC_COUNTS_STUB = '''n=$(cat "$STUB_N" 2>/dev/null || echo 0); n=$((n + 1)); echo "$n" > "$STUB_N"
v6=$(( n <= 2 * STUB_CHANGES ? n / 2 : STUB_CHANGES ))
printf 'qdisc pfifo 10: parent 1:1 limit 1000p\\n Sent 0 bytes 0 pkt (dropped 0, overlimits 0 requeues 0)\\n backlog 0b 0p requeues 0\\n'
printf 'qdisc netem 20: parent 1:2 limit 1000 delay 10ms\\n Sent 0 bytes 0 pkt (dropped 0, overlimits 0 requeues 0)\\n backlog 0b 0p requeues 0\\n'
printf 'qdisc netem 30: parent 1:3 limit 1000 delay 10ms\\n Sent 0 bytes %d pkt (dropped 0, overlimits 0 requeues 0)\\n backlog 0b 0p requeues 0\\n' "$v6"'''


@pytest.mark.parametrize("changes,quiet,timeout,ok", [(0, "2", "10", True), (3, "2", "10", True), (30, "2", "3", False)])
def test_settle_waits_for_quiet_band_counters(tmp_path, changes, quiet, timeout, ok):
    out = stubbed(tmp_path, f'sleep() {{ :; }}; hl_fam_settle hl-server hl-wap hl-ifbw {quiet} {timeout}',
                  {"tc": TC_COUNTS_STUB}, extra_env={"STUB_N": str(tmp_path / "n"), "STUB_CHANGES": str(changes),
                                                    "HL_FAM_SETTLE_POLL_S": "0.5"})
    assert (out.returncode == 0) == ok, out.stdout + out.stderr
    lines = out.stdout.splitlines()
    if ok:
        assert lines[-1].startswith("settled: band counters unchanged for 2 s")
        assert sum(ln.startswith("settle: t=") for ln in lines) >= 1 + (changes > 0)   # every change is printed
    else:
        assert "not quiet for 3 s within 3 s" in out.stderr or "not quiet for 2 s within 3 s" in out.stderr


def test_setup_settles_the_wifi_link_before_its_first_verify():
    text = (LAB / "setup.sh").read_text()
    settle = text.index('hl_fam_settle "$NS_SERVER" "$WIFI_IF_S" "$WIFI_IFB" "$WIFI_SETTLE_QUIET_S" "$WIFI_SETTLE_TIMEOUT_S"')
    assert settle < text.index('exec "$HL_LAB_DIR/verify.sh" up')
    assert 'if [[ $link == wifi-hwsim && ${3:-} == --no-settle && $# == 3 ]]' in text   # wifi only, diagnostics only
    env = (LAB / "lab.env").read_text()
    assert "WIFI_SETTLE_QUIET_S=10" in env and "WIFI_SETTLE_TIMEOUT_S=60" in env


def test_diagnostic_capture_reproduces_the_pilot_start():
    text = (LAB / "wifi_diag_capture.sh").read_text()
    assert '"$HL_LAB_DIR/setup.sh" --link wifi --no-settle' in text
    assert "--immediate-mode" in text and "tcpdump -i any" in text and "captures/diag/" in text
    assert "teardown.sh\"" not in text and "ip netns del" not in text      # it leaves the lab for teardown.sh


IW_LINK = """Connected to 02:68:6c:0a:00:02 (on hl-wsta)
\tSSID: hl-lab
\tfreq: 2412.0
\tRX: 1234 bytes (10 packets)
\tTX: 999 bytes (9 packets)
\tsignal: -30 dBm
\trx bitrate: 65.0 MBit/s MCS 7
\ttx bitrate: 1.0 MBit/s
"""


def test_bitrates_and_what_the_ap_negotiated():
    assert bash("hl_bitrates sta_link", IW_LINK).stdout.splitlines() == \
        ["sta_link_tx_bitrate=1.0 MBit/s", "sta_link_rx_bitrate=65.0 MBit/s MCS 7"]
    assert bash("hl_bitrates ap_station", "").stdout.splitlines() == ["ap_station_tx_bitrate=NA", "ap_station_rx_bitrate=NA"]
    all_sta = ("02:68:6c:0a:00:01\nflags=[AUTH][ASSOC][AUTHORIZED][WMM][HT]\naid=1\ncapability=0x401\n"
               "supported_rates=82 84 8b 96 0c 12 18 24 30 48 60 6c\nht_caps_info=0x116e\nconnected_time=40\n")
    assert bash("hl_ap_sta", all_sta).stdout.splitlines() == [
        "ap_sta_flags=[AUTH][ASSOC][AUTHORIZED][WMM][HT]", "ap_sta_ht_negotiated=yes", "ap_sta_ht_caps_info=0x116e",
        "ap_sta_supported_rates=82 84 8b 96 0c 12 18 24 30 48 60 6c"]
    assert bash("hl_ap_sta", "flags=[AUTH][ASSOC][AUTHORIZED][WMM]\n").stdout.splitlines()[1] == "ap_sta_ht_negotiated=no"
    assert bash("hl_ap_sta", "").stdout.splitlines()[1] == "ap_sta_ht_negotiated=NA"


def test_static_state_separates_configured_from_negotiated():
    text = (LAB / "wifi_state.sh").read_text()
    for key in ("configured_channel=", "configured_standard=", "configured_security=", "airtime_model=none"):
        assert key in text
    assert 'echo "standard=' not in text and 'echo "channel=' not in text and "printf \"tx_bitrate=" not in text
    assert "hl_bitrates sta_link" in text and "hl_bitrates ap_station" in text and "| hl_ap_sta" in text


def test_records_and_sessions_refuse_a_blank_driver():
    good = {"phy_ap_driver": "mac80211_hwsim", "phy_sta_driver": "mac80211_hwsim"}
    assert wifi_lab.driver_problem(good) is None
    assert "phy_ap_driver" in wifi_lab.driver_problem({**good, "phy_ap_driver": ""})
    assert "phy_sta_driver" in wifi_lab.driver_problem({"phy_ap_driver": "mac80211_hwsim"})


LEFTOVER_STUBS = {"iw": 'echo "Wiphy phy0"', "pgrep": "exit 1"}


def _leftovers(tmp_path, stubs=None, make=()):
    cls, dbg, run = tmp_path / "hwsim_class", tmp_path / "debugfs", tmp_path / "run-hl-wifi"
    cls.mkdir()
    dbg.mkdir()
    for kind, name in make:
        {"class": cls, "debugfs": dbg}.get(kind, tmp_path).joinpath(name).mkdir()
    snippet = f'WIFI_RUN_DIR="{run}"; hl_sysfs_driver() {{ echo rtw89_8852be; }}; hl_wifi_leftovers'
    return stubbed(tmp_path, snippet, {**LEFTOVER_STUBS, **(stubs or {})},
                   extra_env={"HL_HWSIM_CLASS_DIR": str(cls), "HL_IEEE80211_DEBUGFS": str(dbg)})


def test_wifi_leftovers_pass_on_a_clean_host(tmp_path):
    out = _leftovers(tmp_path)
    assert out.returncode == 0, out.stderr
    lines = out.stdout.splitlines()
    assert [ln.split()[0] for ln in lines] == ["PASS"] * 6 + ["INFO"]
    assert lines[-1] == "INFO host phys: phy0 (rtw89_8852be)"


@pytest.mark.parametrize("stubs,make,needle", [
    (None, [("class", "hwsim0")], "no hwsim radios in any namespace (1 left"),
    (None, [("debugfs", "hl-physta")], "no hl-phy* phys in any namespace (debugfs: hl-physta)"),
    ({"iw": 'printf "Wiphy phy0\\nWiphy hl-phyap\\n"'}, [], "host: no hl-phy* phys in the host namespace (found: hl-phyap)"),
    (None, [("run", "run-hl-wifi")], "removed"),
    ({"pgrep": 'echo "4242 hostapd -B /run/hl-wifi/hostapd.conf"'}, [], "no lab hostapd or wpa_supplicant running (found"),
])
def test_wifi_leftovers_fail_on_each_kind_of_leftover(tmp_path, stubs, make, needle):
    out = _leftovers(tmp_path, stubs, make)
    fails = [ln for ln in out.stdout.splitlines() if ln.startswith("FAIL ")]
    assert len(fails) == 1 and needle in fails[0], out.stdout


def test_verify_down_always_runs_the_wifi_checks():
    text = (LAB / "verify.sh").read_text()
    down = text[text.index("verify_down() {"):text.index("case $mode in")]
    assert "done < <(hl_wifi_leftovers)" in down and "lsmod" not in down
    # grep -q at the end of a pipeline fails under pipefail when the writer dies of SIGPIPE: that is how
    # `lsmod | grep -q '^mac80211_hwsim '` skipped every wifi check after the pilot's teardown.
    for name in ("verify.sh", "wifi.sh", "family_netem.sh", "setup.sh", "teardown.sh", "wifi_state.sh"):
        for ln in (LAB / name).read_text().splitlines():
            assert not re.search(r"\|\s*grep\s+-[A-Za-z]*q", ln), (name, ln)


def test_namespace_deletion_check_uses_scratch_names_and_cleans_up():
    text = (LAB / "hwsim_netns_check.sh").read_text()
    assert "NS=hl-hwsimchk PHY=hl-phychk IF=hl-wchk" in text
    assert "trap cleanup EXIT" in text and "ip -o monitor link" in text and "iw event -t" in text
    assert "journalctl -u NetworkManager" in text
    assert "radios=" not in text.replace("radios=0)", "")      # never creates module radios in the host


# --- isolation check, revised after the pilot: own same-session C0 reference, 50 pings -------------

NOW = "median_ms=20.80 min_ms=20.40 max_ms=21.60 loss_pct=0 sent=50 received=50 errors=0 sd_ms=0.31"
REF = "median_ms=20.75 min_ms=20.30 max_ms=21.50 loss_pct=0 sent=50 received=50 errors=0 sd_ms=0.33"


@pytest.mark.parametrize("now,ref,ok,needle", [
    (NOW, REF, True, "diff_ms=+0.05 tol_ms=1"),
    (NOW.replace("20.80", "21.75"), REF, True, "diff_ms=+1.00"),                 # exactly the tolerance
    (NOW.replace("20.80", "21.80"), REF, False, "diff_ms=+1.05"),
    (NOW.replace("20.80", "19.70"), REF, False, "diff_ms=-1.05"),
    (NOW, "", False, "no same-session C0 reference"),
    ("median_ms=NA min_ms=NA max_ms=NA loss_pct=100 sent=50 received=0 errors=0 sd_ms=NA", REF, False, "(no median)"),
    ("error=no_ping_summary", REF, False, "(no median)"),
])
def test_isolation_compares_with_the_sessions_own_c0(now, ref, ok, needle):
    out = call("hl_iso_check", "v4", "620", now, ref, "2026-12-05T18:00:00Z", "1")
    assert (out.returncode == 0) == ok, out.stdout
    line = out.stdout.strip()
    assert line.startswith("PASS " if ok else "FAIL ") and needle in line
    assert line.split(" ", 1)[1].startswith("isolation v4 unimpaired while the other family is at 620: ")
    if ref:
        assert "c0_ref_median_ms=20.75 c0_ref_n=50 c0_ref_utc=2026-12-05T18:00:00Z" in line


def test_isolation_reference_file(tmp_path):
    f = tmp_path / "isolation_ref"
    f.write_text(f"label=20261205T180000Z\nmeasured_utc=2026-12-05T18:00:00Z\nv4 {REF}\nv6 {NOW}\n")
    get = lambda k: call("hl_isoref_get", k, str(f)).stdout.strip()   # noqa: E731
    assert get("v4") == REF and get("v6") == NOW
    assert get("measured_utc") == "2026-12-05T18:00:00Z" and get("label") == "20261205T180000Z"
    assert call("hl_isoref_get", "v4", str(tmp_path / "missing")).stdout == ""


def test_isolation_pings_use_the_lab_env_count(tmp_path):
    env = (LAB / "lab.env").read_text()
    assert "WIFI_ISOLATION_PINGS=50" in env and "WIFI_ISOLATION_INTERVAL_S=0.1" in env and "WIFI_ISOLATION_TOL_MS=1" in env
    ping_out = "".join(f"64 bytes from 192.0.2.2: icmp_seq={i} ttl=64 time=20.{i % 10} ms\n" for i in range(1, 51))
    ping_out += "\n50 packets transmitted, 50 received, 0% packet loss, time 4950ms\n"
    stub = f'echo "$*" > "$STUB_LOG"; cat <<"EOF"\n{ping_out}EOF'
    out = stubbed(tmp_path, "hl_iso_ping 4 192.0.2.2", {"ip": stub}, extra_env={"STUB_LOG": str(tmp_path / "ip.log")})
    assert out.returncode == 0, out.stderr
    assert "sent=50 received=50" in out.stdout and "sd_ms=" in out.stdout
    assert (tmp_path / "ip.log").read_text().strip() == "netns exec hl-client ping -4 -n -c 50 -i 0.1 -W 2 192.0.2.2"


def test_verify_measures_isolation_separately_and_never_against_the_nominal_rtt():
    text = (LAB / "verify.sh").read_text()
    iso = text[text.index("isolation() {"):text.index("# class_check LABEL")]
    assert "hl_iso_ping" in iso and "hl_isoref_get" in iso and "BASELINE_RTT_MS" not in iso
    assert 'isolation v4 4 "$V4_ADDR_S" "$v6_target"' in text and 'isolation v6 6 "$V6_ADDR_S" "$v4_target"' in text


def test_isoref_output_becomes_static_link_keys():
    text = ("== wifi isolation reference (x) ==\n"
            f"ISOREF v4 {REF} PASS\nISOREF v6 {NOW} PASS\nISOREF PASS label=x measured_utc=2026-12-05T18:00:00Z\n")
    s = wifi_lab.parse_isoref(text)
    assert s["isolation_ref_v4_median_ms"] == "20.75" and s["isolation_ref_v6_median_ms"] == "20.80"
    assert s["isolation_ref_v4_sent"] == "50" and s["isolation_ref_utc"] == "2026-12-05T18:00:00Z"
    with pytest.raises(ValueError):
        wifi_lab.parse_isoref(text.replace("ISOREF PASS", "ISOREF FAIL"))
    assert wifi_lab.cmd_isoref("20261205T180000Z")[-1] == "20261205T180000Z"


def test_pilot_measures_its_reference_first():
    from runner import orchestrate as o
    from runner.wifi_pilot import plan
    steps = plan(o.load_scenarios(["S1"], client="curl"), ["S1"], 1)
    assert steps[0][:2] == ("baseline", "isoref") and steps[0][2][0].endswith("wifi_isoref.sh")


def test_teardown_removes_the_isolation_reference():
    files = bash('printf "%s\\n" "${HL_WIFI_FILES[@]}"').stdout.splitlines()
    assert "/run/hl-wifi/isolation_ref" in files


# --- 6 Dec 2026: rfkill (global), NetworkManager, the post-setup packets -----------------------------

# The lab phys' rfkill nodes, as they sit under each phy's device; the ieee80211 directory is
# namespace-tagged, so only ip netns exec (the stub below maps it to FAKE_SYS/<namespace>) can reach them.
RFKILL_IP_STUB = r"""[[ $1 == netns && $2 == exec ]] || exit 1
ns=$3; shift 3
args=()
for a in "$@"; do args+=("${a//\/sys\/class\/ieee80211/$FAKE_SYS/$ns}"); done
exec "${args[@]}"
"""


def _fake_phy(root: Path, ns: str, phy: str, node: str | None, soft="0", hard="0", name=None) -> None:
    d = root / ns / phy
    d.mkdir(parents=True)
    (d / "index").write_text("0\n")
    if node:
        (d / node).mkdir()
        for f, v in (("name", name or phy), ("soft", soft), ("hard", hard), ("state", "1")):
            if v is not None:
                (d / node / f).write_text(v + "\n")


def _rfkill(tmp_path, snippet):
    return stubbed(tmp_path, snippet, {"ip": RFKILL_IP_STUB}, extra_env={"FAKE_SYS": str(tmp_path / "sys")})


def test_rfkill_is_read_from_the_phys_sysfs_in_its_namespace(tmp_path):
    # The pilot of 6 Dec 2026 read "soft=NA hard=NA" for both radios while the link worked: the rfkill CLI
    # in the host namespace cannot resolve /sys/class/rfkill/rfkillN through the tagged ieee80211 dir.
    sysd = tmp_path / "sys"
    _fake_phy(sysd, "hl-server", "hl-phyap", "rfkill7")
    _fake_phy(sysd, "hl-client", "hl-physta", "rfkill8", soft="1")
    out = _rfkill(tmp_path, "hl_rfkill hl-server hl-phyap; hl_rfkill hl-client hl-physta; hl_rfkill hl-server hl-physta")
    assert out.returncode == 0, out.stderr
    assert out.stdout.splitlines() == ["rfkill=rfkill7 name=hl-phyap soft=unblocked hard=unblocked",
                                       "rfkill=rfkill8 name=hl-physta soft=blocked hard=unblocked",
                                       "rfkill=NA name=NA soft=NA hard=NA"]   # wrong namespace: unread, not a guess


@pytest.mark.parametrize("node,soft,hard,expect", [
    (None, "0", "0", "rfkill=NA name=NA soft=NA hard=NA"),                  # no rfkill node
    ("rfkill7", None, "0", "rfkill=rfkill7 name=hl-phyap soft=NA hard=unblocked"),   # a file missing
    ("rfkill7", "2", "0", "rfkill=rfkill7 name=hl-phyap soft=NA hard=unblocked"),    # not 0/1
    ("rfkill7", "0", "1", "rfkill=rfkill7 name=hl-phyap soft=unblocked hard=blocked"),
])
def test_rfkill_read_failures_are_na(tmp_path, node, soft, hard, expect):
    _fake_phy(tmp_path / "sys", "hl-server", "hl-phyap", node, soft=soft, hard=hard)
    assert _rfkill(tmp_path, "hl_rfkill hl-server hl-phyap").stdout.strip() == expect


def test_two_rfkill_nodes_are_not_guessed_between(tmp_path):
    _fake_phy(tmp_path / "sys", "hl-server", "hl-phyap", "rfkill7")
    (tmp_path / "sys" / "hl-server" / "hl-phyap" / "rfkill9").mkdir()
    assert _rfkill(tmp_path, "hl_rfkill hl-server hl-phyap").stdout.strip() == "rfkill=NA name=NA soft=NA hard=NA"


@pytest.mark.parametrize("state,verdict", [
    ("rfkill=rfkill7 name=hl-phyap soft=unblocked hard=unblocked", "PASS"),
    ("rfkill=rfkill7 name=hl-phyap soft=blocked hard=unblocked", "BLOCKED"),
    ("rfkill=rfkill7 name=hl-phyap soft=unblocked hard=blocked", "BLOCKED"),
    ("rfkill=rfkill7 name=hl-phyap soft=NA hard=unblocked", "UNREAD"),
    ("rfkill=NA name=NA soft=NA hard=NA", "UNREAD"),
])
def test_rfkill_verdict_keeps_unread_apart_from_blocked(state, verdict):
    assert bash(f'hl_rfkill_verdict "{state}"').stdout.strip() == verdict


@pytest.mark.parametrize("line", ["rfkill phy=hl-physta rfkill=rfkill8 name=hl-physta soft=unblocked hard=unblocked",
                                  "rfkill phy=hl-phyap rfkill=rfkill7 name=hl-phyap soft=unblocked hard=unblocked"])
@pytest.mark.parametrize("bad", ["soft=blocked hard=unblocked", "soft=unblocked hard=blocked", "soft=NA hard=NA"])
def test_a_blocked_or_unread_radio_fails_the_run(line, bad):
    post = SNAP_POST.replace(line, line.replace("soft=unblocked hard=unblocked", bad))
    b = wifi_lab.link_block({}, SNAP_PRE, post)
    assert b["checks"]["rfkill_unblocked"] is False and sum(not v for v in b["checks"].values()) == 1
    phy = line.split()[1].removeprefix("phy=")
    why = "could not read rfkill state" if "NA" in bad else "blocked"
    assert validate_record.link_problems({"link": b}) == [f"link check failed: rfkill_unblocked ({why}: {phy})"]
    missing = SNAP_PRE.replace(line + "\n", "")
    b2 = wifi_lab.link_block({}, missing, SNAP_POST)
    assert validate_record.link_problems({"link": b2}) == [
        f"link check failed: rfkill_unblocked (could not read rfkill state: {phy})"]


def test_snapshot_keeps_the_rfkill_node_and_name():
    assert wifi_lab.parse_snapshot(SNAP_PRE)["rfkill"]["hl-phyap"] == {
        "rfkill": "rfkill7", "name": "hl-phyap", "soft": "unblocked", "hard": "unblocked"}


def test_verify_and_snapshot_read_rfkill_in_the_phys_namespace():
    v = (LAB / "verify.sh").read_text()
    assert 'drv=$(hl_rfkill "$ns" "$phy")' in v and 'could not read rfkill state' in v
    assert "rfkill blocked (sysfs in $ns" in v
    st = (LAB / "wifi_state.sh").read_text()
    assert 'echo "rfkill phy=$WIFI_PHY_S $(hl_rfkill "$NS_SERVER" "$WIFI_PHY_S")"' in st
    assert 'echo "rfkill phy=$WIFI_PHY_C $(hl_rfkill "$NS_CLIENT" "$WIFI_PHY_C")"' in st
    w = (LAB / "wifi.sh").read_text()
    assert "rfkill --raw" not in w          # the CLI cannot name a lab switch from the host namespace
    assert "link_problems(record)" in (REPO / "src" / "runner" / "orchestrate.py").read_text()


def test_campaign_and_pilot_print_the_operating_rule(capsys):
    from runner import run_matrix
    assert "do not toggle Wi-Fi, airplane mode or any rfkill switch" in wifi_lab.OPERATOR_NOTE
    assert run_matrix.main(["--dry-run", "--link", "wifi"]) == 0
    assert wifi_lab.OPERATOR_NOTE in capsys.readouterr().out
    assert run_matrix.main(["--dry-run"]) == 0
    assert "rfkill" not in capsys.readouterr().out          # the veth plan is unchanged
    pilot = (REPO / "src" / "runner" / "wifi_pilot.py").read_text()
    # mod is wifi_lab for the wifi-hwsim pilot (wifi_real_lab with --link wifi-real)
    assert "print(mod.OPERATOR_NOTE" in pilot and "mod = wifi_real_lab if real else wifi_lab" in pilot


def test_namespace_check_judges_what_networkmanager_manages_not_what_it_logs():
    text = (LAB / "hwsim_netns_check.sh").read_text()
    nm = text[text.index("# NetworkManager: it must manage"):text.index("# cleanup (trap) and final state")]
    assert 'result PASS "NetworkManager manages no' in nm and 'result FAIL "NetworkManager manages no' in nm
    journal = nm[nm.index("journalctl"):]
    assert "result " not in journal and "INFO NetworkManager logged" in journal


# sll2_table.py: a synthetic SLL2 capture with the packet kinds the diagnostic capture found
def _sll2(proto: int, ifindex: int, pkttype: int, payload: bytes, mac=b"\x02\x68\x6c\x0a\x00\x01") -> bytes:
    return struct.pack(">HHIHBB", proto, 0, ifindex, 1, pkttype, 6) + mac + b"\0\0" + payload


def _ip6_mld(src_last: int) -> bytes:
    src = bytes.fromhex("fe8000000000000000686cfffe0a00") + bytes([src_last])   # fe80::68:6cff:fe0a:N
    dst = bytes.fromhex("ff020000000000000000000000000016")
    body = bytes([58, 0, 5, 2, 0, 0, 1, 0]) + bytes([143, 0, 0, 0, 0, 0, 0, 0])
    return bytes([0x60, 0, 0, 0]) + struct.pack(">H", len(body)) + bytes([0, 1]) + src + dst + body


def _pcap(records: list[bytes]) -> bytes:
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 276)
    for i, r in enumerate(records):
        out += struct.pack("<IIII", 1796537411, 100000 * i, len(r), len(r)) + r
    return out


def test_sll2_table_names_interfaces_from_the_lab_ifmap_and_decodes_the_strays(tmp_path):
    import importlib.util
    spec = importlib.util.spec_from_file_location("sll2_table", LAB / "sll2_table.py")
    t = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(t)
    eth = bytes.fromhex("333300000016") + bytes.fromhex("02686c0a0001") + b"\x86\xdd"
    echo4 = bytes([0x45, 0, 0, 28, 0, 0, 0, 0, 64, 1, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2, 8, 0, 0, 0, 0, 0, 0, 0])
    recs = [_sll2(0x86DD, 3, 4, _ip6_mld(2)),                         # AP's own report, out
            _sll2(0x0004, 3, 1, bytes([0x00, 0x01, 0xAF, 0x81, 0x01, 0x00])),   # XID, in-bcast
            _sll2(0x0001, 3, 4, eth + _ip6_mld(1)),                   # AP's re-sent copy, protocol 0x0001
            _sll2(0x86DD, 4, 4, _ip6_mld(1)),                         # on the ifb
            _sll2(0x0800, 3, 0, echo4)]                               # echo: left out by default
    ifmap = t.parse_ifmap("1: lo: <LOOPBACK> ...\n3: hl-wap: <BROADCAST> ...\n4: hl-ifbw: <NOARP> ...\n"
                          "2: hl-ctls@if2: <BROADCAST> ...\n")
    assert ifmap == {1: "lo", 2: "hl-ctls", 3: "hl-wap", 4: "hl-ifbw"}
    lines = t.table(_pcap(recs), ifmap)
    assert len(lines) == 4 and {ln.split()[1] for ln in lines} == {"hl-wap", "hl-ifbw"}   # names from the lab ifmap only
    assert " hl-wap   out " in lines[0] and "fe80::68:6cff:fe0a:2 > ff02::16 HBH ICMPv6 MLDv2 report" in lines[0]
    assert " in-bcast " in lines[1] and "802.2 LLC" in lines[1] and "(XID)" in lines[1]
    assert "proto=0x0001" in lines[2] and "complete Ethernet frame" in lines[2] and "dst 33:33:00:00:00:16" in lines[2]
    assert "MLDv2 report" in lines[2] and lines[3].split()[1] == "hl-ifbw"
    assert len(t.table(_pcap(recs), ifmap, show_all=True)) == 5
    with pytest.raises(ValueError):
        t.table(_pcap(recs)[:20] + struct.pack("<I", 1) + _pcap(recs)[24:], ifmap)   # not SLL2


def test_diagnostic_capture_decodes_per_interface():
    text = (LAB / "wifi_diag_capture.sh").read_text()
    assert '"$HL_LAB_DIR/sll2_table.py" "$out/$name.pcap" "$out/$name.ifmap"' in text
    assert text.index('>"$out/client.ifmap"') < text.index("sll2_table.py\" \"$out")


# --- 6 Dec 2026: the isolation reference is measured where the isolation check measures ------------

def test_isoref_is_measured_inside_a_c0_verify_at_the_isolation_checks_place():
    v = (LAB / "verify.sh").read_text()
    body = v[v.index("verify_up_wifi() {"):v.index("# isoref_point FAMILY")]
    # after the RTT pings, the ctl ping, the class checks and the isolation lines: the same place
    assert body.index('class_check "ap" v6') < body.index("isolation v6 6") < body.index("isoref_point")
    point = v[v.index("isoref_point() {"):v.index("verify_down() {")]
    assert 'hl_iso_ping "$num" "$dst"' in point and 'hl_iso_ping "$2" "$3"' in v[v.index("isolation() {"):]
    assert 'info "isoref_stats $fam $stats"' in point
    iso = (LAB / "wifi_isoref.sh").read_text()
    code = "\n".join(x for x in iso.splitlines() if not x.lstrip().startswith("#"))
    assert '"$HL_LAB_DIR/verify.sh" up "$BASELINE_RTT_MS" "$BASELINE_RTT_MS" --isoref "$fam"' in code
    assert "hl_iso_ping" not in code      # never pinged on its own again
    assert wifi_lab.ISOREF_TIMEOUT_S >= 120
    assert "timeout=wifi_lab.ISOREF_TIMEOUT_S" in (REPO / "src" / "runner" / "orchestrate.py").read_text()
    pilot = (REPO / "src" / "runner" / "wifi_pilot.py").read_text()   # mod is wifi_lab for the wifi-hwsim pilot
    assert "timeout=mod.ISOREF_TIMEOUT_S" in pilot and "mod = wifi_real_lab if real else wifi_lab" in pilot


def test_isoref_extract_reads_only_that_familys_info_line():
    out = ("PASS RTT v4 median_ms=20.35 sent=10\n"
           f"INFO isoref_stats v6 {NOW}\n"
           f"INFO isoref_stats v4 {REF}\n"
           f"PASS ISOREF v4 {REF} target_ms=20 tol_ms=2.0 PASS\n")
    assert bash("hl_isoref_extract v4", out).stdout.strip() == REF
    assert bash("hl_isoref_extract v6", out).stdout.strip() == NOW
    assert bash("hl_isoref_extract v4", "PASS ISOREF v4 x\n").stdout == ""
