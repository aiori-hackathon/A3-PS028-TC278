"""The wifi-hwsim lab variant, without sudo, radios or network: script syntax, the per-family netem
command lines (tc stubbed), the text parsers, the daemon configs, the hwsim netlink encoding, and the
orchestrator-side link block. The veth lab's commands are pinned in test_lab_lib.py and must not change.
"""

import struct
import subprocess
from pathlib import Path

import pytest

from runner import wifi_lab
from runner.child_env import child_env

REPO = Path(__file__).resolve().parents[2]
LAB = REPO / "src" / "lab"
WIFI_SCRIPTS = ["wifi_state.sh", "wifi_char.sh"]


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
                           "power_save_off": True}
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
           "FAIL class ap v6 window: v6_band_delta=0 v4_band_delta=1 default_band_delta=0 (v6 packets in the v4 band)\n")
    w = wifi_lines(out)
    assert [e["verdict"] for e in w["isolation"]] == ["PASS"]
    assert [e["verdict"] for e in w["class"]] == ["PASS", "FAIL"]
