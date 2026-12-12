"""The wifi-real testbed, without sudo, radios or network: script syntax and safety properties, the text
parsers (iw, nmcli, ip), the daemon configs, the guards in the shared lab scripts, the machine-check
verdict, and the power figures behind the extension's 100 runs (docs/findings/wifi_real.md).
Canned iw output follows the format of iw 6.7 on this host (channel list and station dump read on
11 Dec 2026; addresses and names replaced). Nothing here moves a radio.
"""

import math
import re
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

from analysis import machine_check
from analysis.metrics import wilson_ci
from runner.child_env import child_env

REPO = Path(__file__).resolve().parents[2]
LAB = REPO / "src" / "lab"
SCRIPTS = ["wifi_real_setup.sh", "wifi_real_teardown.sh", "wifi_real_restore.sh", "wifi_real_verify.sh",
           "wifi_real_char.sh", "wifi_real_isoref.sh", "wifi_real_state.sh"]


def call(fn: str, *args: str, stdin: str = "") -> subprocess.CompletedProcess:
    return subprocess.run(["bash", "-c", f'set -euo pipefail; source "{LAB}/lib.sh"; source "{LAB}/wifi.sh"; '
                           f'source "{LAB}/wifi_real.sh"; {fn} "$@"', "_", *args],
                          input=stdin, capture_output=True, text=True, env=child_env())


def bash(snippet: str) -> subprocess.CompletedProcess:
    return subprocess.run(["bash", "-c", f'set -euo pipefail; source "{LAB}/lib.sh"; source "{LAB}/wifi.sh"; '
                           f'source "{LAB}/wifi_real.sh"; {snippet}'], capture_output=True, text=True, env=child_env())


# --- scripts ---------------------------------------------------------------------------------------

@pytest.mark.parametrize("name", SCRIPTS + ["wifi_real.sh", "lib.sh", "teardown.sh", "verify.sh"])
def test_bash_syntax(name):
    out = subprocess.run(["bash", "-n", str(LAB / name)], capture_output=True, text=True)
    assert out.returncode == 0, out.stderr


@pytest.mark.parametrize("name", SCRIPTS)
def test_strict_mode_root_check_and_executable(name):
    path = LAB / name
    text = path.read_text()
    assert "set -euo pipefail" in text and "need_root" in text
    assert path.stat().st_mode & 0o111


@pytest.mark.parametrize("name", SCRIPTS + ["wifi_real.sh"])
def test_no_unsafe_commands(name):
    text = (LAB / name).read_text()
    code = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
    assert "rm -r" not in code and "sudo -E" not in code
    assert "modprobe mac80211_hwsim" not in code
    assert "country_code=" not in code and "ieee80211d" not in code and "ieee80211h" not in code
    assert not re.search(r"\bip (-[46] )?route (add|del|replace|flush)\b(?!.*-n )", code), "host routes are never changed"
    assert "/etc/gai.conf" not in code


def test_regulatory_domain_is_only_set_by_setup_and_restore():
    def executed(name):  # every command line that sets the domain, comments and messages aside
        code = [ln for ln in (LAB / name).read_text().splitlines() if not ln.lstrip().startswith(("#", "echo"))]
        # an executed call takes a quoted variable ("$X"); a message only mentions the command
        return [m for ln in code for m in re.findall(r'iw reg set ("\$\w+")', ln)]
    hits = {name: executed(name) for name in SCRIPTS + ["wifi_real.sh"]}
    assert hits["wifi_real_setup.sh"] == ['"$WIFIR_REG_SET"']
    assert hits["wifi_real.sh"] == ['"$WIFIR_REG_RESTORE"']   # hlr_restore_reg
    assert not any(hits[n] for n in ("wifi_real_teardown.sh", "wifi_real_restore.sh", "wifi_real_verify.sh"))
    env = lab_env()
    assert env["WIFIR_REG_SET"] == "IN" and env["WIFIR_REG_RESTORE"] == "00"


def test_setup_refuses_before_it_changes_anything():
    text = (LAB / "wifi_real_setup.sh").read_text()
    first_change = text.index("\nrun ")          # the first state-changing command
    for guard in ('hlr_kernel_check "$(uname -r)" "$WIFIR_KERNEL" || exit 1', "hlr_default_route_devs",
                  "a lab is up", 'hlr_locate "$WIFIR_AP_DRIVER"', "rfkill"):
        assert text.index(guard) < first_change, guard
    assert text.index("trap on_exit EXIT") < first_change   # every failure after this point restores
    assert "wifi_real_restore.sh" in text[text.index("on_exit() {"):text.index("trap on_exit EXIT")]
    # NetworkManager lets go before the move; the regulatory domain is set after the radios are in their namespaces
    assert text.index("managed no") < text.index("set netns name") < text.index('iw reg set "$WIFIR_REG_SET"')
    # channel flags are read on both radios before hostapd starts
    assert text.index('hlr_chan_state "$pref_freq"') < text.index("hostapd -B")
    assert text.rstrip().endswith('exec "$HL_LAB_DIR/wifi_real_verify.sh" up')
    assert "trap - EXIT" in text


# The host's sysfs as read on 12 Dec 2026 with the dongle plugged in: each phy is a symlink into its bus
# device (USB for the dongle, PCI for the built-in card) with one rfkillN node beside the phy's own files.
HOST_PHYS = {"phy3": ("pci0000:00/0000:00:08.1/0000:03:00.4/usb3/3-1/3-1:1.0", "rfkill6"),
             "phy1": ("pci0000:00/0000:00:02.2/0000:01:00.0", "rfkill3")}


def _host_sysfs(root: Path, soft: dict | None = None) -> Path:
    cls = root / "class" / "ieee80211"
    cls.mkdir(parents=True)
    for phy, (bus, node) in HOST_PHYS.items():
        dev = root / "devices" / bus / "ieee80211" / phy
        (dev / node).mkdir(parents=True)
        (dev / "power").mkdir()
        (dev / "device").symlink_to("../..")
        for f, v in (("name", phy), ("type", "wlan"), ("index", node[6:]), ("soft", (soft or {}).get(phy, "0")),
                     ("hard", "0"), ("state", "1")):
            (dev / node / f).write_text(v + "\n")
        (cls / phy).symlink_to(dev)
    return cls


def _host_rfkill(cls: Path, phy: str) -> list[str]:
    # `ip netns exec host` fails on a real host (no such namespace): the stub does too, and says it was called
    out = bash(f'ip() {{ echo "ip $*" >&2; return 1; }}; HL_IEEE80211_CLASS_DIR="{cls}"; '
               f's=$(hl_rfkill host {phy}); echo "$s"; hl_rfkill_verdict "$s"')
    assert out.returncode == 0 and out.stderr == "", out.stderr
    return out.stdout.splitlines()


def test_rfkill_of_both_radios_is_read_in_the_host_namespace(tmp_path):
    # First setup run, 12 Dec 2026: "error: phy3 rfkill: rfkill=NA name=NA soft=NA hard=NA" for an unblocked dongle,
    # because the pre-flight read it through `ip netns exec host`.
    cls = _host_sysfs(tmp_path)
    assert _host_rfkill(cls, "phy3") == ["rfkill=rfkill6 name=phy3 soft=unblocked hard=unblocked", "PASS"]
    assert _host_rfkill(cls, "phy1") == ["rfkill=rfkill3 name=phy1 soft=unblocked hard=unblocked", "PASS"]


def test_a_blocked_or_missing_radio_in_the_host_namespace_still_stops_setup(tmp_path):
    cls = _host_sysfs(tmp_path, soft={"phy3": "1"})
    assert _host_rfkill(cls, "phy3") == ["rfkill=rfkill6 name=phy3 soft=blocked hard=unblocked", "BLOCKED"]
    assert _host_rfkill(cls, "phy1")[1] == "PASS"     # one radio's block is not the other's
    assert _host_rfkill(cls, "phy9") == ["rfkill=NA name=NA soft=NA hard=NA", "UNREAD"]


def test_no_script_runs_a_command_in_a_namespace_called_host():
    for name in SCRIPTS + ["wifi_real.sh"]:
        assert not re.search(r"\b(ns_run|ip netns exec|ip -n) \"?host\b", (LAB / name).read_text()), name


def test_diagnostic_touches_only_the_server_side_qdiscs_and_never_clients_or_records():
    path = LAB / "diag" / "wifi_real_diag.sh"
    text = path.read_text()
    assert subprocess.run(["bash", "-n", str(path)]).returncode == 0
    assert "set -euo pipefail" in text and "need_root" in text and path.stat().st_mode & 0o111
    code = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
    changes = re.findall(r'tc -n (\S+) qdisc (?:replace|add|change|del) dev (\S+)', code)
    assert len(changes) == 4 and set(changes) == {('"$NS_SERVER"', '"$AP"'), ('"$NS_SERVER"', '"$IFB"')}
    assert not re.search(r"\b(iw|nmcli|rfkill|modprobe|curl|playwright|orchestrate)\b|ip (link|route|addr)|/home/", code)
    assert "/captures/diag/" in code and "PILOT" in code and "data/" not in code


def test_diagnostic_udp_hold_delays_the_reply_by_the_hold():
    hold = str(LAB / "diag" / "hold.py")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        port = str(s.getsockname()[1])
    server = subprocess.Popen([sys.executable, "-I", hold, "server", "127.0.0.1", port], env=child_env())
    try:
        time.sleep(0.5)
        out = subprocess.run([sys.executable, "-I", hold, "client", "127.0.0.1", port, "5", "0.05", "20"],
                             capture_output=True, text=True, env=child_env(), timeout=20).stdout
    finally:
        server.terminate()
        server.wait()
    got = dict(kv.split("=") for kv in out.split()[1:])
    assert got["sent"] == got["received"] == "5" and float(got["min"]) >= 20


def test_teardown_restores_before_any_namespace_goes():
    text = (LAB / "wifi_real_teardown.sh").read_text()
    assert text.index('"$HL_LAB_DIR/wifi_real_restore.sh"') < text.index('"$HL_LAB_DIR/teardown.sh"')
    assert text.rstrip().endswith('exec "$HL_LAB_DIR/wifi_real_verify.sh" down')
    restore = (LAB / "wifi_real_restore.sh").read_text()
    assert restore.index("hlr_stop_daemons") < restore.index("hlr_restore_radio sta") < restore.index("hlr_restore_reg")


def test_shared_scripts_refuse_while_wifi_real_is_up():
    teardown = (LAB / "teardown.sh").read_text()
    assert "run sudo src/lab/wifi_real_teardown.sh" in teardown
    assert teardown.index("wifi_real_teardown.sh") < teardown.index('run ip netns del "$ns"')
    assert "sudo src/lab/wifi_real_verify.sh up" in (LAB / "verify.sh").read_text()


def lab_env() -> dict:
    env = {}
    for line in (LAB / "lab.env").read_text().splitlines():
        if line.strip() and not line.startswith("#"):
            k, v = line.split("=", 1)
            env[k] = v
    return env


def test_lab_env_names_and_no_hardware_address():
    env = lab_env()
    assert env["WIFIR_KERNEL"] == "7.0.0-43-generic"
    assert env["WIFIR_AP_DRIVER"] != env["WIFIR_STA_DRIVER"]          # identification by driver needs two drivers
    assert env["WIFIR_STA_DRIVER"] == "rtw89_8852bte" and env["WIFIR_AP_DRIVER"] == "rtw88_8821au"
    for k in ("WIFIR_PHY_S", "WIFIR_PHY_C", "WIFIR_IF_S", "WIFIR_IF_C", "WIFIR_IFB"):
        assert env[k].startswith("hl-") and env[k] not in (env["WIFI_PHY_S"], env["WIFI_PHY_C"], env["WIFI_IF_S"],
                                                           env["WIFI_IF_C"], env["WIFI_IFB"]), k
    assert env["WIFIR_RUN_DIR"] != env["WIFI_RUN_DIR"]
    # every MAC in lab.env is locally administered: no hardware address of the laptop is in the repository
    for value in env.values():
        for mac in re.findall(r"[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}", value):
            assert mac.lower().startswith("02:"), mac
    assert not re.search(r"wlx[0-9a-f]{12}", (LAB / "lab.env").read_text())


# --- parsers ---------------------------------------------------------------------------------------

def test_kernel_check():
    ok = call("hlr_kernel_check", "7.0.0-43-generic", "7.0.0-43-generic")
    assert ok.returncode == 0 and ok.stdout.startswith("PASS")
    bad = call("hlr_kernel_check", "7.0.0-44-generic", "7.0.0-43-generic")
    assert bad.returncode == 1 and "boot 7.0.0-43-generic from GRUB" in bad.stdout


REG_00 = """global
country 00: DFS-UNSET
\t(2402 - 2472 @ 40), (N/A, 20), (N/A)
\t(5170 - 5250 @ 80), (N/A, 20), (N/A), AUTO-BW, PASSIVE-SCAN
"""
REG_SELF = """global
country IN: DFS-JP
\t(5170 - 5250 @ 80), (N/A, 23), (N/A), AUTO-BW

phy#3 (self-managed)
country 99: DFS-UNSET
"""


@pytest.mark.parametrize("text,want", [(REG_00, "00"), (REG_SELF, "IN"), ("", "NA")])
def test_reg_country(text, want):
    assert call("hlr_reg_country", stdin=text).stdout.strip() == want


CHANNELS = """Band 1:
\t* 2412 MHz [1]
\t  Maximum TX power: 20.0 dBm
\t  Channel widths: 20MHz HT40+
Band 2:
\t* 5180 MHz [36]
\t  Maximum TX power: 20.0 dBm
\t  Channel widths: 20MHz HT40+ VHT80
\t* 5200 MHz [40]
\t  Maximum TX power: 20.0 dBm
\t  No IR
\t  Channel widths: 20MHz HT40-
\t* 5260 MHz [52]
\t  Maximum TX power: 20.0 dBm
\t  No IR
\t  Radar detection
\t  Channel widths: 20MHz HT40- HT40+ VHT80
\t  DFS state: usable (for 3866 sec)
\t  DFS CAC time: 60000 ms
\t* 5845 MHz [169] (disabled)
"""
INFO_FORMAT = """\t\tFrequencies:
\t\t\t* 5180.0 MHz [36] (20.0 dBm) (no IR)
\t\t\t* 5200.0 MHz [40] (20.0 dBm)
"""


@pytest.mark.parametrize("text,freq,want", [
    (CHANNELS, "2412", "chan freq=2412 state=usable flags=-"),
    (CHANNELS, "5180", "chan freq=5180 state=usable flags=-"),   # the next channel's "No IR" is not 36's
    (CHANNELS, "5200", "chan freq=5200 state=blocked flags=no-ir"),
    (CHANNELS, "5260", "chan freq=5260 state=blocked flags=no-ir,radar"),
    (CHANNELS, "5845", "chan freq=5845 state=disabled flags=-"),
    (CHANNELS, "5745", "chan freq=5745 state=absent flags=-"),
    (INFO_FORMAT, "5180", "chan freq=5180 state=blocked flags=no-ir"),
    (INFO_FORMAT, "5200", "chan freq=5200 state=usable flags=-"),
    ("\t* 5180 MHz [36] \n\t  Passive scan\n", "5180", "chan freq=5180 state=blocked flags=passive-scan"),
])
def test_chan_state(text, freq, want):
    assert call("hlr_chan_state", freq, stdin=text).stdout.strip() == want


@pytest.mark.parametrize("ch,freq", [("1", "2412"), ("6", "2437"), ("11", "2462"), ("36", "5180"), ("161", "5805")])
def test_chan_freq(ch, freq):
    assert call("hlr_chan_freq", ch).stdout.strip() == freq


@pytest.mark.parametrize("ch", ["0", "14", "20", "x"])
def test_chan_freq_refuses(ch):
    assert call("hlr_chan_freq", ch).returncode == 2


SCAN = """BSS 0a:00:00:00:00:01(on hl-rsta)
\tlast seen: 120.1s [boottime]
\tfreq: 2412.0
\tsignal: -71.00 dBm
\tSSID: neighbour-one
BSS 0a:00:00:00:00:02(on hl-rsta)
\tfreq: 2412
\tsignal: -55.00 dBm
\tSSID: neighbour-two
BSS 0a:00:00:00:00:03(on hl-rsta)
\tfreq: 2462.0
\tsignal: -80.00 dBm
\tSSID: neighbour-three
BSS 0a:00:00:00:00:04(on hl-rsta)
\tfreq: 5180.0
\tsignal: -60.00 dBm
\tSSID: neighbour-four
"""


def test_survey_counts_without_names():
    out = call("hlr_survey", "5180,2412,2437,2462", stdin=SCAN)
    assert out.returncode == 0, out.stderr
    assert out.stdout.splitlines() == ["survey freq=5180 bss=1 strongest_dbm=-60.00",
                                       "survey freq=2412 bss=2 strongest_dbm=-55.00",
                                       "survey freq=2437 bss=0 strongest_dbm=NA",
                                       "survey freq=2462 bss=1 strongest_dbm=-80.00"]
    assert "neighbour" not in out.stdout and "0a:00" not in out.stdout   # no SSID, no BSSID


def test_pick_channel_fewest_then_lowest():
    survey = call("hlr_survey", "2412,2437,2462", stdin=SCAN).stdout
    assert call("hlr_pick_channel", "1,6,11", stdin=survey).stdout.strip() == "6"
    tie = "survey freq=2412 bss=3 strongest_dbm=-50\nsurvey freq=2437 bss=1 strongest_dbm=-60\nsurvey freq=2462 bss=1 strongest_dbm=-70\n"
    assert call("hlr_pick_channel", "11,6,1", stdin=tie).stdout.strip() == "6"
    missing = call("hlr_pick_channel", "1,6,11", stdin="survey freq=2412 bss=0 strongest_dbm=NA\n")
    assert missing.returncode == 1
    unscanned = tie.replace("freq=2437 bss=1", "freq=2437 bss=NA") + ""
    assert call("hlr_pick_channel", "1,6,11", stdin=unscanned).stdout.strip() == "11"   # never an unscanned channel
    none = "".join(f"survey freq={f} bss=NA strongest_dbm=NA not_scanned=disabled\n" for f in (2412, 2437, 2462))
    assert call("hlr_pick_channel", "1,6,11", stdin=none).returncode == 1


STA_DUMP = """Station 02:68:6c:0b:00:01 (on hl-rap)
\tinactive time:\t37 ms
\ttx retries:\t12
\ttx failed:\t1
\tbeacon loss:\t0
\trx drop misc:\t3
\tsignal:  \t-41 [-41, -43] dBm
\tsignal avg:\t-42 [-42, -44] dBm
\ttx bitrate:\t65.0 MBit/s MCS 7
\tauthorized:\tyes
\tassociated:\tyes
"""


def test_sta_counters():
    assert call("hlr_sta_counters", stdin=STA_DUMP).stdout.strip() == \
        "air tx_retries=12 tx_failed=1 rx_drop_misc=3 beacon_loss=0 signal_dbm=-41"
    assert call("hlr_sta_counters", stdin="Station x (on hl-rap)\n").stdout.strip() == \
        "air tx_retries=NA tx_failed=NA rx_drop_misc=NA beacon_loss=NA signal_dbm=NA"   # NA, never 0


def test_wiphy_index_and_routes_and_nm():
    assert call("hlr_wiphy_index", stdin="Wiphy hl-phyrsta\n\twiphy index: 0\n").stdout.strip() == "0"
    assert call("hlr_wiphy_index", stdin="nothing\n").returncode == 1
    routes = ("default via 192.0.2.254 dev wlp1s0 proto dhcp metric 600\n"
              "default via fe80::1 dev wlp1s0 proto ra metric 600 pref low\n"
              "default via 198.51.100.254 dev usb0 proto dhcp metric 100\n")
    assert call("hlr_default_route_devs", stdin=routes).stdout.split() == ["usb0", "wlp1s0"]
    assert call("hlr_nm_managed", stdin="GENERAL.STATE:100 (connected)\n").stdout.strip() == "yes"
    assert call("hlr_nm_managed", stdin="GENERAL.STATE:10 (unmanaged)\n").stdout.strip() == "no"
    assert call("hlr_nm_managed", stdin="").stdout.strip() == "NA"


def test_host_if_names():
    assert call("hlr_host_if", "sta", "").stdout.strip() == "wlp1s0"
    assert call("hlr_host_if", "ap", "0a:1b:2c:3d:4e:5f").stdout.strip() == "wlx0a1b2c3d4e5f"
    assert call("hlr_host_if", "ap", "").returncode == 2
    assert call("hlr_host_if", "ap", "0A:1B:2C:3D:4E:5F").returncode == 2   # permaddr is lower-cased first


def test_state_get(tmp_path):
    f = tmp_path / "state"
    f.write_text("reg_before=00\nchannel=36\nchannel_reason=a=b\n")
    assert call("hlr_state_get", "channel", str(f)).stdout.strip() == "36"
    assert call("hlr_state_get", "channel_reason", str(f)).stdout.strip() == "a=b"
    assert call("hlr_state_get", "missing", str(f)).stdout == ""
    assert call("hlr_state_get", "x", str(tmp_path / "none")).returncode == 0


# --- daemon configs --------------------------------------------------------------------------------

@pytest.mark.parametrize("ch,mode", [("36", "a"), ("1", "g"), ("6", "g"), ("11", "g")])
def test_hostapd_conf(ch, mode):
    conf = call("hlr_hostapd_conf", ch).stdout
    keys = dict(ln.split("=", 1) for ln in conf.splitlines() if "=" in ln and not ln.startswith("#"))
    assert keys["channel"] == ch and keys["hw_mode"] == mode and keys["interface"] == "hl-rap"
    assert keys["ieee80211n"] == "1" and "ht_capab" not in keys            # 20 MHz
    assert "country_code" not in keys and "ieee80211d" not in keys and "ieee80211h" not in keys
    assert keys["wpa"] == "2" and keys["rsn_pairwise"] == "CCMP" and keys["wpa_ptk_rekey"] == "0"
    assert keys["ssid"] == "hl-lab-real" and keys["ctrl_interface"] == "/run/hl-wifi-real/hostapd"


def test_wpa_conf():
    conf = call("hlr_wpa_conf", "5180").stdout
    assert "scan_freq=5180" in conf and "freq_list=5180" in conf and "bgscan" not in conf.replace("No bgscan", "")
    assert 'ssid="hl-lab-real"' in conf and "ctrl_interface=/run/hl-wifi-real/wpa_supplicant" in conf


# --- the shared lab scripts --------------------------------------------------------------------------

def test_set_link_on_wifi_real_uses_its_bands():
    out = bash("tc() { :; }; hl_link_type() { echo wifi-real; }; hl_set_link v6 310 0")
    assert out.returncode == 0, out.stderr
    assert out.stdout.splitlines() == ["+ tc -n hl-server qdisc replace dev hl-rap parent 1:3 handle 30: netem delay 310ms",
                                       "+ tc -n hl-server qdisc replace dev hl-ifbr parent 1:3 handle 30: netem delay 310ms"]


@pytest.mark.parametrize("dev,want", [("hl-wap", "wifi-hwsim"), ("hl-rap", "wifi-real"), ("hl-v4s", "veth")])
def test_link_type(dev, want):
    out = bash(f'ns_exists() {{ :; }}; ip() {{ [[ "$*" == *"dev {dev}"* ]]; }}; hl_link_type')
    assert out.stdout.strip() == want


# --- machine check verdict ---------------------------------------------------------------------------

K = "7.0.0-43-generic"
ALL = set(machine_check.CELLS)


def test_machine_check_passes_only_with_no_mismatch_and_the_right_kernel():
    ok = machine_check.verdict({"mismatches": []}, {"veth-control-43": [K], "machine-check-43": [K]}, ALL)
    assert ok["pass"] and ok["problems"] == [] and ok["pre_registered"]["mismatches"] == 0
    mm = {"client": "curl", "scenario": "S1", "check": "tcp_setup", "reference": "veth-control-43",
          "delta_median_ms": 1.4, "cis_overlap": False}
    bad = machine_check.verdict({"mismatches": [mm]}, {"veth-control-43": [K], "machine-check-43": [K]}, ALL)
    assert not bad["pass"] and "mismatch curl S1 tcp_setup" in bad["problems"][0]
    kern = machine_check.verdict({"mismatches": []}, {"veth-control-43": [K], "machine-check-43": ["7.0.0-44-generic"]}, ALL)
    assert not kern["pass"] and "expected 7.0.0-43-generic" in kern["problems"][0]
    miss = machine_check.verdict({"mismatches": []}, {"veth-control-43": [K], "machine-check-43": [K]}, ALL - {("chromium", "S1")})
    assert not miss["pass"] and "chromium S1" in miss["problems"][0]


def test_machine_check_uses_the_wifi_vs_veth_rule_unchanged():
    from analysis.wifi_vs_veth import EXPECT
    assert machine_check.EXPECT is EXPECT
    assert machine_check.CELLS == [("curl", "C0"), ("curl", "S1"), ("chromium", "C0"), ("chromium", "S1")]


# --- the basis for 100 runs per extension cell (docs/findings/wifi_real.md) --------------------------

def _caught(n: int, true_p: float, predicted: float) -> float:
    """P(the Wilson 95% interval of k/n excludes `predicted`), k ~ Binomial(n, true_p), exact."""
    total = 0.0
    for k in range(n + 1):
        ci = wilson_ci(k, n)
        if not ci["lo"] <= predicted <= ci["hi"]:
            total += math.comb(n, k) * true_p ** k * (1 - true_p) ** (n - k)
    return total


@pytest.mark.parametrize("n,true_065,true_050", [(100, 0.875, 0.864), (50, 0.622, 0.556), (20, 0.246, 0.252)])
def test_power_figures_in_the_findings(n, true_065, true_050):
    assert _caught(n, 0.65, 0.50) == pytest.approx(true_065, abs=0.002)
    assert _caught(n, 0.50, 0.65) == pytest.approx(true_050, abs=0.002)


def test_wilson_width_at_100_runs():
    ci = wilson_ci(50, 100)
    assert ci["lo"] == pytest.approx(0.40, abs=0.005) and ci["hi"] == pytest.approx(0.60, abs=0.005)
