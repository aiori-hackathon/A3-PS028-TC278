#!/usr/bin/env bash
# Diagnostic for the wifi-hwsim lab: which packets enter the per-family netem bands just after setup?
#
#   sudo src/lab/teardown.sh
#   sudo src/lab/wifi_diag_capture.sh
#   sudo src/lab/teardown.sh
#
# The pilot's first verify (station connected for 1 s) counted 2 packets in the ifb's v6 band and 2 in
# the AP's default band during its v4 window; later verifies were clean. This script reproduces that
# start and records the packets instead of guessing what they were:
#   1. tcpdump -i any in hl-client and in hl-server from the moment each namespace exists (so every
#      interface is covered as it appears: hl-wsta, hl-wap and its ingress, hl-ifbw);
#   2. setup.sh --link wifi --no-settle, so its first verify runs straight after setup, as in the pilot
#      (every output line is time-stamped, to place the classification windows on the capture's clock);
#   3. a second verify, the band counters before and after it, and the evidence that both radios are
#      hwsim (sysfs in each namespace and in the host, ethtool, iw) and what was negotiated
#      (iw link, station dump, hostapd_cli all_sta);
#   4. stop the captures and decode them: everything, and the packets that are neither ICMP echo nor
#      ctl/DNS traffic (the candidates for the band counts).
#
# Output: captures/diag/<UTC>_wifi_first_verify/ (captures/ is gitignored and never committed; lab-only
# traffic). The pcaps use SLL2 and store interface numbers: the *.table.txt decodes (sll2_table.py) name
# them from the ifmap files written next to them; the tcpdump text decodes name them from the host and
# are wrong for the lab namespaces.
# Network changes: only those of setup.sh. The lab is left up; tear it down afterwards.
set -euo pipefail

# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
# shellcheck source=wifi.sh
source "$(dirname "${BASH_SOURCE[0]}")/wifi.sh"
need_root

if ns_exists "$NS_CLIENT" || ns_exists "$NS_SERVER"; then
    echo "error: the lab is up; run sudo src/lab/teardown.sh first (this script needs a fresh setup)" >&2
    exit 1
fi
for tool in tcpdump ethtool hostapd_cli; do
    command -v "$tool" >/dev/null 2>&1 || { echo "error: $tool not found" >&2; exit 1; }
done

repo=$(cd "$HL_LAB_DIR/../.." && pwd)
out="$repo/captures/diag/$(date -u +%Y%m%dT%H%M%SZ)_wifi_first_verify"
install -d -m 0755 "$out"
owner=${SUDO_UID:-0}:${SUDO_GID:-0}
user=${SUDO_USER:-root}
chown "$owner" "$repo/captures/diag" "$out"   # tcpdump -Z opens its output files as this user
echo "== wifi diagnostic capture: $out =="

stamp_lines() { while IFS= read -r l; do printf '%s %s\n' "$(date -u +%H:%M:%S.%N)" "$l"; done; }
counts() { echo "ap $(tc -s -n "$NS_SERVER" qdisc show dev "$WIFI_IF_S" | hl_fam_counts) ifb $(tc -s -n "$NS_SERVER" qdisc show dev "$WIFI_IFB" | hl_fam_counts)"; }

pids=()
stop_captures() {
    local p
    for p in "${pids[@]}"; do kill -INT "$p" 2>/dev/null || true; done
    for p in "${pids[@]}"; do wait "$p" 2>/dev/null || true; done
    pids=()
}
trap stop_captures EXIT

start_capture() {  # start_capture NS NAME: tcpdump on every interface of NS, from now on
    ip netns exec "$1" tcpdump -i any --immediate-mode -n -s 65535 -B 65536 -U -Z "$user" -w "$out/$2.pcap" \
        2>"$out/$2.tcpdump.log" &
    pids+=($!)
    echo "$(date -u +%H:%M:%S.%N) capture started in $1 -> $2.pcap"
}

run_setup() {
    local rc=0
    "$HL_LAB_DIR/setup.sh" --link wifi --no-settle 2>&1 || rc=$?
    echo "setup_exit=$rc"
}
run_setup | stamp_lines >"$out/setup_verify.log" &
setup_pid=$!

client_on=0 server_on=0
for _ in $(seq 1 1500); do                       # up to 30 s, every 20 ms
    if ((!client_on)) && ns_exists "$NS_CLIENT"; then start_capture "$NS_CLIENT" client; client_on=1; fi
    if ((!server_on)) && ns_exists "$NS_SERVER"; then start_capture "$NS_SERVER" server; server_on=1; fi
    if ((client_on && server_on)); then break; fi
    sleep 0.02
done
if ((!client_on || !server_on)); then
    echo "error: the lab namespaces did not appear within 30 s; see $out/setup_verify.log" >&2
    wait "$setup_pid" || true
    exit 1
fi
wait "$setup_pid" || true
echo "setup and its first verify done: $(tail -n 1 "$out/setup_verify.log")"

if ! ip -n "$NS_SERVER" link show dev "$WIFI_IF_S" >/dev/null 2>&1; then
    echo "error: setup did not bring up the wifi link; see $out/setup_verify.log" >&2
    exit 1
fi
{
    echo "$(date -u +%H:%M:%S.%N) counters before verify 2: $(counts)"
    "$HL_LAB_DIR/verify.sh" up "$BASELINE_RTT_MS" "$BASELINE_RTT_MS" 2>&1 | stamp_lines || true
    echo "$(date -u +%H:%M:%S.%N) counters after verify 2: $(counts)"
} >"$out/verify2.log"

{
    echo "== radios: driver evidence =="
    echo "host sysfs /sys/class/ieee80211: $(ls /sys/class/ieee80211 2>/dev/null | tr '\n' ' ')"
    echo "host sysfs $WIFI_PHY_S driver link: $(readlink "/sys/class/ieee80211/$WIFI_PHY_S/device/driver" 2>&1 || true)"
    for spec in "$NS_SERVER:$WIFI_PHY_S:$WIFI_IF_S" "$NS_CLIENT:$WIFI_PHY_C:$WIFI_IF_C"; do
        IFS=: read -r ns phy dev <<<"$spec"
        echo "-- $ns"
        echo "sysfs in $ns /sys/class/ieee80211: $(ns_run "$ns" ls /sys/class/ieee80211 2>&1 | tr '\n' ' ')"
        echo "sysfs in $ns $phy driver: $(ns_run "$ns" readlink -f "/sys/class/ieee80211/$phy/device/driver" 2>&1 || true)"
        echo "ethtool -i $dev:"; ns_run "$ns" ethtool -i "$dev" 2>&1 | sed 's/^/  /' || true
        echo "iw phy $phy info (first lines):"; ns_run "$ns" iw phy "$phy" info 2>&1 | head -n 5 | sed 's/^/  /' || true
        echo "iw dev:"; ns_run "$ns" iw dev 2>&1 | sed 's/^/  /' || true
    done
    echo "/sys/class/mac80211_hwsim (every namespace): $(ls "$HL_HWSIM_CLASS_DIR" 2>&1 | tr '\n' ' ')"
    echo
    echo "== negotiated link =="
    echo "-- iw dev $WIFI_IF_C link (station)"; ns_run "$NS_CLIENT" iw dev "$WIFI_IF_C" link 2>&1 | sed 's/^/  /' || true
    echo "-- iw dev $WIFI_IF_S station dump (AP)"; ns_run "$NS_SERVER" iw dev "$WIFI_IF_S" station dump 2>&1 | sed 's/^/  /' || true
    echo "-- hostapd_cli all_sta (AP)"
    ns_run "$NS_SERVER" hostapd_cli -p "$HL_HOSTAPD_CTRL" -i "$WIFI_IF_S" all_sta 2>&1 | sed 's/^/  /' || true
} >"$out/phy_evidence.txt"

sleep 1
stop_captures
trap - EXIT
ip -n "$NS_CLIENT" -o link show >"$out/client.ifmap"
ip -n "$NS_SERVER" -o link show >"$out/server.ifmap"

# Candidates for the band counts: everything except ICMP/ICMPv6 echo and the ctl link (DNS, ctl pings).
# (`icmp6` does not follow extension headers, so MLD, which carries a hop-by-hop header, stays in.)
stray='not net 198.51.100.0/24 and not (icmp and (icmp[icmptype] == icmp-echo or icmp[icmptype] == icmp-echoreply)) and not (icmp6 and (ip6[40] == 128 or ip6[40] == 129))'
for name in client server; do
    tcpdump -r "$out/$name.pcap" -nn -e -tttt -vv >"$out/$name.txt" 2>&1 || true
    tcpdump -r "$out/$name.pcap" -nn -e -tttt -vv "$stray" >"$out/$name.stray.txt" 2>&1 || true
    # per interface, named from the namespace's own ifmap (tcpdump names SLL2 interfaces from the host)
    env -i PATH="$HL_WIFI_PATH" /usr/bin/python3 -I "$HL_LAB_DIR/sll2_table.py" "$out/$name.pcap" "$out/$name.ifmap" \
        >"$out/$name.table.txt" 2>&1 || true
done
chown -R "$owner" "$out"

echo "== first verify, classification lines =="
grep -E 'RTT v4|RTT v6|class |VERIFY|setup_exit' "$out/setup_verify.log" || true
echo "== not echo, not ctl IP, per interface (sll2_table.py): hl-server =="
head -n 60 "$out/server.table.txt" || true
echo "== hl-client =="
head -n 60 "$out/client.table.txt" || true
echo "== wrote $out (paste the lines above; the full decodes and phy_evidence.txt are there) =="
