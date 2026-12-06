#!/usr/bin/env bash
# One-off check of a mac80211_hwsim assumption that the lab does NOT rely on: a radio created over
# netlink inside a network namespace is destroyed when that namespace is deleted, and never appears in
# the host namespace (where NetworkManager would see it). teardown.sh deletes the lab radios by name
# before it deletes the namespaces, so the lab never depends on the answer; the docs state the
# behaviour only as this script observed it.
#
#   sudo src/lab/hwsim_netns_check.sh        # with the lab down and mac80211_hwsim loaded (radios=0)
#
# Scratch names only: namespace hl-hwsimchk, radio hl-phychk, interface hl-wchk. It refuses to run if
# the lab is up or any of them exists. While the namespace is deleted, the host namespace is watched
# (ip monitor link, iw event) for the radio or its interface appearing, even briefly. NetworkManager
# must manage no lab device; what it logs is reported only (it sees the radios' rfkill switches, since
# rfkill is not namespaced). First run, 6 Dec 2026: the radio was gone 0.2 s after the namespace.
# Cleanup: whatever is left (namespace, or the radio wherever it is visible) is deleted by name, then
# the final state is verified. It changes nothing else.
set -euo pipefail

# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
# shellcheck source=wifi.sh
source "$(dirname "${BASH_SOURCE[0]}")/wifi.sh"
need_root

NS=hl-hwsimchk PHY=hl-phychk IF=hl-wchk
WAIT_S=10
fails=0
result() { if [[ $1 == PASS ]]; then echo "PASS $2"; else echo "FAIL $2"; fails=$((fails + 1)); fi; }
radios() { find "$HL_HWSIM_CLASS_DIR" -mindepth 1 -maxdepth 1 2>/dev/null | wc -l; }
host_has_phy() { iw phy 2>/dev/null | awk -v p="$PHY" '$1 == "Wiphy" && $2 == p { f = 1 } END { exit !f }'; }
host_del_radio() { env -i PATH="$HL_WIFI_PATH" /usr/bin/python3 -I "$HL_LAB_DIR/hwsim_radio.py" del "$PHY"; }

if ns_exists "$NS_CLIENT" || ns_exists "$NS_SERVER"; then
    echo "error: the lab is up; run sudo src/lab/teardown.sh first" >&2; exit 1
fi
if ns_exists "$NS" || host_has_phy || ip link show dev "$IF" >/dev/null 2>&1; then
    echo "error: $NS, $PHY or $IF already exists; nothing was changed" >&2; exit 1
fi
if [[ ! -d /sys/module/mac80211_hwsim ]]; then
    echo "error: mac80211_hwsim is not loaded (sudo modprobe mac80211_hwsim radios=0)" >&2; exit 1
fi

work=$(mktemp -d)
mon_pids=()
cleanup() {
    local p
    for p in "${mon_pids[@]}"; do kill "$p" 2>/dev/null || true; done
    for p in "${mon_pids[@]}"; do wait "$p" 2>/dev/null || true; done
    mon_pids=()
    if ns_exists "$NS"; then
        if hl_phy_in_ns "$NS" "$PHY"; then run hl_hwsim_radio "$NS" del "$PHY" || true; fi
        run ip netns del "$NS" || true
    fi
    if host_has_phy; then run host_del_radio || true; fi
    rm -f "$work"/*.log
    rmdir "$work" 2>/dev/null || true
}
trap cleanup EXIT

echo "== hwsim namespace-deletion check: $(date -u +%Y-%m-%dT%H:%M:%SZ) =="
before=$(radios)
since=$(date '+%Y-%m-%d %H:%M:%S')
echo "INFO hwsim radios before (every namespace): $before; host phys: $(hl_host_phys)"

run ip netns add "$NS"
run hl_hwsim_radio "$NS" new "$PHY"
run ns_run "$NS" iw phy "$PHY" interface add "$IF" type managed
if hl_phy_in_ns "$NS" "$PHY"; then result PASS "radio $PHY is in $NS"; else result FAIL "radio $PHY is in $NS"; fi
drv=$(hl_phy_driver "$NS" "$PHY")
if [[ $drv == mac80211_hwsim ]]; then result PASS "radio $PHY: driver mac80211_hwsim (sysfs in $NS)"
else result FAIL "radio $PHY: driver mac80211_hwsim (sysfs in $NS: got '${drv:-none}')"; fi
if ((($(radios)) == before + 1)); then result PASS "one more hwsim radio ($((before + 1)))"
else result FAIL "one more hwsim radio (now $(radios), before $before)"; fi
if host_has_phy; then result FAIL "$PHY is not in the host namespace"; else result PASS "$PHY is not in the host namespace"; fi

# Watch the host namespace while the scratch namespace goes, without deleting the radio first.
ip -o monitor link >"$work/monitor.log" 2>&1 &
mon_pids+=($!)
iw event -t >"$work/iw_event.log" 2>&1 &
mon_pids+=($!)
sleep 0.5
run ip netns del "$NS"
gone=""
for i in $(seq 1 $((WAIT_S * 10))); do
    if (($(radios) == before)) && ! host_has_phy; then gone=$(awk -v i="$i" 'BEGIN { printf "%.1f", i / 10 }'); break; fi
    sleep 0.1
done
sleep 1
for p in "${mon_pids[@]}"; do kill "$p" 2>/dev/null || true; done
for p in "${mon_pids[@]}"; do wait "$p" 2>/dev/null || true; done
mon_pids=()

if [[ -n $gone ]]; then result PASS "radio destroyed with its namespace (hwsim radios back to $before after ${gone} s)"
else result FAIL "radio destroyed with its namespace (after ${WAIT_S} s: $(radios) hwsim radios, before $before; $PHY in host: $(host_has_phy && echo yes || echo no))"; fi
seen=$(grep -E "$IF|$PHY" "$work/monitor.log" "$work/iw_event.log" || true)
if [[ -z $seen ]]; then result PASS "host namespace never saw $PHY or $IF (ip monitor link, iw event)"
else result FAIL "host namespace never saw $PHY or $IF (seen: ${seen//$'\n'/ | })"; fi
# NetworkManager: it must manage no lab device. rfkill is not namespaced, so NetworkManager does see
# each hwsim radio's rfkill switch; what it logged is reported, not judged (first run, 6 Dec 2026: it
# logged the radios' rfkill switches and managed no lab device).
if command -v nmcli >/dev/null 2>&1; then
    nmdev=$(nmcli -t -f DEVICE device 2>/dev/null | grep -E "^($IF|hl-)" || true)
    if [[ -z $nmdev ]]; then result PASS "NetworkManager manages no $IF or hl-* device (nmcli)"
    else result FAIL "NetworkManager manages no $IF or hl-* device (nmcli lists: ${nmdev//$'\n'/ })"; fi
else
    result FAIL "NetworkManager manages no hl-* device (nmcli not available to check)"
fi
if command -v journalctl >/dev/null 2>&1; then
    nm=$(journalctl -u NetworkManager --since "$since" --no-pager 2>/dev/null | grep -E "$IF|$PHY|hwsim|rfkill" || true)
    if [[ -z $nm ]]; then echo "INFO NetworkManager logged nothing about $PHY, $IF, hwsim or rfkill since $since"
    else echo "INFO NetworkManager logged (reported, not a failure; rfkill is global):"; sed 's/^/INFO   /' <<<"$nm"; fi
else
    echo "INFO journalctl not available: NetworkManager's log not read"
fi

# cleanup (trap) and final state
trap - EXIT
cleanup
if ns_exists "$NS"; then result FAIL "after cleanup: $NS removed"; else result PASS "after cleanup: $NS removed"; fi
if host_has_phy; then result FAIL "after cleanup: no $PHY in the host namespace"; else result PASS "after cleanup: no $PHY in the host namespace"; fi
if ip link show dev "$IF" >/dev/null 2>&1; then result FAIL "after cleanup: no $IF in the host namespace"
else result PASS "after cleanup: no $IF in the host namespace"; fi
if (($(radios) == before)); then result PASS "after cleanup: hwsim radios back to $before"
else result FAIL "after cleanup: hwsim radios back to $before (now $(radios))"; fi
echo "INFO host phys: $(hl_host_phys)"
if ((fails == 0)); then echo "HWSIM NETNS CHECK: PASS"; else echo "HWSIM NETNS CHECK: FAIL ($fails)"; exit 1; fi
