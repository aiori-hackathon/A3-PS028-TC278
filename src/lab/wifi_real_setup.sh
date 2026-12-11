#!/usr/bin/env bash
# Bring up the wifi-real testbed: two real radios, one dual-stack 802.11 link over the air.
#
#   sudo src/lab/wifi_real_setup.sh
#
# Design and prediction: docs/findings/wifi_real.md. Undo with src/lab/wifi_real_teardown.sh; put the
# radios back at any time with src/lab/wifi_real_restore.sh. Any failure here runs the restore at once
# (EXIT trap), then asks for the teardown.
#
# Order:
#  1. Pre-flight, changing nothing: root; kernel is WIFIR_KERNEL; no lab up; exactly one radio per driver,
#     both in the host namespace under their host names; no host default route uses either radio; tools.
#  2. Save the state needed for the restore (NM managed state, regulatory domain before).
#  3. NetworkManager lets go of both radios (runtime only).
#  4. Namespaces, ctl veth (DNS), as setup.sh does.
#  5. Each phy moves to its namespace and gets the lab names and MAC.
#  6. `iw reg set WIFIR_REG_SET` (runtime only); the domain is recorded before and after.
#  7. Channel: WIFIR_CHANNEL_PREFERRED if usable on BOTH radios (no no-IR, radar, passive scan or
#     disabled flag); otherwise the 2.4 GHz channel of WIFIR_FALLBACK_CHANNELS with the fewest BSSes in
#     the survey (ties: the lowest number). Survey and choice are recorded (counts only, no SSID/BSSID).
#  8. hostapd and wpa_supplicant, association, power save off.
#  9. Addresses, static neighbours, client default routes, per-family netem (family_netem.sh), the
#     lab-only resolver and gai.conf, the settle step.
# 10. wifi_real_verify.sh up.
set -euo pipefail

# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
# shellcheck source=wifi.sh
source "$(dirname "${BASH_SOURCE[0]}")/wifi.sh"
# shellcheck source=wifi_real.sh
source "$(dirname "${BASH_SOURCE[0]}")/wifi_real.sh"
need_root

if (($#)); then echo "usage: $0" >&2; exit 2; fi
echo "== HappyLab setup (wifi-real): $(date -u +%Y-%m-%dT%H:%M:%SZ) =="

# --- 1. pre-flight (changes nothing) ------------------------------------------------------------
hlr_kernel_check "$(uname -r)" "$WIFIR_KERNEL" || exit 1
for tool in hostapd wpa_supplicant wpa_cli iw nmcli ethtool tc; do
    command -v "$tool" >/dev/null 2>&1 || { echo "error: missing $tool" >&2; exit 1; }
done
for ns in "$NS_CLIENT" "$NS_SERVER"; do
    if ns_exists "$ns"; then
        echo "error: namespace $ns exists (a lab is up); tear it down first (src/lab/teardown.sh or wifi_real_teardown.sh)" >&2
        exit 1
    fi
done
if [[ -e $WIFIR_RUN_DIR ]]; then
    echo "error: $WIFIR_RUN_DIR exists (an earlier wifi-real setup did not finish); run src/lab/wifi_real_teardown.sh" >&2
    exit 1
fi
ap=$(hlr_locate "$WIFIR_AP_DRIVER")
sta=$(hlr_locate "$WIFIR_STA_DRIVER")
for pair in "AP:$ap:$WIFIR_AP_DRIVER" "station:$sta:$WIFIR_STA_DRIVER"; do
    role=${pair%%:*} rest=${pair#*:} where=${rest%%:*} want=${rest#*:}
    if [[ -z $where ]]; then echo "error: $role radio (driver $want) not found (plugged in? lab.env right?)" >&2; exit 1; fi
    if [[ ${where%% *} != host ]]; then echo "error: $role radio is not in the host namespace ($where)" >&2; exit 1; fi
done
ap_phy=${ap#* } sta_phy=${sta#* }
ap_host_if=$(hlr_host_if ap "$(hlr_permaddr host "$ap_phy")")
ap_if=$(hlr_phy_ifs host "$ap_phy" | head -1)
sta_if=$(hlr_phy_ifs host "$sta_phy" | head -1)
[[ $ap_if == "$ap_host_if" ]] || { echo "error: AP radio $ap_phy has interface '${ap_if:-none}', expected $ap_host_if" >&2; exit 1; }
[[ $sta_if == "$WIFIR_STA_HOST_IF" ]] || { echo "error: station radio $sta_phy has interface '${sta_if:-none}', expected $WIFIR_STA_HOST_IF" >&2; exit 1; }
route_devs=$( { ip -4 route show default; ip -6 route show default; } | hlr_default_route_devs)
for dev in "$ap_if" "$sta_if"; do
    if grep -Fx -- "$dev" <<<"$route_devs" >/dev/null; then
        echo "error: a host default route uses $dev. Move the host's internet to Ethernet or USB tethering first;" >&2
        echo "       this script never changes host routes." >&2
        exit 1
    fi
done
if [[ -z $route_devs ]]; then echo "note: the host has no default route (no internet during the session)"; fi
for phy in "$ap_phy" "$sta_phy"; do
    state=$(hl_rfkill host "$phy")
    [[ $(hl_rfkill_verdict "$state") == PASS ]] || { echo "error: $phy rfkill: $state" >&2; exit 1; }
done
echo "pre-flight PASS: AP $ap_phy ($ap_if), station $sta_phy ($sta_if), default routes via: ${route_devs//$'\n'/ }"

# --- from here on, any failure puts the radios back ---------------------------------------------
# An EXIT trap, not ERR: under set -e a failure inside a function exits without running an ERR trap
# that the function did not inherit. The trap is cleared just before the final exec.
on_exit() {
    local rc=$?
    ((rc == 0)) && return 0
    echo "== setup FAILED (exit $rc): restoring the radios and the regulatory domain ==" >&2
    "$HL_LAB_DIR/wifi_real_restore.sh" || true
    echo "== then remove the rest with: sudo src/lab/wifi_real_teardown.sh ==" >&2
}
trap on_exit EXIT

# --- 2. state for the restore -------------------------------------------------------------------
run install -d -m 0700 "$WIFIR_RUN_DIR"
reg_before=$(iw reg get | hlr_reg_country)
{
    echo "setup_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "kernel=$(uname -r)"
    echo "ap_phy_before=$ap_phy"
    echo "sta_phy_before=$sta_phy"
    echo "nm_ap_managed=$(nmcli -t -f GENERAL.STATE device show "$ap_if" 2>/dev/null | hlr_nm_managed)"
    echo "nm_sta_managed=$(nmcli -t -f GENERAL.STATE device show "$sta_if" 2>/dev/null | hlr_nm_managed)"
    echo "reg_before=$reg_before"
} | write_file "$HLR_STATE"
echo "regulatory domain before: $reg_before"
iw reg get | sed 's/^/  reg before: /'

# --- 3. NetworkManager lets go (runtime only) ---------------------------------------------------
for dev in "$ap_if" "$sta_if"; do
    run nmcli device set "$dev" managed no
    run ip link set dev "$dev" down
done

# --- 4. namespaces and the ctl veth (as setup.sh) -----------------------------------------------
run modprobe sch_netem
run modprobe ifb numifbs=0
for ns in "$NS_CLIENT" "$NS_SERVER"; do
    run ip netns add "$ns"
    run ip -n "$ns" link set dev lo up
    run ip netns exec "$ns" sysctl -qw net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0
    run ip netns exec "$ns" sysctl -qw net.ipv6.conf.all.accept_ra=0 net.ipv6.conf.default.accept_ra=0
done
run ip link add "$CTL_IF_C" netns "$NS_CLIENT" type veth peer name "$CTL_IF_S" netns "$NS_SERVER"
ctl_end() {  # ctl_end NS DEV MAC ADDR
    run ip -n "$1" link set dev "$2" address "$3"
    run ip netns exec "$1" sysctl -qw "net.ipv6.conf.$2.disable_ipv6=1"
    run ip -n "$1" addr replace "$4/$CTL_PREFIX_LEN" dev "$2"
    run ip -n "$1" link set dev "$2" up
}
ctl_end "$NS_CLIENT" "$CTL_IF_C" "$CTL_MAC_C" "$CTL_ADDR_C"
ctl_end "$NS_SERVER" "$CTL_IF_S" "$CTL_MAC_S" "$CTL_ADDR_S"
run ip netns exec "$NS_SERVER" sysctl -qw net.ipv4.ip_unprivileged_port_start=0

# --- 5. radios into their namespaces, lab names and MACs ----------------------------------------
run iw phy "$ap_phy" set netns name "$NS_SERVER"
run iw phy "$sta_phy" set netns name "$NS_CLIENT"
run ns_run "$NS_SERVER" iw phy "$ap_phy" set name "$WIFIR_PHY_S"
run ns_run "$NS_CLIENT" iw phy "$sta_phy" set name "$WIFIR_PHY_C"
run ip -n "$NS_SERVER" link set dev "$ap_if" name "$WIFIR_IF_S"
run ip -n "$NS_CLIENT" link set dev "$sta_if" name "$WIFIR_IF_C"
hl_wifi_configure_end "$NS_SERVER" "$WIFIR_IF_S" "$WIFIR_MAC_S" "$V4_ADDR_S/$V4_PREFIX_LEN" "$V6_ADDR_S/$V6_PREFIX_LEN"
hl_wifi_configure_end "$NS_CLIENT" "$WIFIR_IF_C" "$WIFIR_MAC_C" "$V4_ADDR_C/$V4_PREFIX_LEN" "$V6_ADDR_C/$V6_PREFIX_LEN"
run ip -n "$NS_CLIENT" link set dev "$WIFIR_IF_C" up

# --- 6. regulatory domain (runtime only) --------------------------------------------------------
run iw reg set "$WIFIR_REG_SET"
sleep 2
reg_after=$(iw reg get | hlr_reg_country)
echo "reg_set=$WIFIR_REG_SET" >>"$HLR_STATE"
echo "reg_after=$reg_after" >>"$HLR_STATE"
echo "regulatory domain after iw reg set $WIFIR_REG_SET: $reg_after"
iw reg get | sed 's/^/  reg after: /'

# --- 7. channel ----------------------------------------------------------------------------------
pref_freq=$(hlr_chan_freq "$WIFIR_CHANNEL_PREFERRED")
ap_chan=$(ns_run "$NS_SERVER" iw phy "$WIFIR_PHY_S" channels | hlr_chan_state "$pref_freq")
sta_chan=$(ns_run "$NS_CLIENT" iw phy "$WIFIR_PHY_C" channels | hlr_chan_state "$pref_freq")
echo "AP      $ap_chan"
echo "station $sta_chan"
{ echo "chan_ap_${WIFIR_CHANNEL_PREFERRED}=${ap_chan#chan }"; echo "chan_sta_${WIFIR_CHANNEL_PREFERRED}=${sta_chan#chan }"; } >>"$HLR_STATE"
# Survey: scan only what the station may scan (a no-IR or passive-scan channel can still be scanned
# passively; a disabled or absent one cannot, and is recorded as not scanned). A busy scan is retried.
scan_freqs=() unscanned=()
for f in "$pref_freq" $(for c in ${WIFIR_FALLBACK_CHANNELS//,/ }; do hlr_chan_freq "$c"; done); do
    st=$(ns_run "$NS_CLIENT" iw phy "$WIFIR_PHY_C" channels | hlr_chan_state "$f")
    case $st in
        *state=usable* | *state=blocked*) scan_freqs+=("$f") ;;
        *) unscanned+=("survey freq=$f bss=NA strongest_dbm=NA not_scanned=${st#*state=}") ;;
    esac
done
scan=""
if ((${#scan_freqs[@]})); then
    for try in 1 2 3; do
        if scan=$(ns_run "$NS_CLIENT" iw dev "$WIFIR_IF_C" scan freq "${scan_freqs[@]}" 2>&1); then break; fi
        echo "scan attempt $try failed: ${scan%%$'\n'*}"
        scan=""
        sleep 1
    done
    [[ -n $scan ]] || { echo "error: the survey scan failed three times" >&2; false; }
fi
{
    if ((${#scan_freqs[@]})); then printf '%s\n' "$scan" | hlr_survey "$(IFS=,; echo "${scan_freqs[*]}")"; fi
    if ((${#unscanned[@]})); then printf '%s\n' "${unscanned[@]}"; fi
} | write_file "$HLR_SURVEY"
sed 's/^/  /' "$HLR_SURVEY"
if [[ $ap_chan == *"state=usable"* && $sta_chan == *"state=usable"* ]]; then
    channel=$WIFIR_CHANNEL_PREFERRED
    reason="channel $channel usable on both radios after iw reg set $WIFIR_REG_SET"
else
    channel=$(hlr_pick_channel "$WIFIR_FALLBACK_CHANNELS" <"$HLR_SURVEY")
    reason="channel $WIFIR_CHANNEL_PREFERRED not usable on both radios; 2.4 GHz fallback: fewest BSSes in the survey"
    for r in AP:"$WIFIR_PHY_S":"$NS_SERVER" station:"$WIFIR_PHY_C":"$NS_CLIENT"; do
        IFS=: read -r role phy ns <<<"$r"
        st=$(ns_run "$ns" iw phy "$phy" channels | hlr_chan_state "$(hlr_chan_freq "$channel")")
        [[ $st == *"state=usable"* ]] || { echo "error: fallback channel $channel not usable on the $role radio: $st" >&2; false; }
    done
fi
freq=$(hlr_chan_freq "$channel")
{ echo "channel=$channel"; echo "freq_mhz=$freq"; echo "channel_reason=$reason"; } >>"$HLR_STATE"
echo "channel $channel ($freq MHz): $reason"

# --- 8. daemons and association -----------------------------------------------------------------
hlr_hostapd_conf "$channel" | write_file "$HLR_HOSTAPD_CONF"
hlr_wpa_conf "$freq" | write_file "$HLR_WPA_CONF"
run ns_run "$NS_SERVER" hostapd -B -t -P "$HLR_HOSTAPD_PID" -f "$HLR_HOSTAPD_LOG" "$HLR_HOSTAPD_CONF"
run ns_run "$NS_CLIENT" wpa_supplicant -B -t -D nl80211 -i "$WIFIR_IF_C" -c "$HLR_WPA_CONF" -P "$HLR_WPA_PID" -f "$HLR_WPA_LOG"
assoc=""
for _ in $(seq 1 $((WIFIR_ASSOC_TIMEOUT_S * 5))); do
    assoc=$(ns_run "$NS_CLIENT" wpa_cli -p "$HLR_WPA_CTRL" -i "$WIFIR_IF_C" status 2>/dev/null | hl_wpa_status || true)
    [[ $assoc == *"wpa_state=COMPLETED"* ]] && break
    sleep 0.2
done
echo "association: ${assoc:-no wpa_cli status}"
[[ $assoc == *"wpa_state=COMPLETED"* && $assoc == *"freq=$freq"* ]] \
    || { echo "error: $WIFIR_IF_C did not associate on $freq MHz within $WIFIR_ASSOC_TIMEOUT_S s; see $HLR_WPA_LOG, $HLR_HOSTAPD_LOG" >&2; false; }
run ns_run "$NS_CLIENT" iw dev "$WIFIR_IF_C" set power_save off

# --- 9. neighbours, routes, per-family netem, resolver, settle ----------------------------------
run ip -n "$NS_CLIENT" neigh replace "$V4_ADDR_S" lladdr "$WIFIR_MAC_S" dev "$WIFIR_IF_C" nud permanent
run ip -n "$NS_SERVER" neigh replace "$V4_ADDR_C" lladdr "$WIFIR_MAC_C" dev "$WIFIR_IF_S" nud permanent
run ip -n "$NS_CLIENT" neigh replace "$V6_ADDR_S" lladdr "$WIFIR_MAC_S" dev "$WIFIR_IF_C" nud permanent
run ip -n "$NS_SERVER" neigh replace "$V6_ADDR_C" lladdr "$WIFIR_MAC_C" dev "$WIFIR_IF_S" nud permanent
run ip -n "$NS_CLIENT" -4 route replace default via "$V4_ADDR_S" dev "$WIFIR_IF_C"
run ip -n "$NS_CLIENT" -6 route replace default via "$V6_ADDR_S" dev "$WIFIR_IF_C"
run ip -n "$NS_SERVER" link add "$WIFIR_IFB" type ifb
run ip -n "$NS_SERVER" link set dev "$WIFIR_IFB" up
hl_fam_plumb "$NS_SERVER" "$WIFIR_IF_S" "$WIFIR_IFB" netem delay "${BASELINE_DELAY_MS}ms"
run install -d -m 0755 "$NETNS_ETC"
hl_resolv_conf | write_file "$NETNS_ETC/resolv.conf"
hl_gai_conf | write_file "$NETNS_ETC/gai.conf"
echo "== settling: waiting for ${WIFI_SETTLE_QUIET_S} s without a packet in any band (at most ${WIFI_SETTLE_TIMEOUT_S} s) =="
hl_fam_settle "$NS_SERVER" "$WIFIR_IF_S" "$WIFIR_IFB" "$WIFI_SETTLE_QUIET_S" "$WIFI_SETTLE_TIMEOUT_S"

trap - EXIT
echo "== setup done; verifying =="
exec "$HL_LAB_DIR/wifi_real_verify.sh" up
