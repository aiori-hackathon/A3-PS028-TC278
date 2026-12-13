#!/usr/bin/env bash
# Verify the wifi-real testbed. Read-only: it changes nothing.
#
#   sudo src/lab/wifi_real_verify.sh up     # testbed present: radios, BSS, link, bands, regulatory domain
#   sudo src/lab/wifi_real_verify.sh up V4_TARGET V6_TARGET --nominal N4 N6 [--isoref v4|v6]
#   sudo src/lab/wifi_real_verify.sh down   # both radios back with the host, nothing of the testbed left
#
# "up" without targets (setup, teardown of a characterisation) checks the testbed; its RTT lines check
# reachability only and print the measured RTT (packet-level: ICMP ping from inside hl-client).
# "up" with targets is the per-run verify (orchestrate.py --link wifi-real, wifi_pilot.py --link wifi-real):
# V4_TARGET and V6_TARGET are point targets already raised by the session's characterised excess E
# (nominal + E to 0.1 ms, or "blackhole"; docs/findings/wifi_real.md), checked by hl_rtt_check with its
# unchanged tolerance; N4 and N6 are the scenario's nominal targets, used only to decide which family is
# at the baseline. The RTT lines then have verify.sh's form ("PASS RTT v4 median_ms=... target_ms=..."),
# with sd_ms, and are followed by the wifi-hwsim variant's classification lines (each family's pings land
# only in its own netem band) and, while exactly one family is impaired, the isolation line (the
# unimpaired family's 50-ping median within WIFI_ISOLATION_TOL_MS of its same-session C0 reference,
# wifi_real_isoref.sh). --isoref FAM measures that reference (wifi_real_isoref.sh calls it).
# "down" complements src/lab/verify.sh down (namespaces, host routes, hwsim leftovers), which
# wifi_real_teardown.sh runs first.
# Every check prints PASS or FAIL; all checks run, then the script exits 1 if any failed.
set -euo pipefail

# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
# shellcheck source=wifi.sh
source "$(dirname "${BASH_SOURCE[0]}")/wifi.sh"
# shellcheck source=wifi_real.sh
source "$(dirname "${BASH_SOURCE[0]}")/wifi_real.sh"
need_root

mode=${1:-}
checks=0
fails=0
V4_T="" V6_T="" N4="" N6="" ISOREF_FAM=""
pass() { checks=$((checks + 1)); printf 'PASS %s\n' "$*"; }
fail() { checks=$((checks + 1)); fails=$((fails + 1)); printf 'FAIL %s\n' "$*"; }
info() { printf 'INFO %s\n' "$*"; }
expect() {  # expect DESCRIPTION TEXT NEEDLE...
    local desc=$1 text=$2 needle
    shift 2
    for needle in "$@"; do
        if [[ $text != *"$needle"* ]]; then fail "$desc (missing: $needle)"; return 0; fi
    done
    pass "$desc"
}
relay() {  # relay: PASS/FAIL/INFO lines on stdin into the counters (feed it with < <(...), not a pipe)
    local line
    while IFS= read -r line; do
        case $line in
            "PASS "*) pass "${line#PASS }" ;;
            "FAIL "*) fail "${line#FAIL }" ;;
            *) printf '%s\n' "$line" ;;
        esac
    done
}

host_no_lab_names() {
    local names
    names=$(ip -o link show | awk -F': ' '{print $2}' | sed 's/@.*//' | grep -E '^hl-' || true)
    if [[ -z $names ]]; then pass "host: no hl-* interfaces in the host namespace"
    else fail "host: no hl-* interfaces in the host namespace (found: ${names//$'\n'/ })"; fi
    names=$(iw phy 2>/dev/null | awk '/^Wiphy hl-/ { printf "%s ", $2 }' || true)
    if [[ -z $names ]]; then pass "host: no hl-* phys in the host namespace"
    else fail "host: no hl-* phys in the host namespace (found: ${names% })"; fi
}

verify_up() {
    local role ns phy dev mac want where st sd ps kinds reg chan freq out stats line pair rest
    echo "== HappyLab verify up (wifi-real): $(date -u +%Y-%m-%dT%H:%M:%SZ)${V4_T:+ targets v4=$V4_T v6=$V6_T} =="
    info "link=wifi-real (label: Real 802.11 radios, isolated lab BSS)"
    relay < <(hlr_kernel_check "$(uname -r)" "$WIFIR_KERNEL" || true)
    for ns in "$NS_CLIENT" "$NS_SERVER"; do
        if ns_exists "$ns"; then pass "namespace $ns exists"; else fail "namespace $ns exists"; fi
    done
    for role in ap sta; do
        if [[ $role == ap ]]; then
            want="$NS_SERVER $WIFIR_PHY_S" dev=$WIFIR_IF_S; where=$(hlr_locate "$WIFIR_AP_DRIVER" 2>&1 || true)
        else
            want="$NS_CLIENT $WIFIR_PHY_C" dev=$WIFIR_IF_C; where=$(hlr_locate "$WIFIR_STA_DRIVER" 2>&1 || true)
        fi
        if [[ $where == "$want" ]]; then pass "$role radio is $want (found by driver)"
        else fail "$role radio is $want (found: ${where:-nowhere})"; fi
        ns=${want%% *} phy=${want#* }
        st=$(hl_rfkill "$ns" "$phy")
        case $(hl_rfkill_verdict "$st") in
            PASS) pass "radio $phy: rfkill unblocked ($st)" ;;
            UNREAD) fail "radio $phy: could not read rfkill state ($st)" ;;
            *) fail "radio $phy: rfkill blocked ($st; do not toggle Wi-Fi or airplane mode while the testbed is up)" ;;
        esac
        info "radio $phy: driver $(hl_phy_driver "$ns" "$phy"), ethtool $(ns_run "$ns" ethtool -i "$dev" 2>/dev/null | awk '/^(driver|version|firmware-version):/ { printf "%s ", $0 }' || true)"
    done
    for pair in "$NS_SERVER:$WIFIR_IF_S:$WIFIR_MAC_S:$V4_ADDR_S:$V6_ADDR_S" "$NS_CLIENT:$WIFIR_IF_C:$WIFIR_MAC_C:$V4_ADDR_C:$V6_ADDR_C"; do
        ns=${pair%%:*} rest=${pair#*:} dev=${rest%%:*} rest=${rest#*:}
        mac=${rest:0:17} rest=${rest:18}
        out=$(ip -n "$ns" -o link show dev "$dev" 2>&1 || true)
        expect "$ns/$dev: up, MAC $mac" "$out" "UP" "link/ether $mac"
        expect "$ns/$dev: has ${rest%%:*}/$V4_PREFIX_LEN" "$(ip -n "$ns" -o -4 addr show dev "$dev" 2>/dev/null || true)" "inet ${rest%%:*}/$V4_PREFIX_LEN "
        expect "$ns/$dev: has ${rest#*:}/$V6_PREFIX_LEN" "$(ip -n "$ns" -o -6 addr show dev "$dev" 2>/dev/null || true)" "inet6 ${rest#*:}/$V6_PREFIX_LEN "
    done

    reg=$(iw reg get 2>/dev/null | hlr_reg_country)
    if [[ $reg == "$WIFIR_REG_SET" ]]; then pass "regulatory domain $reg (set at runtime by setup; before setup: $(hlr_state_get reg_before))"
    else fail "regulatory domain $WIFIR_REG_SET (got $reg)"; fi
    chan=$(hlr_state_get channel) freq=$(hlr_state_get freq_mhz)
    if [[ -n $chan && -n $freq ]]; then pass "channel recorded: $chan ($freq MHz): $(hlr_state_get channel_reason)"
    else fail "channel recorded in $HLR_STATE"; fi
    if [[ -s $HLR_SURVEY ]]; then while IFS= read -r line; do info "$line"; done <"$HLR_SURVEY"
    else fail "survey recorded in $HLR_SURVEY"; fi

    if hl_pid_alive_in "$NS_SERVER" "$HLR_HOSTAPD_PID"; then pass "hostapd running in $NS_SERVER"; else fail "hostapd running in $NS_SERVER"; fi
    if hl_pid_alive_in "$NS_CLIENT" "$HLR_WPA_PID"; then pass "wpa_supplicant running in $NS_CLIENT"; else fail "wpa_supplicant running in $NS_CLIENT"; fi
    st=$(ns_run "$NS_CLIENT" wpa_cli -p "$HLR_WPA_CTRL" -i "$WIFIR_IF_C" status 2>/dev/null | hl_wpa_status || true)
    expect "$NS_CLIENT/$WIFIR_IF_C: associated ($st)" "$st" "wpa_state=COMPLETED" "bssid=$WIFIR_MAC_S" \
        "freq=${freq:-NA}" "ssid=$WIFIR_SSID" "key_mgmt=WPA2-PSK" "pairwise_cipher=CCMP"
    sd=$(ns_run "$NS_SERVER" iw dev "$WIFIR_IF_S" station dump 2>/dev/null || true)
    st=$(hl_station_dump <<<"$sd")
    if [[ $(grep -c '^station ' <<<"$st" || true) == 1 && $st == *"mac=$WIFIR_MAC_C "* \
          && $st == *"authorized=yes"* && $st == *"associated=yes"* ]]; then
        pass "$NS_SERVER/$WIFIR_IF_S: exactly one station, $WIFIR_MAC_C, authorized and associated"
    else
        fail "$NS_SERVER/$WIFIR_IF_S: exactly one station, $WIFIR_MAC_C, authorized and associated (${st//$'\n'/ | })"
    fi
    info "$(hlr_sta_counters <<<"$sd")"
    info "AP view of the station: $(hl_bitrates ap <<<"$sd" | paste -sd' ')"
    info "station view: $(ns_run "$NS_CLIENT" iw dev "$WIFIR_IF_C" link 2>/dev/null | hl_bitrates sta | paste -sd' ')"
    ps=$(ns_run "$NS_CLIENT" iw dev "$WIFIR_IF_C" get power_save 2>/dev/null | hl_power_save || true)
    if [[ $ps == off ]]; then pass "$NS_CLIENT/$WIFIR_IF_C: power save off"; else fail "$NS_CLIENT/$WIFIR_IF_C: power save off (got '$ps')"; fi

    expect "$NS_CLIENT: IPv4 default route via the radio link" "$(ip -n "$NS_CLIENT" -4 route show default 2>&1 || true)" "via $V4_ADDR_S dev $WIFIR_IF_C"
    expect "$NS_CLIENT: IPv6 default route via the radio link" "$(ip -n "$NS_CLIENT" -6 route show default 2>&1 || true)" "via $V6_ADDR_S dev $WIFIR_IF_C"
    expect "$NS_CLIENT: permanent neighbour $V4_ADDR_S" "$(ip -n "$NS_CLIENT" neigh show "$V4_ADDR_S" dev "$WIFIR_IF_C" 2>&1 || true)" "lladdr $WIFIR_MAC_S" "PERMANENT"
    expect "$NS_CLIENT: permanent neighbour $V6_ADDR_S" "$(ip -n "$NS_CLIENT" neigh show "$V6_ADDR_S" dev "$WIFIR_IF_C" 2>&1 || true)" "lladdr $WIFIR_MAC_S" "PERMANENT"
    expect "$NS_SERVER: permanent neighbour $V4_ADDR_C" "$(ip -n "$NS_SERVER" neigh show "$V4_ADDR_C" dev "$WIFIR_IF_S" 2>&1 || true)" "lladdr $WIFIR_MAC_C" "PERMANENT"
    expect "$NS_SERVER: permanent neighbour $V6_ADDR_C" "$(ip -n "$NS_SERVER" neigh show "$V6_ADDR_C" dev "$WIFIR_IF_S" 2>&1 || true)" "lladdr $WIFIR_MAC_C" "PERMANENT"

    expect "$NS_SERVER/$WIFIR_IFB: ifb up" "$(ip -n "$NS_SERVER" -o link show dev "$WIFIR_IFB" 2>&1 || true)" "UP,LOWER_UP"
    expect "$NS_SERVER/$WIFIR_IF_S: ingress redirected to $WIFIR_IFB" \
        "$(tc -n "$NS_SERVER" filter show dev "$WIFIR_IF_S" ingress 2>&1 || true)" "matchall" "Redirect to device $WIFIR_IFB"
    for dev in "$WIFIR_IF_S" "$WIFIR_IFB"; do
        out=$(tc -n "$NS_SERVER" qdisc show dev "$dev" 2>&1 || true)
        expect "$NS_SERVER/$dev: prio root, default band pfifo, netem in the v4 and v6 bands" "$out" \
            "qdisc prio 1: root" "qdisc pfifo 10: parent 1:1" "qdisc netem 20: parent 1:2" "qdisc netem 30: parent 1:3"
    done
    kinds=$(tc -n "$NS_CLIENT" qdisc show dev "$WIFIR_IF_C" 2>/dev/null | hl_qdisc_kinds || true)
    if hl_client_qdisc_ok "$kinds"; then pass "$NS_CLIENT/$WIFIR_IF_C: default qdisc only ($kinds), never shaped"
    else fail "$NS_CLIENT/$WIFIR_IF_C: default qdisc only (got '$kinds')"; fi
    out=$(ip netns exec "$NS_SERVER" sysctl -n net.ipv4.ip_unprivileged_port_start 2>&1 || true)
    if [[ $out == 0 ]]; then pass "$NS_SERVER: unprivileged ports start at 0"; else fail "$NS_SERVER: unprivileged ports start at 0 (got $out)"; fi
    expect "$NETNS_ETC/resolv.conf: lab DNS" "$(cat "$NETNS_ETC/resolv.conf" 2>&1 || true)" "nameserver $DNS_ADDR"

    if [[ -n $V4_T ]]; then
        rtt_points
    else
        # RTT: reachability over the radio link (no point target, see the header) and the ctl veth.
        for pair in "4:$V4_ADDR_S" "6:$V6_ADDR_S"; do
            stats=$(LC_ALL=C ip netns exec "$NS_CLIENT" ping "-${pair%%:*}" -n -c "$PING_COUNT" -i "$PING_INTERVAL_S" -W "$PING_WAIT_S" "${pair#*:}" 2>&1 | hl_rtt_stats sd || true)
            if [[ $stats == *"loss_pct=0 "* && $stats != *"median_ms=NA"* ]]; then pass "reachability v${pair%%:*} over the radio link: replies, no loss ($stats)"
            else fail "reachability v${pair%%:*} over the radio link: replies, no loss (${stats:-no ping summary})"; fi
        done
        stats=$(LC_ALL=C ip netns exec "$NS_CLIENT" ping -4 -n -c "$PING_COUNT" -i "$PING_INTERVAL_S" -W "$PING_WAIT_S" "$DNS_ADDR" 2>&1 | hl_rtt_stats || true)
        line=$(hl_rtt_check "max:$CTL_MAX_RTT_MS" "$stats" || true)
        if [[ $line == *PASS* ]]; then pass "RTT ctl $stats $line"; else fail "RTT ctl $stats $line"; fi
    fi
    host_no_lab_names
}

# --- point mode (per-run verify) ------------------------------------------------------------------

fam_counts() {  # fam_counts DEV: per-band intake counters of one server-side device
    tc -s -n "$NS_SERVER" qdisc show dev "$1" 2>/dev/null | hl_fam_counts || true
}
stat_of() { awk -v k="$1" '{ for (i = 1; i <= NF; i++) { split($i, p, "="); if (p[1] == k) print p[2] } }' <<<"$2"; }

# rtt LABEL FAMILY_NUMBER DST TARGET [sd]: verify.sh's point check, one "PASS|FAIL RTT LABEL ..." line
RTT_LAST=""
rtt() {
    local label=$1 num=$2 dst=$3 target=$4 out stats verdict
    out=$(LC_ALL=C ip netns exec "$NS_CLIENT" ping "-$num" -n -c "$PING_COUNT" -i "$PING_INTERVAL_S" -W "$PING_WAIT_S" "$dst" 2>&1 || true)
    if ! stats=$(hl_rtt_stats "${5:-}" <<<"$out"); then
        fail "RTT $label: could not read ping output"
        RTT_LAST=""
        return 0
    fi
    RTT_LAST=$stats
    if verdict=$(hl_rtt_check "$target" "$stats"); then pass "RTT $label $stats $verdict"; else fail "RTT $label $stats $verdict"; fi
}

rtt_points() {
    local w0 w1 w2 i0 i1 i2 s4 s6 stats line ref
    info "targets v4=$V4_T v6=$V6_T (nominal v4=$N4 v6=$N6, raised by this session's characterised excess E)"
    w0=$(fam_counts "$WIFIR_IF_S"); i0=$(fam_counts "$WIFIR_IFB")
    rtt v4 4 "$V4_ADDR_S" "$V4_T" sd; s4=$RTT_LAST
    w1=$(fam_counts "$WIFIR_IF_S"); i1=$(fam_counts "$WIFIR_IFB")
    rtt v6 6 "$V6_ADDR_S" "$V6_T" sd; s6=$RTT_LAST
    w2=$(fam_counts "$WIFIR_IF_S"); i2=$(fam_counts "$WIFIR_IFB")
    rtt ctl 4 "$CTL_ADDR_S" "max:$CTL_MAX_RTT_MS"
    # client->server (ifb): the family's band took at least every echo request; server->client (AP):
    # replies only, so no minimum there (a blackhole sends none). Other bands: exactly zero.
    local n4 n6 spec dev fam sent rest
    n4=$(stat_of sent "$s4"); n6=$(stat_of sent "$s6")
    for spec in "ifb v4 ${n4:-0} $i0|$i1" "ap v4 0 $w0|$w1" "ifb v6 ${n6:-0} $i1|$i2" "ap v6 0 $w1|$w2"; do
        read -r dev fam sent rest <<<"$spec"
        if line=$(hl_fam_class_check "$dev" "$fam" "$sent" "${rest%%|*}" "${rest#*|}"); then pass "${line#PASS }"; else fail "${line#FAIL }"; fi
    done
    for fam in v4 v6; do
        if [[ $fam == v4 && $N4 == "$BASELINE_RTT_MS" && $N6 != "$BASELINE_RTT_MS" ]] \
           || [[ $fam == v6 && $N6 == "$BASELINE_RTT_MS" && $N4 != "$BASELINE_RTT_MS" ]]; then
            stats=$(hl_iso_ping "${fam#v}" "$([[ $fam == v4 ]] && echo "$V4_ADDR_S" || echo "$V6_ADDR_S")" || true)
            ref=$(hl_isoref_get "$fam" "$HLR_ISOREF_FILE")
            if line=$(hl_iso_check "$fam" "$([[ $fam == v4 ]] && echo "$V6_T" || echo "$V4_T")" "$stats" "$ref" \
                          "$(hl_isoref_get measured_utc "$HLR_ISOREF_FILE")" "$WIFI_ISOLATION_TOL_MS"); then
                pass "${line#PASS }"
            else
                fail "${line#FAIL } (reference: src/lab/wifi_real_isoref.sh)"
            fi
        fi
    done
    if [[ -n $ISOREF_FAM ]]; then
        local num dst target
        if [[ $ISOREF_FAM == v4 ]]; then num=4 dst=$V4_ADDR_S target=$V4_T; else num=6 dst=$V6_ADDR_S target=$V6_T; fi
        if [[ $N4 != "$BASELINE_RTT_MS" || $N6 != "$BASELINE_RTT_MS" ]]; then
            fail "ISOREF $ISOREF_FAM: both families must be at C0 (nominal v4=$N4 v6=$N6)"
        elif ! stats=$(hl_iso_ping "$num" "$dst"); then
            fail "ISOREF $ISOREF_FAM: could not read ping output"
        else
            info "isoref_stats $ISOREF_FAM $stats"
            if line=$(hl_rtt_check "$target" "$stats"); then pass "ISOREF $ISOREF_FAM $stats $line"
            else fail "ISOREF $ISOREF_FAM $stats $line"; fi
        fi
    fi
}

valid_target() {
    local n='[0-9]+(\.[0-9]+)?'
    [[ $1 == blackhole || $1 =~ ^$n$ ]]
}

parse_up_args() {  # parse_up_args ARGS...: targets, --nominal, --isoref
    (($# == 0)) && return 0
    (($# >= 2)) || { echo "error: give both targets: up V4_TARGET V6_TARGET --nominal N4 N6" >&2; exit 2; }
    V4_T=$1 V6_T=$2
    shift 2
    while (($#)); do
        case $1 in
            --nominal) (($# >= 3)) || { echo "error: --nominal needs N4 N6" >&2; exit 2; }; N4=$2 N6=$3; shift 3 ;;
            --isoref) [[ ${2:-} == v4 || ${2:-} == v6 ]] || { echo "error: --isoref needs v4 or v6" >&2; exit 2; }; ISOREF_FAM=$2; shift 2 ;;
            *) echo "error: unknown argument '$1'" >&2; exit 2 ;;
        esac
    done
    [[ -n $N4 ]] || { echo "error: point targets need --nominal N4 N6 (the scenario's nominal targets)" >&2; exit 2; }
    for t in "$V4_T" "$V6_T" "$N4" "$N6"; do
        valid_target "$t" || { echo "error: bad target '$t' (a number in ms or 'blackhole'; band targets are not used on this link)" >&2; exit 2; }
    done
}

verify_down() {
    local procs reg
    echo "== HappyLab verify down (wifi-real): $(date -u +%Y-%m-%dT%H:%M:%SZ) =="
    relay < <(hlr_restore_check sta; hlr_restore_check ap)
    host_no_lab_names
    if [[ -e $WIFIR_RUN_DIR ]]; then fail "$WIFIR_RUN_DIR removed"; else pass "$WIFIR_RUN_DIR removed"; fi
    procs=$(pgrep -a -f -- "$WIFIR_RUN_DIR/" 2>/dev/null || true)
    if [[ -z $procs ]]; then pass "no lab hostapd or wpa_supplicant running"
    else fail "no lab hostapd or wpa_supplicant running (found: ${procs//$'\n'/ | })"; fi
    reg=$(iw reg get 2>/dev/null | hlr_reg_country)
    # Restore set it to WIFIR_REG_RESTORE and checked it at once. Once NetworkManager reconnects, the host's
    # own Wi-Fi may legitimately change it again (country hints from the network it joins), so here it is
    # recorded, not judged.
    info "regulatory domain now: $reg (restore sets $WIFIR_REG_RESTORE)"
}

case $mode in
    up) shift; parse_up_args "$@"; verify_up ;;
    down) verify_down ;;
    *) echo "usage: $0 up | down" >&2; exit 2 ;;
esac

if ((fails == 0)); then
    echo "VERIFY wifi-real $mode: PASS ($checks checks)"
else
    echo "VERIFY wifi-real $mode: FAIL ($fails of $checks failed)"
    exit 1
fi
