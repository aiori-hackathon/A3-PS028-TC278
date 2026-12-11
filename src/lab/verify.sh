#!/usr/bin/env bash
# Verify the HappyLab lab. Read-only: it changes nothing.
#
#   sudo src/lab/verify.sh up [V4_TARGET V6_TARGET]   # lab present, RTT on target
#   sudo src/lab/verify.sh up 20 20 --isoref v4|v6    # wifi only: also measure that family's isolation
#                                                     # reference (wifi_isoref.sh calls this)
#   sudo src/lab/verify.sh up 20 20 --quic            # veth only, QUIC sessions: also probe UDP 443
#   sudo src/lab/verify.sh down                       # nothing of the lab left
#
# --quic (opt-in; orchestrate.py --scheme quic passes it): after the ICMP RTT lines, a "QUICVN v4" and
# "QUICVN v6" line from src/lab/quic_vn_probe.py, which sends 1200-byte QUIC packets with a reserved
# version to the lab server's UDP 443 and times the Version Negotiation replies (packet-level: UDP).
# They are checked against the same targets as the RTT lines, so a UDP blackhole must drop silently
# and a delayed family must show the delay over UDP as well as ICMP.
# If nothing listens on UDP 443 in hl-server (no QUIC server running, as in a pre-flight check before a
# session starts it), the probe is not run: one "SKIP QUICVN" line says so, it counts as neither PASS nor
# FAIL, and the exit status is unchanged. The orchestrator starts the server for each QUIC session and
# refuses any verify of a QUIC run without a PASS QUICVN line for both families, so a server that stops
# mid-session still fails the run. Without --quic the output is exactly as before.
#
# V4_TARGET / V6_TARGET: expected RTT in ms (default: BASELINE_RTT_MS from lab.env),
# or "blackhole" when 100% loss is expected. That point check is the default.
# Band targets (band:loss:... or band:jitter:..., see hl_rtt_check in lib.sh) are for partial-loss
# and jitter links: the scenario declares the band, the target carries its ping count N, and the
# pings go out every BAND_PING_INTERVAL_S. The observed values are printed on the RTT line.
# Every check prints PASS or FAIL; all checks run, then the script exits 1 if any failed.
# RTT lines are measured with ping from inside hl-client (packet-level evidence);
# netem lines are configuration only, not ground truth.
#
# The wifi-hwsim variant (setup.sh --link wifi) is detected, not chosen: verify up then prints
# "INFO link=wifi-hwsim" and checks the 802.11 link instead of the v4/v6 veths (association, radios,
# daemons, power save, per-family netem bands, the client qdisc), adds sd_ms to the RTT lines, an
# isolation line (while the other family is impaired, the unimpaired family's 50-ping median stays within
# WIFI_ISOLATION_TOL_MS of its own C0 median from the start of the session, wifi_isoref.sh) and classification lines (each family's pings land only in its own netem
# band, from the band counters). The veth checks and their output are unchanged.
set -euo pipefail

# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
# shellcheck source=wifi.sh
source "$(dirname "${BASH_SOURCE[0]}")/wifi.sh"
need_root

mode=${1:-up}
checks=0
fails=0

pass() { checks=$((checks + 1)); printf 'PASS %s\n' "$*"; }
fail() { checks=$((checks + 1)); fails=$((fails + 1)); printf 'FAIL %s\n' "$*"; }
info() { printf 'INFO %s\n' "$*"; }
skip() { printf 'SKIP %s\n' "$*"; }   # a check deliberately not run: neither PASS nor FAIL

# expect DESCRIPTION TEXT NEEDLE...: pass if TEXT contains every NEEDLE
expect() {
    local desc=$1 text=$2 needle
    shift 2
    for needle in "$@"; do
        if [[ $text != *"$needle"* ]]; then
            fail "$desc (missing: $needle)"
            return 0
        fi
    done
    pass "$desc"
}

# expect_empty DESCRIPTION TEXT
expect_empty() {
    if [[ -z $2 ]]; then pass "$1"; else fail "$1 (found: ${2//$'\n'/ | })"; fi
}

# --- host-namespace safety (read-only) ---------------------------------------
host_checks() {
    local links routes
    links=$(ip -o link show | awk -F': ' '{print $2}' | sed 's/@.*//' | grep -E '^hl-' || true)
    expect_empty "host: no hl-* interfaces in the host namespace" "$links"
    routes=$( { ip -4 route show table all; ip -6 route show table all; } 2>/dev/null \
              | grep -E "$HL_HOST_LAB_RE" || true)
    expect_empty "host: no lab prefixes in host routes" "$routes"
    if [[ -n $(ip -4 route show default) ]]; then
        pass "host: IPv4 default route present ($(ip -4 route show default | head -1))"
    else
        fail "host: IPv4 default route missing (also happens if Wi-Fi is down)"
    fi
    info "host IPv6 default: $(ip -6 route show default | head -1)"
    if grep -q 'hl\.test' /etc/hosts; then
        fail "host: /etc/hosts must not mention hl.test"
    else
        pass "host: /etc/hosts does not mention hl.test"
    fi
}

# --- one interface end -------------------------------------------------------
# check_end NS IF MAC FAMILY ADDR/LEN
check_end() {
    local ns=$1 dev=$2 mac=$3 family=$4 addr=$5 link a4 a6
    link=$(ip -n "$ns" -o link show dev "$dev" 2>&1 || true)
    expect "$ns/$dev: up, MAC $mac" "$link" "state UP" "link/ether $mac"
    a4=$(ip -n "$ns" -o -4 addr show dev "$dev" 2>/dev/null || true)
    a6=$(ip -n "$ns" -o -6 addr show dev "$dev" 2>/dev/null || true)
    if [[ $family == 4 ]]; then
        expect "$ns/$dev: has $addr" "$a4" "inet $addr "
        expect_empty "$ns/$dev: no IPv6 address" "$a6"
    else
        expect "$ns/$dev: has $addr" "$a6" "inet6 $addr "
        expect_empty "$ns/$dev: no IPv4 address" "$a4"
        local line
        line=$(grep -F "inet6 $addr " <<<"$a6" || true)
        if [[ -z $line || $line == *tentative* || $line == *dadfailed* ]]; then
            fail "$ns/$dev: IPv6 address is tentative or failed DAD"
        else
            pass "$ns/$dev: IPv6 address usable (not tentative)"
        fi
    fi
}

# check_neigh NS IF ADDR MAC
check_neigh() {
    local out
    out=$(ip -n "$1" neigh show "$3" dev "$2" 2>&1 || true)
    expect "$1/$2: static neighbour $3" "$out" "lladdr $4" "PERMANENT"
}

# check_netem NS IF: present on impaired links; printed as configuration only
check_netem() {
    local out
    out=$(tc -n "$1" qdisc show dev "$2" 2>&1 || true)
    expect "$1/$2: netem qdisc present" "$out" "qdisc netem"
    info "$1/$2 netem config (not ground truth): $(grep netem <<<"$out" || true)"
}

# check_file_in_ns DESCRIPTION PATH EXPECTED: what hl-client actually sees at PATH
check_file_in_ns() {
    local seen
    seen=$(ip netns exec "$NS_CLIENT" cat "$2" 2>&1 || true)
    if [[ $seen == "$3" ]]; then
        pass "$1"
    else
        fail "$1 (hl-client sees: ${seen//$'\n'/ | })"
    fi
}

# rtt LABEL NS FAMILY DST TARGET: measure real RTT with ping and compare to TARGET
rtt() {
    local label=$1 ns=$2 family=$3 dst=$4 target=$5 out stats verdict
    local count=$PING_COUNT interval=$PING_INTERVAL_S want_sd="" band_n
    band_n=$(hl_band_pings "$target")
    if [[ -n $band_n ]]; then
        count=$band_n interval=$BAND_PING_INTERVAL_S want_sd=sd
    elif [[ ${HL_LINK:-veth} == wifi-hwsim && $label != ctl ]]; then
        want_sd=sd
    fi
    out=$(LC_ALL=C ip netns exec "$ns" ping "-$family" -n -c "$count" \
          -i "$interval" -W "$PING_WAIT_S" "$dst" 2>&1 || true)
    if ! stats=$(hl_rtt_stats "$want_sd" <<<"$out"); then
        fail "RTT $label: could not read ping output"
        sed 's/^/  | /' <<<"$out"
        RTT_LAST=""
        return 0
    fi
    RTT_LAST=$stats
    if verdict=$(hl_rtt_check "$target" "$stats"); then
        pass "RTT $label $stats $verdict"
    else
        fail "RTT $label $stats $verdict"
    fi
}

# quic_server_listening: true if any UDP socket in hl-server is bound to port 443 (ss output, not a probe)
quic_server_listening() {
    local out
    out=$(ip netns exec "$NS_SERVER" ss -Hlun 'sport = :443' 2>/dev/null || true)
    [[ -n $out ]]
}

# quicvn LABEL FAMILY DST TARGET: UDP 443 round trip (QUIC Version Negotiation) compared to TARGET
quicvn() {
    local label=$1 family=$2 dst=$3 target=$4 out stats verdict
    out=$(LC_ALL=C ip netns exec "$NS_CLIENT" env -i PATH=/usr/bin:/bin /usr/bin/python3 -I \
          "$(dirname "${BASH_SOURCE[0]}")/quic_vn_probe.py" "-$family" "$dst" \
          -c "$PING_COUNT" -i "$PING_INTERVAL_S" -W "$PING_WAIT_S" 2>&1 || true)
    if ! stats=$(hl_rtt_stats "" <<<"$out"); then
        fail "QUICVN $label: could not read probe output"
        sed 's/^/  | /' <<<"$out"
        return 0
    fi
    if verdict=$(hl_rtt_check "$target" "$stats"); then
        pass "QUICVN $label $stats $verdict"
    else
        fail "QUICVN $label $stats $verdict"
    fi
}

valid_target() {
    local n='[0-9]+(\.[0-9]+)?'
    [[ $1 == blackhole || $1 =~ ^$n$ || $1 =~ ^band:loss:$n:$n:$n:[0-9]+$ \
       || $1 =~ ^band:jitter:$n:$n:$n:$n:[0-9]+$ ]]
}

# --- wifi-hwsim variant ------------------------------------------------------

# stat_of KEY STATS: one value from a hl_rtt_stats line
stat_of() { awk -v k="$1" '{ for (i = 1; i <= NF; i++) { split($i, p, "="); if (p[1] == k) print p[2] } }' <<<"$2"; }

fam_counts() {  # fam_counts DEV: per-band intake counters of one server-side device
    tc -s -n "$NS_SERVER" qdisc show dev "$1" 2>/dev/null | hl_fam_counts || true
}

# check_wifi_end NS DEV MAC V4 V6: one end of the 802.11 link carries both families
check_wifi_end() {
    local ns=$1 dev=$2 mac=$3 v4=$4 v6=$5 link a4 a6 line
    link=$(ip -n "$ns" -o link show dev "$dev" 2>&1 || true)
    expect "$ns/$dev: up, MAC $mac" "$link" "UP" "link/ether $mac"
    a4=$(ip -n "$ns" -o -4 addr show dev "$dev" 2>/dev/null || true)
    a6=$(ip -n "$ns" -o -6 addr show dev "$dev" 2>/dev/null || true)
    expect "$ns/$dev: has $v4" "$a4" "inet $v4 "
    expect "$ns/$dev: has $v6" "$a6" "inet6 $v6 "
    line=$(grep -F "inet6 $v6 " <<<"$a6" || true)
    if [[ -z $line || $line == *tentative* || $line == *dadfailed* ]]; then
        fail "$ns/$dev: IPv6 address is tentative or failed DAD"
    else
        pass "$ns/$dev: IPv6 address usable (not tentative)"
    fi
}

# check_fam_tree DEV: the per-family prio tree and filters (family_netem.sh) on one server-side device
check_fam_tree() {
    local dev=$1 q f
    q=$(tc -n "$NS_SERVER" qdisc show dev "$dev" 2>&1 || true)
    expect "$NS_SERVER/$dev: prio root, default band pfifo, netem in the v4 and v6 bands" "$q" \
        "qdisc prio 1: root" "qdisc pfifo 10: parent 1:1" "qdisc netem 20: parent 1:2" "qdisc netem 30: parent 1:3"
    f=$(tc -n "$NS_SERVER" filter show dev "$dev" parent 1: 2>&1 || true)
    expect "$NS_SERVER/$dev: filters protocol ip -> 1:2, protocol ipv6 -> 1:3" "$f" \
        "protocol ip pref 1 matchall" "flowid 1:2" "protocol ipv6 pref 2 matchall" "flowid 1:3"
    info "$NS_SERVER/$dev v4 band netem config (not ground truth): $(grep 'netem 20:' <<<"$q" || true)"
    info "$NS_SERVER/$dev v6 band netem config (not ground truth): $(grep 'netem 30:' <<<"$q" || true)"
}

verify_wifi_link() {
    local phy ns pair drv st ps sd kinds dev
    # The driver is read in the phy's own namespace: /sys/class/ieee80211 is namespace-tagged, so the
    # host's sysfs never lists a lab phy. ethtool on the phy's interface is a second, independent source.
    for pair in "$NS_SERVER:$WIFI_PHY_S:$WIFI_IF_S" "$NS_CLIENT:$WIFI_PHY_C:$WIFI_IF_C"; do
        IFS=: read -r ns phy dev <<<"$pair"
        if hl_phy_in_ns "$ns" "$phy"; then pass "radio $phy is in $ns"; else fail "radio $phy is in $ns"; fi
        drv=$(hl_phy_driver "$ns" "$phy")
        if [[ $drv == mac80211_hwsim ]]; then pass "radio $phy: driver mac80211_hwsim (sysfs in $ns)"
        else fail "radio $phy: driver mac80211_hwsim (sysfs in $ns: got '${drv:-none}')"; fi
        drv=$(hl_if_driver "$ns" "$dev")
        if [[ $drv == mac80211_hwsim ]]; then pass "$ns/$dev: driver mac80211_hwsim (ethtool)"
        else fail "$ns/$dev: driver mac80211_hwsim (ethtool: got '${drv:-none}')"; fi
        # rfkill is global: Wi-Fi off or airplane mode on the host also blocks the lab radios. A state
        # that cannot be read is its own failure, never reported as a block.
        drv=$(hl_rfkill "$ns" "$phy")
        case $(hl_rfkill_verdict "$drv") in
            PASS) pass "radio $phy: rfkill unblocked (sysfs in $ns: $drv)" ;;
            UNREAD) fail "radio $phy: could not read rfkill state (sysfs in $ns: $drv)" ;;
            *) fail "radio $phy: rfkill blocked (sysfs in $ns: $drv; do not toggle Wi-Fi or airplane mode while the lab runs)" ;;
        esac
    done
    if hl_pid_alive_in "$NS_SERVER" "$HL_HOSTAPD_PID"; then pass "hostapd running in $NS_SERVER"
    else fail "hostapd running in $NS_SERVER"; fi
    if hl_pid_alive_in "$NS_CLIENT" "$HL_WPA_PID"; then pass "wpa_supplicant running in $NS_CLIENT"
    else fail "wpa_supplicant running in $NS_CLIENT"; fi

    st=$(ns_run "$NS_CLIENT" wpa_cli -p "$HL_WPA_CTRL" -i "$WIFI_IF_C" status 2>/dev/null | hl_wpa_status || true)
    expect "$NS_CLIENT/$WIFI_IF_C: associated ($st)" "$st" "wpa_state=COMPLETED" "bssid=$WIFI_MAC_S" \
        "freq=$WIFI_FREQ_MHZ" "ssid=$WIFI_SSID" "key_mgmt=WPA2-PSK" "pairwise_cipher=CCMP"
    sd=$(ns_run "$NS_SERVER" iw dev "$WIFI_IF_S" station dump 2>/dev/null | hl_station_dump || true)
    if [[ $(grep -c '^station ' <<<"$sd" || true) == 1 && $sd == *"mac=$WIFI_MAC_C "* \
          && $sd == *"authorized=yes"* && $sd == *"associated=yes"* ]]; then
        pass "$NS_SERVER/$WIFI_IF_S: exactly one station, $WIFI_MAC_C, authorized and associated ($sd)"
    else
        fail "$NS_SERVER/$WIFI_IF_S: exactly one station, $WIFI_MAC_C, authorized and associated (${sd//$'\n'/ | })"
    fi
    ps=$(ns_run "$NS_CLIENT" iw dev "$WIFI_IF_C" get power_save 2>/dev/null | hl_power_save || true)
    if [[ $ps == off ]]; then pass "$NS_CLIENT/$WIFI_IF_C: power save off"
    else fail "$NS_CLIENT/$WIFI_IF_C: power save off (got '$ps')"; fi

    check_wifi_end "$NS_SERVER" "$WIFI_IF_S" "$WIFI_MAC_S" "$V4_ADDR_S/$V4_PREFIX_LEN" "$V6_ADDR_S/$V6_PREFIX_LEN"
    check_wifi_end "$NS_CLIENT" "$WIFI_IF_C" "$WIFI_MAC_C" "$V4_ADDR_C/$V4_PREFIX_LEN" "$V6_ADDR_C/$V6_PREFIX_LEN"
    check_end "$NS_CLIENT" "$CTL_IF_C" "$CTL_MAC_C" 4 "$CTL_ADDR_C/$CTL_PREFIX_LEN"
    check_end "$NS_SERVER" "$CTL_IF_S" "$CTL_MAC_S" 4 "$CTL_ADDR_S/$CTL_PREFIX_LEN"
    check_neigh "$NS_CLIENT" "$WIFI_IF_C" "$V4_ADDR_S" "$WIFI_MAC_S"
    check_neigh "$NS_SERVER" "$WIFI_IF_S" "$V4_ADDR_C" "$WIFI_MAC_C"
    check_neigh "$NS_CLIENT" "$WIFI_IF_C" "$V6_ADDR_S" "$WIFI_MAC_S"
    check_neigh "$NS_SERVER" "$WIFI_IF_S" "$V6_ADDR_C" "$WIFI_MAC_C"
    expect "$NS_CLIENT: IPv4 default route via the 802.11 link" \
        "$(ip -n "$NS_CLIENT" -4 route show default 2>&1 || true)" "via $V4_ADDR_S dev $WIFI_IF_C"
    expect "$NS_CLIENT: IPv6 default route via the 802.11 link" \
        "$(ip -n "$NS_CLIENT" -6 route show default 2>&1 || true)" "via $V6_ADDR_S dev $WIFI_IF_C"

    expect "$NS_SERVER/$WIFI_IFB: ifb up" "$(ip -n "$NS_SERVER" -o link show dev "$WIFI_IFB" 2>&1 || true)" "UP,LOWER_UP"
    expect "$NS_SERVER/$WIFI_IF_S: ingress redirected to $WIFI_IFB" \
        "$(tc -n "$NS_SERVER" filter show dev "$WIFI_IF_S" ingress 2>&1 || true)" "matchall" "Redirect to device $WIFI_IFB"
    check_fam_tree "$WIFI_IF_S"
    check_fam_tree "$WIFI_IFB"

    # The client interface is the capture point: only the kernel's work-conserving default qdisc.
    kinds=$(tc -n "$NS_CLIENT" qdisc show dev "$WIFI_IF_C" 2>/dev/null | hl_qdisc_kinds || true)
    if hl_client_qdisc_ok "$kinds"; then
        pass "$NS_CLIENT/$WIFI_IF_C: only default work-conserving qdiscs ($kinds)"
    else
        fail "$NS_CLIENT/$WIFI_IF_C: only default work-conserving qdiscs (got '$kinds')"
    fi
    info "$NS_CLIENT/$WIFI_IF_C qdisc counters: $(tc -s -n "$NS_CLIENT" qdisc show dev "$WIFI_IF_C" 2>/dev/null | hl_qdisc_drops || true)"
    local q
    for q in "$NS_CLIENT:$CTL_IF_C" "$NS_SERVER:$CTL_IF_S"; do
        if [[ $(tc -n "${q%%:*}" qdisc show dev "${q#*:}" 2>&1 || true) == *netem* ]]; then
            fail "${q%%:*}/${q#*:}: must carry no netem"
        else
            pass "${q%%:*}/${q#*:}: no netem"
        fi
    done
}

# isolation FAMILY FAMILY_NUMBER DST OTHER_TARGET: while the other family is impaired, this (unimpaired)
# family's median over WIFI_ISOLATION_PINGS pings must stay within WIFI_ISOLATION_TOL_MS of its own C0
# median from the start of the session (wifi_isoref.sh). Revised after the pilot of 5 Dec 2026, which
# compared a 10-ping median with the nominal 20 ms (docs/findings/wifi_sim.md).
isolation() {
    local fam=$1 stats line
    stats=$(hl_iso_ping "$2" "$3" || true)
    if line=$(hl_iso_check "$fam" "$4" "$stats" "$(hl_isoref_get "$fam")" "$(hl_isoref_get measured_utc)" \
                  "$WIFI_ISOLATION_TOL_MS"); then
        pass "${line#PASS }"
    else
        fail "${line#FAIL }"
    fi
}

# class_check LABEL FAMILY SENT BEFORE AFTER (hl_fam_class_check prints PASS/FAIL)
class_check() {
    local line
    if line=$(hl_fam_class_check "$@"); then pass "${line#PASS }"; else fail "${line#FAIL }"; fi
}

verify_up() {
    local v4_target=${1:-$BASELINE_RTT_MS} v6_target=${2:-$BASELINE_RTT_MS} ns
    for t in "$v4_target" "$v6_target"; do
        valid_target "$t" || { echo "error: bad target '$t' (use a number in ms, 'blackhole', or a band:loss:/band:jitter: target)" >&2; exit 2; }
    done
    HL_LINK=$(hl_link_type)
    if [[ $HL_LINK == wifi-real ]]; then
        echo "error: the wifi-real testbed is up; verify it with sudo src/lab/wifi_real_verify.sh up" >&2
        exit 2
    fi
    if [[ -n $ISOREF_FAM && $HL_LINK != wifi-hwsim ]]; then
        echo "error: --isoref is for the wifi-hwsim lab only" >&2
        exit 2
    fi
    if [[ $QUIC_PROBE == 1 && $HL_LINK != veth ]]; then
        echo "error: --quic is for the veth lab only (QUIC runs are not measured over wifi-hwsim)" >&2
        exit 2
    fi
    if [[ $HL_LINK == wifi-hwsim ]]; then
        verify_up_wifi "$v4_target" "$v6_target"
        return 0
    fi
    echo "== HappyLab verify up: $(date -u +%Y-%m-%dT%H:%M:%SZ) targets v4=$v4_target v6=$v6_target =="

    for ns in "$NS_CLIENT" "$NS_SERVER"; do
        if ns_exists "$ns"; then pass "namespace $ns exists"; else fail "namespace $ns exists"; fi
    done

    check_end "$NS_CLIENT" "$V4_IF_C"  "$V4_MAC_C"  4 "$V4_ADDR_C/$V4_PREFIX_LEN"
    check_end "$NS_SERVER" "$V4_IF_S"  "$V4_MAC_S"  4 "$V4_ADDR_S/$V4_PREFIX_LEN"
    check_end "$NS_CLIENT" "$V6_IF_C"  "$V6_MAC_C"  6 "$V6_ADDR_C/$V6_PREFIX_LEN"
    check_end "$NS_SERVER" "$V6_IF_S"  "$V6_MAC_S"  6 "$V6_ADDR_S/$V6_PREFIX_LEN"
    check_end "$NS_CLIENT" "$CTL_IF_C" "$CTL_MAC_C" 4 "$CTL_ADDR_C/$CTL_PREFIX_LEN"
    check_end "$NS_SERVER" "$CTL_IF_S" "$CTL_MAC_S" 4 "$CTL_ADDR_S/$CTL_PREFIX_LEN"

    check_neigh "$NS_CLIENT" "$V4_IF_C" "$V4_ADDR_S" "$V4_MAC_S"
    check_neigh "$NS_SERVER" "$V4_IF_S" "$V4_ADDR_C" "$V4_MAC_C"
    check_neigh "$NS_CLIENT" "$V6_IF_C" "$V6_ADDR_S" "$V6_MAC_S"
    check_neigh "$NS_SERVER" "$V6_IF_S" "$V6_ADDR_C" "$V6_MAC_C"

    expect "$NS_CLIENT: IPv4 default route via v4 link" \
        "$(ip -n "$NS_CLIENT" -4 route show default 2>&1 || true)" "via $V4_ADDR_S dev $V4_IF_C"
    expect "$NS_CLIENT: IPv6 default route via v6 link" \
        "$(ip -n "$NS_CLIENT" -6 route show default 2>&1 || true)" "via $V6_ADDR_S dev $V6_IF_C"

    local port_start
    port_start=$(ip netns exec "$NS_SERVER" sysctl -n net.ipv4.ip_unprivileged_port_start 2>&1 || true)
    if [[ $port_start == 0 ]]; then
        pass "$NS_SERVER: unprivileged ports start at 0"
    else
        fail "$NS_SERVER: unprivileged ports start at 0 (got $port_start)"
    fi

    # Impairment is server-side only: server end egress + ifb fed by the server end's ingress.
    local pair dev ifb
    for pair in "$V4_IF_S:$V4_IFB" "$V6_IF_S:$V6_IFB"; do
        dev=${pair%%:*} ifb=${pair#*:}
        expect "$NS_SERVER/$ifb: ifb up" "$(ip -n "$NS_SERVER" -o link show dev "$ifb" 2>&1 || true)" "UP,LOWER_UP"
        expect "$NS_SERVER/$dev: ingress redirected to $ifb" \
            "$(tc -n "$NS_SERVER" filter show dev "$dev" ingress 2>&1 || true)" "matchall" "Redirect to device $ifb"
        check_netem "$NS_SERVER" "$dev"
        check_netem "$NS_SERVER" "$ifb"
    done

    # Client interfaces are the capture point: no qdisc may delay or drop there. The ctl link is never impaired.
    local q out
    for q in "$NS_CLIENT:$V4_IF_C" "$NS_CLIENT:$V6_IF_C" "$NS_CLIENT:$CTL_IF_C" "$NS_SERVER:$CTL_IF_S"; do
        out=$(tc -n "${q%%:*}" qdisc show dev "${q#*:}" 2>&1 || true)
        if [[ $out == *netem* ]]; then
            fail "${q%%:*}/${q#*:}: must carry no netem"
        else
            pass "${q%%:*}/${q#*:}: no netem"
        fi
    done

    check_file_in_ns "$NS_CLIENT sees lab resolv.conf (bind mount works)" /etc/resolv.conf "$(hl_resolv_conf)"
    check_file_in_ns "$NS_CLIENT sees lab gai.conf (bind mount works)" /etc/gai.conf "$(hl_gai_conf)"

    host_checks

    rtt v4  "$NS_CLIENT" 4 "$V4_ADDR_S"  "$v4_target"
    rtt v6  "$NS_CLIENT" 6 "$V6_ADDR_S"  "$v6_target"
    rtt ctl "$NS_CLIENT" 4 "$CTL_ADDR_S" "max:$CTL_MAX_RTT_MS"
    if [[ $QUIC_PROBE == 1 ]]; then
        if quic_server_listening; then
            quicvn v4 4 "$V4_ADDR_S" "$v4_target"
            quicvn v6 6 "$V6_ADDR_S" "$v6_target"
        else
            skip "QUICVN v4 v6: no QUIC server listening on UDP 443 in $NS_SERVER, so the UDP probe was not run" \
                 "(the orchestrator starts the server for each QUIC session; a QUIC run needs both QUICVN lines)"
        fi
    fi
}

verify_up_wifi() {
    local v4_target=$1 v6_target=$2 ns w0 w1 w2 i0 i1 i2 s4 s6 port_start
    echo "== HappyLab verify up (wifi-hwsim): $(date -u +%Y-%m-%dT%H:%M:%SZ) targets v4=$v4_target v6=$v6_target =="
    info "link=wifi-hwsim"
    for ns in "$NS_CLIENT" "$NS_SERVER"; do
        if ns_exists "$ns"; then pass "namespace $ns exists"; else fail "namespace $ns exists"; fi
    done
    verify_wifi_link
    port_start=$(ip netns exec "$NS_SERVER" sysctl -n net.ipv4.ip_unprivileged_port_start 2>&1 || true)
    if [[ $port_start == 0 ]]; then
        pass "$NS_SERVER: unprivileged ports start at 0"
    else
        fail "$NS_SERVER: unprivileged ports start at 0 (got $port_start)"
    fi
    check_file_in_ns "$NS_CLIENT sees lab resolv.conf (bind mount works)" /etc/resolv.conf "$(hl_resolv_conf)"
    check_file_in_ns "$NS_CLIENT sees lab gai.conf (bind mount works)" /etc/gai.conf "$(hl_gai_conf)"
    host_checks
    if [[ -z $(hl_host_hwsim_phys) ]]; then pass "host: no hwsim radios in the host namespace"
    else fail "host: no hwsim radios in the host namespace (found: $(hl_host_hwsim_phys | tr '\n' ' '))"; fi

    # RTT per family, with the band counters read around each family's pings (classification)
    w0=$(fam_counts "$WIFI_IF_S"); i0=$(fam_counts "$WIFI_IFB")
    rtt v4 "$NS_CLIENT" 4 "$V4_ADDR_S" "$v4_target"; s4=$RTT_LAST
    w1=$(fam_counts "$WIFI_IF_S"); i1=$(fam_counts "$WIFI_IFB")
    rtt v6 "$NS_CLIENT" 6 "$V6_ADDR_S" "$v6_target"; s6=$RTT_LAST
    w2=$(fam_counts "$WIFI_IF_S"); i2=$(fam_counts "$WIFI_IFB")
    rtt ctl "$NS_CLIENT" 4 "$CTL_ADDR_S" "max:$CTL_MAX_RTT_MS"

    # client->server (ifb): the family's band took at least every echo request; server->client (AP):
    # replies only, so no minimum there (a blackhole sends none). Other bands: exactly zero.
    class_check "ifb" v4 "$(stat_of sent "$s4")" "$i0" "$i1"
    class_check "ap" v4 0 "$w0" "$w1"
    class_check "ifb" v6 "$(stat_of sent "$s6")" "$i1" "$i2"
    class_check "ap" v6 0 "$w1" "$w2"

    if [[ $v4_target == "$BASELINE_RTT_MS" && $v6_target != "$BASELINE_RTT_MS" ]]; then isolation v4 4 "$V4_ADDR_S" "$v6_target"; fi
    if [[ $v6_target == "$BASELINE_RTT_MS" && $v4_target != "$BASELINE_RTT_MS" ]]; then isolation v6 6 "$V6_ADDR_S" "$v4_target"; fi
    # The isolation reference is measured here, at the isolation check's own place in a verify (after the
    # same RTT, ctl and counter reads), so the two differ only in the other family's netem.
    if [[ -n $ISOREF_FAM ]]; then isoref_point "$ISOREF_FAM" "$v4_target" "$v6_target"; fi
}

# isoref_point FAMILY V4_TARGET V6_TARGET: the isolation reference for FAMILY, with both families at C0:
# hl_iso_ping, exactly as isolation() pings, plus the C0 point check. The stats go on an INFO line that
# wifi_isoref.sh reads.
isoref_point() {
    local fam=$1 num dst stats verdict
    case $fam in
        v4) num=4 dst=$V4_ADDR_S ;;
        v6) num=6 dst=$V6_ADDR_S ;;
    esac
    if [[ $2 != "$BASELINE_RTT_MS" || $3 != "$BASELINE_RTT_MS" ]]; then
        fail "ISOREF $fam: both families must be at C0 (targets v4=$2 v6=$3)"
        return 0
    fi
    if ! stats=$(hl_iso_ping "$num" "$dst"); then
        fail "ISOREF $fam: could not read ping output"
        return 0
    fi
    info "isoref_stats $fam $stats"
    if verdict=$(hl_rtt_check "$BASELINE_RTT_MS" "$stats"); then pass "ISOREF $fam $stats $verdict"
    else fail "ISOREF $fam $stats $verdict"; fi
}

verify_down() {
    echo "== HappyLab verify down: $(date -u +%Y-%m-%dT%H:%M:%SZ) =="
    local ns
    for ns in "$NS_CLIENT" "$NS_SERVER"; do
        if ns_exists "$ns"; then fail "namespace $ns removed"; else pass "namespace $ns removed"; fi
    done
    local left
    left=$(ip netns list 2>/dev/null | awk '{print $1}' | grep -E '^hl-' || true)
    expect_empty "no hl-* namespaces left" "$left"
    if [[ -e $NETNS_ETC ]]; then
        fail "$NETNS_ETC removed"
    else
        pass "$NETNS_ETC removed"
    fi
    host_checks
    # wifi-hwsim leftovers: always checked. After a teardown the link type can no longer be read, and
    # every check passes on a host that never ran the wifi variant.
    local line
    while IFS= read -r line; do
        case $line in
            "PASS "*) pass "${line#PASS }" ;;
            "FAIL "*) fail "${line#FAIL }" ;;
            *) printf '%s\n' "$line" ;;
        esac
    done < <(hl_wifi_leftovers)
    if [[ -d /sys/module/mac80211_hwsim ]]; then
        info "mac80211_hwsim is still loaded; unload it with: sudo modprobe -r mac80211_hwsim"
    fi
}

ISOREF_FAM=""
QUIC_PROBE=0
case $mode in
    up)   shift || true
          up_args=()
          while (($#)); do
              if [[ $1 == --quic ]]; then
                  QUIC_PROBE=1
                  shift
              elif [[ $1 == --isoref ]]; then
                  [[ ${2:-} == v4 || ${2:-} == v6 ]] || { echo "error: --isoref needs v4 or v6" >&2; exit 2; }
                  ISOREF_FAM=$2
                  shift 2
              else
                  up_args+=("$1")
                  shift
              fi
          done
          verify_up "${up_args[@]}" ;;
    down) verify_down ;;
    *)    echo "usage: $0 up [V4_TARGET V6_TARGET] | down" >&2; exit 2 ;;
esac

if ((fails == 0)); then
    echo "VERIFY $mode: PASS ($checks checks)"
else
    echo "VERIFY $mode: FAIL ($fails of $checks failed)"
    exit 1
fi
