# shellcheck shell=bash
# The wifi-hwsim lab variant: one dual-stack 802.11 link between hl-server (AP) and hl-client (STA),
# built from two mac80211_hwsim radios. Sourced by setup.sh, teardown.sh, verify.sh and wifi_state.sh
# after lib.sh; never executed.
#
# hwsim is an ideal medium: in-kernel frame delivery, no wmediumd, so no interference, fading,
# contention, loss or airtime model. This variant tests whether the Linux 802.11 stack and a shared
# dual-stack link change the race, not how a real radio behaves.
#
# Host safety:
# - Radios are created over netlink inside hl-server (src/lab/hwsim_radio.py), never with
#   `modprobe radios=N`, so no wlan interface ever appears in the host namespace and NetworkManager
#   manages none. rfkill is not namespaced: NetworkManager does see (and logs) each radio's rfkill
#   switch, and a global block (Wi-Fi off, airplane mode, a laptop wlan key) also blocks the lab radios.
#   verify.sh and every run check that both are unblocked. Every command names the lab phys
#   (WIFI_PHY_*); nothing selects a phy by index.
# - hostapd has no country_code and no 802.11d: the regulatory domain is global and would change the
#   host's own Wi-Fi. Channel 1 (2.4 GHz) works in the world domain.
# - wpa_supplicant runs without -u (no D-Bus), with its own config and control directory, so it never
#   meets the host's NetworkManager-managed wpa_supplicant.
# - Both daemons start under `env -i` (no ROS or other session variables).

HL_WIFI_PATH=/usr/sbin:/usr/bin:/sbin:/bin
HL_HOSTAPD_CONF=$WIFI_RUN_DIR/hostapd.conf
HL_HOSTAPD_PID=$WIFI_RUN_DIR/hostapd.pid
HL_HOSTAPD_LOG=$WIFI_RUN_DIR/hostapd.log
HL_HOSTAPD_CTRL=$WIFI_RUN_DIR/hostapd
HL_WPA_CONF=$WIFI_RUN_DIR/wpa_supplicant.conf
HL_WPA_PID=$WIFI_RUN_DIR/wpa_supplicant.pid
HL_WPA_LOG=$WIFI_RUN_DIR/wpa_supplicant.log
HL_WPA_CTRL=$WIFI_RUN_DIR/wpa_supplicant
# The session's own C0 reference for the isolation check (written by wifi_isoref.sh, read by verify.sh).
HL_ISOREF_FILE=$WIFI_RUN_DIR/isolation_ref
# Every file setup writes under WIFI_RUN_DIR (teardown removes exactly these, then the directories).
# The control sockets normally go when their daemon exits; they are listed for a daemon that was killed.
HL_WIFI_FILES=("$HL_HOSTAPD_CONF" "$HL_HOSTAPD_PID" "$HL_HOSTAPD_LOG" "$HL_WPA_CONF" "$HL_WPA_PID" "$HL_WPA_LOG"
               "$HL_ISOREF_FILE" "$HL_HOSTAPD_CTRL/$WIFI_IF_S" "$HL_WPA_CTRL/$WIFI_IF_C")
# Where verify.sh down looks for hwsim radios left anywhere (overridable for the tests).
# /sys/class/mac80211_hwsim lists one entry per hwsim radio; unlike /sys/class/ieee80211 it is not
# tagged by network namespace, so it shows radios in every namespace. debugfs (if mounted) names every
# phy of every namespace under ieee80211/.
HL_HWSIM_CLASS_DIR=${HL_HWSIM_CLASS_DIR:-/sys/class/mac80211_hwsim}
HL_IEEE80211_CLASS_DIR=${HL_IEEE80211_CLASS_DIR:-/sys/class/ieee80211}
HL_IEEE80211_DEBUGFS=${HL_IEEE80211_DEBUGFS:-/sys/kernel/debug/ieee80211}

# ns_run NS CMD...: run a command inside a lab namespace with an empty environment.
ns_run() {
    local ns=$1
    shift
    ip netns exec "$ns" env -i PATH="$HL_WIFI_PATH" "$@"
}

hl_hwsim_radio() {  # hl_hwsim_radio NS new|del|list [NAME]
    local ns=$1
    shift
    ns_run "$ns" /usr/bin/python3 -I "$HL_LAB_DIR/hwsim_radio.py" "$@"
}

# hl_phy_in_ns NS PHY: true if PHY is visible from NS.
hl_phy_in_ns() {
    ns_run "$1" iw phy "$2" info >/dev/null 2>&1
}

# /sys/class/ieee80211 is tagged by network namespace: a sysfs mount shows only the phys of the
# namespace it was mounted for, so the host's /sys never shows a lab phy. `ip netns exec` mounts a
# fresh sysfs for the target namespace, so a lab phy's driver is read inside its own namespace.

# hl_sysfs_driver PHY: the driver behind PHY, as the current sysfs mount shows it (empty if not there).
hl_sysfs_driver() {
    local link
    link=$(readlink "/sys/class/ieee80211/$1/device/driver" 2>/dev/null || true)
    printf '%s\n' "${link##*/}"
}

# hl_phy_driver NS PHY: the driver behind PHY, read from NS's own sysfs.
hl_phy_driver() {
    local link
    link=$(ns_run "$1" readlink "/sys/class/ieee80211/$2/device/driver" 2>/dev/null || true)
    printf '%s\n' "${link##*/}"
}

# hl_if_driver NS IF: the driver ethtool reports for a network interface in NS (a second source, not sysfs).
hl_if_driver() {
    ns_run "$1" ethtool -i "$2" 2>/dev/null | awk '/^driver:/ { print $2; f = 1 } END { if (!f) print "NA" }'
}

# hl_host_hwsim_phys: hwsim phys visible in the host namespace (there must be none).
hl_host_hwsim_phys() {
    local phy
    for phy in $(iw phy 2>/dev/null | awk '/^Wiphy /{print $2}'); do
        if [[ $(hl_sysfs_driver "$phy") == mac80211_hwsim ]]; then printf '%s\n' "$phy"; fi
    done
}

# hl_host_phys: "name (driver)" for every phy in the host namespace, on one line.
hl_host_phys() {
    local phy out=()
    for phy in $(iw phy 2>/dev/null | awk '/^Wiphy /{print $2}'); do
        out+=("$phy ($(hl_sysfs_driver "$phy"))")
    done
    if ((${#out[@]})); then (IFS=,; printf '%s\n' "${out[*]}"); else echo none; fi
}

hl_hostapd_conf() {
    cat <<EOF
# HappyLab lab-only hostapd config (written by src/lab/setup.sh --link wifi). No country_code, no 802.11d.
interface=$WIFI_IF_S
driver=nl80211
ctrl_interface=$HL_HOSTAPD_CTRL
ssid=$WIFI_SSID
hw_mode=g
channel=$WIFI_CHANNEL
ieee80211n=1
wmm_enabled=1
auth_algs=1
wpa=2
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP
wpa_passphrase=$WIFI_PSK
wpa_group_rekey=0
wpa_gmk_rekey=0
wpa_ptk_rekey=0
skip_inactivity_poll=1
ap_max_inactivity=864000
disassoc_low_ack=0
EOF
}

hl_wpa_conf() {
    cat <<EOF
# HappyLab lab-only wpa_supplicant config (written by src/lab/setup.sh --link wifi). No bgscan.
ctrl_interface=$HL_WPA_CTRL
update_config=0
ap_scan=1
p2p_disabled=1
network={
    ssid="$WIFI_SSID"
    psk="$WIFI_PSK"
    key_mgmt=WPA-PSK
    proto=RSN
    pairwise=CCMP
    group=CCMP
    scan_freq=$WIFI_FREQ_MHZ
    freq_list=$WIFI_FREQ_MHZ
}
EOF
}

# hl_pid_alive_in NS PIDFILE: the pid in PIDFILE is a live process inside NS.
hl_pid_alive_in() {
    local pid
    [[ -s $2 ]] || return 1
    pid=$(<"$2")
    [[ $pid =~ ^[0-9]+$ ]] || return 1
    # not grep -q: under pipefail an early grep exit can kill the writer with SIGPIPE and fail the pipeline
    ip netns pids "$1" 2>/dev/null | grep -x "$pid" >/dev/null
}

# --- parsers (pure text, tested in src/tests/test_wifi_lab.py) ---------------------------------

# hl_station_dump: `iw dev AP station dump` on stdin -> one line per station:
#   station mac=M connected_time_s=N authorized=yes associated=yes
hl_station_dump() {
    awk '
        /^Station / { if (mac != "") pr(); mac = $2; ct = "NA"; au = "NA"; as = "NA" }
        /connected time:/ { ct = $3 }
        /^[ \t]*authorized:/ { au = $2 }
        /^[ \t]*associated:/ { as = $2 }
        function pr() { printf "station mac=%s connected_time_s=%s authorized=%s associated=%s\n", mac, ct, au, as }
        END { if (mac != "") pr() }'
}

# hl_wpa_status: `wpa_cli status` on stdin -> one line with the fields verify needs.
hl_wpa_status() {
    awk -F= '
        { v[$1] = $2 }
        END {
            printf "sta wpa_state=%s bssid=%s freq=%s ssid=%s key_mgmt=%s pairwise_cipher=%s\n",
                (v["wpa_state"] == "" ? "NA" : v["wpa_state"]), (v["bssid"] == "" ? "NA" : v["bssid"]),
                (v["freq"] == "" ? "NA" : v["freq"]), (v["ssid"] == "" ? "NA" : v["ssid"]),
                (v["key_mgmt"] == "" ? "NA" : v["key_mgmt"]), (v["pairwise_cipher"] == "" ? "NA" : v["pairwise_cipher"])
        }'
}

# hl_bitrates PREFIX: `iw dev X link` or `iw dev AP station dump` on stdin -> PREFIX_tx_bitrate=...
# and PREFIX_rx_bitrate=... (the rest of the line, e.g. "1.0 MBit/s" or "65.0 MBit/s MCS 7"; NA if absent).
# These are the rates the stack reports for the last frames sent and received, not configured values.
hl_bitrates() {
    awk -v p="$1" '
        /^[ \t]*tx bitrate:/ { v = $0; sub(/^[ \t]*tx bitrate:[ \t]*/, "", v); tx = v }
        /^[ \t]*rx bitrate:/ { v = $0; sub(/^[ \t]*rx bitrate:[ \t]*/, "", v); rx = v }
        END { printf "%s_tx_bitrate=%s\n%s_rx_bitrate=%s\n", p, (tx == "" ? "NA" : tx), p, (rx == "" ? "NA" : rx) }'
}

# hl_ap_sta: `hostapd_cli all_sta` on stdin -> what the AP negotiated with its (one) station:
#   ap_sta_flags=[AUTH][ASSOC][AUTHORIZED][WMM][HT]   ap_sta_ht_negotiated=yes|no
#   ap_sta_ht_caps_info=0x...   ap_sta_supported_rates=...   (NA where hostapd printed nothing)
hl_ap_sta() {
    awk -F= '
        $1 == "flags" { fl = $2 } $1 == "ht_caps_info" { ht = $2 } $1 == "supported_rates" { sr = $2 }
        END {
            printf "ap_sta_flags=%s\n", (fl == "" ? "NA" : fl)
            printf "ap_sta_ht_negotiated=%s\n", (fl == "" ? "NA" : (index(fl, "[HT]") ? "yes" : "no"))
            printf "ap_sta_ht_caps_info=%s\n", (ht == "" ? "NA" : ht)
            printf "ap_sta_supported_rates=%s\n", (sr == "" ? "NA" : sr)
        }'
}

# hl_rfkill_fmt: four lines on stdin: a phy's rfkill node (rfkillN), then the contents of that node's
# `name`, `soft` and `hard` files -> "rfkill=rfkillN name=NAME soft=S hard=H", S and H being unblocked (0),
# blocked (1) or NA (missing or unreadable: a read failure, not a block).
hl_rfkill_fmt() {
    awk 'function st(v) { return v == "0" ? "unblocked" : (v == "1" ? "blocked" : "NA") }
         NR == 1 { n = $1 } NR == 2 { nm = $1 } NR == 3 { s = $1 } NR == 4 { h = $1 }
         END { printf "rfkill=%s name=%s soft=%s hard=%s\n", (n == "" ? "NA" : n), (nm == "" ? "NA" : nm), st(s), st(h) }'
}

# hl_rfkill NS PHY: the rfkill state of PHY, read in its own namespace. The switch is global (the host's
# Wi-Fi switch or airplane mode blocks it), but its sysfs node sits under the phy's device,
# /sys/devices/virtual/mac80211_hwsim/hwsimN/ieee80211/PHY/rfkillN, and the ieee80211 directory is
# namespace-tagged. So /sys/class/rfkill/rfkillN cannot be resolved in the host namespace (the rfkill CLI
# lists no name for it there); /sys/class/ieee80211/PHY/rfkillN is read through `ip netns exec`, like the
# driver. Exactly one rfkill node must be found, or everything is NA.
# NS "host" is the host namespace (the wifi-real pre-flight, before a radio moves): it has no
# /run/netns entry, so `ip netns exec host` fails and the state would read as NA (12 Dec 2026).
hl_rfkill() {
    local ns=$1 phy=$2 nodes f v reader
    if [[ $ns == host ]]; then reader=(env -i PATH="$HL_WIFI_PATH"); else reader=(ns_run "$ns"); fi
    nodes=$("${reader[@]}" ls "$HL_IEEE80211_CLASS_DIR/$phy" 2>/dev/null | grep -E '^rfkill[0-9]+$' || true)
    if [[ -z $nodes || $nodes == *$'\n'* ]]; then
        echo "rfkill=NA name=NA soft=NA hard=NA"
        return 0
    fi
    {
        echo "$nodes"
        for f in name soft hard; do
            v=$("${reader[@]}" cat "$HL_IEEE80211_CLASS_DIR/$phy/$nodes/$f" 2>/dev/null || true)
            echo "${v%%$'\n'*}"
        done
    } | hl_rfkill_fmt
}

# hl_rfkill_verdict STATE: PASS, BLOCKED or UNREAD for a hl_rfkill line.
hl_rfkill_verdict() {
    case $1 in
        *"soft=NA"* | *"hard=NA"*) echo UNREAD ;;
        *"soft=unblocked hard=unblocked"*) echo PASS ;;
        *) echo BLOCKED ;;
    esac
}

# hl_power_save: `iw dev STA get power_save` on stdin -> "on", "off" or "NA".
hl_power_save() {
    awk '/Power save:/ { print $3; found = 1 } END { if (!found) print "NA" }'
}

# --- isolation check (wifi_isoref.sh writes the reference, verify.sh compares) -----------------

# hl_iso_ping FAMILY_NUMBER DST: WIFI_ISOLATION_PINGS pings from hl-client -> an hl_rtt_stats line (with sd).
hl_iso_ping() {
    local out
    out=$(LC_ALL=C ip netns exec "$NS_CLIENT" ping "-$1" -n -c "$WIFI_ISOLATION_PINGS" \
          -i "$WIFI_ISOLATION_INTERVAL_S" -W "$PING_WAIT_S" "$2" 2>&1 || true)
    hl_rtt_stats sd <<<"$out"
}

# hl_isoref_extract FAMILY: verify.sh up --isoref output on stdin -> that family's stats (the
# "INFO isoref_stats FAMILY ..." line), or nothing.
hl_isoref_extract() {
    awk -v f="$1" '$1 == "INFO" && $2 == "isoref_stats" && $3 == f { sub(/^INFO isoref_stats v[46] /, ""); print; exit }'
}

# hl_isoref_get KEY [FILE]: from the reference file, the stats line of a family (KEY v4 or v6) or the
# value of label / measured_utc. Empty if the file or the key is missing.
hl_isoref_get() {
    local f=${2:-$HL_ISOREF_FILE}
    [[ -r $f ]] || return 0
    awk -v k="$1" '
        k ~ /^v[46]$/ && $1 == k { sub(/^v[46] /, ""); print; exit }
        index($0, k "=") == 1 { print substr($0, length(k) + 2); exit }' "$f"
}

# hl_iso_check FAMILY OTHER_TARGET STATS REF_STATS REF_UTC TOL_MS: the isolation verdict, one line.
# STATS: this (unimpaired) family's pings now; REF_STATS: its pings at C0 at the start of the session.
# PASS if both medians exist and differ by at most TOL_MS. Exit 0/1.
hl_iso_check() {
    awk -v fam="$1" -v other="$2" -v now="$3" -v ref="$4" -v utc="$5" -v tol="$6" '
        function get(s, k,   n, kv, i, p) { n = split(s, kv, " "); for (i = 1; i <= n; i++) { split(kv[i], p, "="); if (p[1] == k) return p[2] } return "" }
        BEGIN {
            m = get(now, "median_ms"); n = get(now, "sent"); r = get(ref, "median_ms"); rn = get(ref, "sent")
            head = sprintf("isolation %s unimpaired while the other family is at %s: median_ms=%s n=%s", fam, other, (m == "" ? "NA" : m), (n == "" ? "NA" : n))
            if (ref == "") { printf "FAIL %s (no same-session C0 reference: run src/lab/wifi_isoref.sh at the baseline first)\n", head; exit 1 }
            head = sprintf("%s c0_ref_median_ms=%s c0_ref_n=%s c0_ref_utc=%s", head, r, rn, utc)
            if (m == "" || m == "NA" || r == "" || r == "NA") { printf "FAIL %s (no median)\n", head; exit 1 }
            d = m - r; a = (d < 0) ? -d : d
            line = sprintf("%s diff_ms=%+.2f tol_ms=%s", head, d, tol)
            if (a <= tol + 1e-9) { printf "PASS %s\n", line; exit 0 }
            printf "FAIL %s\n", line; exit 1
        }'
}

# --- leftovers, for verify.sh down (always run: after a teardown the link type can no longer be read) ---

# hl_wifi_leftovers: one PASS/FAIL line per check, then an INFO line; harmless on a host that never ran
# the wifi variant (no module: no radios; no run directory; no lab daemons).
hl_wifi_leftovers() {
    local n names procs phys
    if [[ -d $HL_HWSIM_CLASS_DIR ]]; then
        n=$(find "$HL_HWSIM_CLASS_DIR" -mindepth 1 -maxdepth 1 | wc -l)
        if ((n == 0)); then echo "PASS no hwsim radios in any namespace ($HL_HWSIM_CLASS_DIR is empty)"
        else echo "FAIL no hwsim radios in any namespace ($n left in $HL_HWSIM_CLASS_DIR)"; fi
    else
        echo "PASS no hwsim radios in any namespace (mac80211_hwsim not loaded)"
    fi
    if [[ -d $HL_IEEE80211_DEBUGFS ]]; then
        names=$(find "$HL_IEEE80211_DEBUGFS" -mindepth 1 -maxdepth 1 -name 'hl-phy*' -printf '%f ' 2>/dev/null || true)
        if [[ -z $names ]]; then echo "PASS no hl-phy* phys in any namespace (debugfs)"
        else echo "FAIL no hl-phy* phys in any namespace (debugfs: ${names% })"; fi
    fi
    names=$(iw phy 2>/dev/null | awk '/^Wiphy hl-phy/ { printf "%s ", $2 }' || true)
    if [[ -z $names ]]; then echo "PASS host: no hl-phy* phys in the host namespace"
    else echo "FAIL host: no hl-phy* phys in the host namespace (found: ${names% })"; fi
    phys=$(hl_host_hwsim_phys)
    if [[ -z $phys ]]; then echo "PASS host: no hwsim phys in the host namespace"
    else echo "FAIL host: no hwsim phys in the host namespace (found: ${phys//$'\n'/ })"; fi
    if [[ -e $WIFI_RUN_DIR ]]; then echo "FAIL $WIFI_RUN_DIR removed"; else echo "PASS $WIFI_RUN_DIR removed"; fi
    procs=$(pgrep -a -f -- "$WIFI_RUN_DIR/" 2>/dev/null || true)
    if [[ -z $procs ]]; then echo "PASS no lab hostapd or wpa_supplicant running"
    else echo "FAIL no lab hostapd or wpa_supplicant running (found: ${procs//$'\n'/ | })"; fi
    echo "INFO host phys: $(hl_host_phys)"
}

# --- setup and teardown steps ------------------------------------------------------------------

hl_wifi_preflight() {
    local tool missing=() phys
    for tool in hostapd wpa_supplicant wpa_cli iw; do
        command -v "$tool" >/dev/null 2>&1 || missing+=("$tool")
    done
    if ((${#missing[@]})); then
        echo "error: missing ${missing[*]} (sudo apt install hostapd iw)" >&2
        exit 1
    fi
    phys=$(hl_host_hwsim_phys)
    if [[ -n $phys ]]; then
        echo "error: hwsim radios exist in the host namespace (${phys//$'\n'/ }); they were not made by this lab." >&2
        echo "       Unload them with: sudo modprobe -r mac80211_hwsim; then load with radios=0." >&2
        exit 1
    fi
}

# hl_wifi_configure_end NS DEV MAC: both families on one interface, with DAD and RA off as on veth.
hl_wifi_configure_end() {
    local ns=$1 dev=$2 mac=$3 v4=$4 v6=$5 current
    current=$(ip -n "$ns" -o link show dev "$dev" | awk '{for (i = 1; i < NF; i++) if ($i == "link/ether") print $(i + 1)}')
    if [[ $current != "$mac" ]]; then
        run ip -n "$ns" link set dev "$dev" down
        run ip -n "$ns" link set dev "$dev" address "$mac"
    fi
    run ip netns exec "$ns" sysctl -qw "net.ipv6.conf.$dev.disable_ipv6=0"
    run ip netns exec "$ns" sysctl -qw "net.ipv6.conf.$dev.accept_dad=0"
    run ip netns exec "$ns" sysctl -qw "net.ipv6.conf.$dev.accept_ra=0"
    run ip -n "$ns" addr replace "$v4" dev "$dev"
    run ip -n "$ns" addr replace "$v6" dev "$dev" nodad
}

hl_wifi_setup() {
    run modprobe mac80211_hwsim radios=0
    hl_wifi_preflight

    # radios: both created in hl-server (one hwsim netgroup), then the STA radio moves to hl-client
    if hl_phy_in_ns "$NS_SERVER" "$WIFI_PHY_S"; then echo "exists: radio $WIFI_PHY_S in $NS_SERVER"
    else run hl_hwsim_radio "$NS_SERVER" new "$WIFI_PHY_S"; fi
    if hl_phy_in_ns "$NS_CLIENT" "$WIFI_PHY_C"; then echo "exists: radio $WIFI_PHY_C in $NS_CLIENT"
    else
        hl_phy_in_ns "$NS_SERVER" "$WIFI_PHY_C" || run hl_hwsim_radio "$NS_SERVER" new "$WIFI_PHY_C"
        run ns_run "$NS_SERVER" iw phy "$WIFI_PHY_C" set netns name "$NS_CLIENT"
    fi

    # interfaces (no default interface: hwsim_radio.py passes NO_VIF)
    if ip -n "$NS_SERVER" link show dev "$WIFI_IF_S" >/dev/null 2>&1; then echo "exists: $WIFI_IF_S"
    else run ns_run "$NS_SERVER" iw phy "$WIFI_PHY_S" interface add "$WIFI_IF_S" type managed; fi
    if ip -n "$NS_CLIENT" link show dev "$WIFI_IF_C" >/dev/null 2>&1; then echo "exists: $WIFI_IF_C"
    else run ns_run "$NS_CLIENT" iw phy "$WIFI_PHY_C" interface add "$WIFI_IF_C" type managed; fi

    hl_wifi_configure_end "$NS_SERVER" "$WIFI_IF_S" "$WIFI_MAC_S" "$V4_ADDR_S/$V4_PREFIX_LEN" "$V6_ADDR_S/$V6_PREFIX_LEN"
    hl_wifi_configure_end "$NS_CLIENT" "$WIFI_IF_C" "$WIFI_MAC_C" "$V4_ADDR_C/$V4_PREFIX_LEN" "$V6_ADDR_C/$V6_PREFIX_LEN"

    # daemons
    run install -d -m 0700 "$WIFI_RUN_DIR"
    hl_hostapd_conf | write_file "$HL_HOSTAPD_CONF"
    hl_wpa_conf | write_file "$HL_WPA_CONF"
    if hl_pid_alive_in "$NS_SERVER" "$HL_HOSTAPD_PID"; then echo "running: hostapd in $NS_SERVER"
    else run ns_run "$NS_SERVER" hostapd -B -t -P "$HL_HOSTAPD_PID" -f "$HL_HOSTAPD_LOG" "$HL_HOSTAPD_CONF"; fi
    if hl_pid_alive_in "$NS_CLIENT" "$HL_WPA_PID"; then echo "running: wpa_supplicant in $NS_CLIENT"
    else run ns_run "$NS_CLIENT" wpa_supplicant -B -t -D nl80211 -i "$WIFI_IF_C" -c "$HL_WPA_CONF" \
            -P "$HL_WPA_PID" -f "$HL_WPA_LOG"; fi
    local i state=""
    for i in $(seq 1 75); do
        state=$(ns_run "$NS_CLIENT" wpa_cli -p "$HL_WPA_CTRL" -i "$WIFI_IF_C" status 2>/dev/null | hl_wpa_status || true)
        [[ $state == *"wpa_state=COMPLETED"* ]] && break
        sleep 0.2
    done
    echo "association: ${state:-no wpa_cli status}"
    if [[ $state != *"wpa_state=COMPLETED"* ]]; then
        echo "error: $WIFI_IF_C did not associate within 15 s; see $HL_WPA_LOG and $HL_HOSTAPD_LOG" >&2
        exit 1
    fi
    # Power save off: otherwise the AP may buffer frames for the station until the next beacon (~100 ms).
    run ns_run "$NS_CLIENT" iw dev "$WIFI_IF_C" set power_save off

    # static neighbours (both families, one link) and client default routes
    run ip -n "$NS_CLIENT" neigh replace "$V4_ADDR_S" lladdr "$WIFI_MAC_S" dev "$WIFI_IF_C" nud permanent
    run ip -n "$NS_SERVER" neigh replace "$V4_ADDR_C" lladdr "$WIFI_MAC_C" dev "$WIFI_IF_S" nud permanent
    run ip -n "$NS_CLIENT" neigh replace "$V6_ADDR_S" lladdr "$WIFI_MAC_S" dev "$WIFI_IF_C" nud permanent
    run ip -n "$NS_SERVER" neigh replace "$V6_ADDR_C" lladdr "$WIFI_MAC_C" dev "$WIFI_IF_S" nud permanent
    run ip -n "$NS_CLIENT" -4 route replace default via "$V4_ADDR_S" dev "$WIFI_IF_C"
    run ip -n "$NS_CLIENT" -6 route replace default via "$V6_ADDR_S" dev "$WIFI_IF_C"

    # server-side per-family netem on the AP interface and its ifb (family_netem.sh); the client
    # interface keeps the kernel's default qdisc and is never shaped (verify checks it).
    if ip -n "$NS_SERVER" link show dev "$WIFI_IFB" >/dev/null 2>&1; then echo "exists: ifb $WIFI_IFB"
    else run ip -n "$NS_SERVER" link add "$WIFI_IFB" type ifb; fi
    run ip -n "$NS_SERVER" link set dev "$WIFI_IFB" up
    hl_fam_plumb "$NS_SERVER" "$WIFI_IF_S" "$WIFI_IFB" netem delay "${BASELINE_DELAY_MS}ms"
}

# Before the namespaces are deleted: stop the daemons and delete the radios by name where they are.
hl_wifi_teardown_radios() {
    local ns phy pair
    for pair in "$NS_CLIENT:$WIFI_PHY_C" "$NS_SERVER:$WIFI_PHY_C" "$NS_SERVER:$WIFI_PHY_S"; do
        ns=${pair%%:*} phy=${pair#*:}
        if ns_exists "$ns" && hl_phy_in_ns "$ns" "$phy"; then
            run hl_hwsim_radio "$ns" del "$phy"
        fi
    done
}

hl_wifi_teardown_files() {
    local f d
    for f in "${HL_WIFI_FILES[@]}"; do
        if [[ -e $f ]]; then run rm -f "$f"; fi
    done
    for d in "$HL_HOSTAPD_CTRL" "$HL_WPA_CTRL" "$WIFI_RUN_DIR"; do
        remove_dir_if_empty "$d"
    done
}
