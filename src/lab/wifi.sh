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
#   `modprobe radios=N`, so no wlan device ever appears in the host namespace (NetworkManager never
#   sees one). Every command names the lab phys (WIFI_PHY_*); nothing selects a phy by index.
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
# Every file setup writes under WIFI_RUN_DIR (teardown removes exactly these, then the directories).
# The control sockets normally go when their daemon exits; they are listed for a daemon that was killed.
HL_WIFI_FILES=("$HL_HOSTAPD_CONF" "$HL_HOSTAPD_PID" "$HL_HOSTAPD_LOG" "$HL_WPA_CONF" "$HL_WPA_PID" "$HL_WPA_LOG"
               "$HL_HOSTAPD_CTRL/$WIFI_IF_S" "$HL_WPA_CTRL/$WIFI_IF_C")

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

# hl_phy_driver PHY: the kernel driver behind a phy (sysfs lists phys of every namespace).
hl_phy_driver() {
    local link
    link=$(readlink "/sys/class/ieee80211/$1/device/driver" 2>/dev/null || true)
    printf '%s\n' "${link##*/}"
}

# hl_host_hwsim_phys: hwsim phys visible in the host namespace (there must be none).
hl_host_hwsim_phys() {
    local phy
    for phy in $(iw phy 2>/dev/null | awk '/^Wiphy /{print $2}'); do
        if [[ $(hl_phy_driver "$phy") == mac80211_hwsim ]]; then printf '%s\n' "$phy"; fi
    done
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
    ip netns pids "$1" 2>/dev/null | grep -qx "$pid"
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

# hl_power_save: `iw dev STA get power_save` on stdin -> "on", "off" or "NA".
hl_power_save() {
    awk '/Power save:/ { print $3; found = 1 } END { if (!found) print "NA" }'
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
