# shellcheck shell=bash
# The wifi-real testbed: one dual-stack 802.11 link over the air between two REAL radios, the AP in
# hl-server and the station in hl-client. Sourced by wifi_real_setup.sh, wifi_real_teardown.sh,
# wifi_real_restore.sh and wifi_real_verify.sh after lib.sh and wifi.sh; never executed.
# Design, prediction and limits: docs/findings/wifi_real.md.
#
# This is the one deliberate exception to the host Wi-Fi rule (Step 3, 11 Dec 2026): the laptop's own
# Wi-Fi card is moved out of the host namespace for the session. Bounds:
# - Setup refuses while any host default route uses either radio's interface (the host's internet must
#   come from Ethernet or USB tethering first). No script adds or deletes a host route.
# - NetworkManager is told `managed no` at runtime only (never written to its configuration).
# - Radios are found by driver (one phy per driver, or setup refuses), never by phy index or interface
#   name. No hardware address is stored in the repository; permanent MACs are read from sysfs.
# - The regulatory domain is set at runtime only (`iw reg set $WIFIR_REG_SET`, never a hostapd
#   country_code, no 802.11d/h), recorded before and after, and set back to $WIFIR_REG_RESTORE by
#   wifi_real_restore.sh (which teardown and any setup failure call).
# - wifi_real_restore.sh puts both radios back wherever they are, and is idempotent.
# - Last resort: a reboot (namespaces, /run and NM's runtime `managed no` do not survive it).

HLR_STATE=$WIFIR_RUN_DIR/state
HLR_SURVEY=$WIFIR_RUN_DIR/survey
HLR_HOSTAPD_CONF=$WIFIR_RUN_DIR/hostapd.conf
HLR_HOSTAPD_PID=$WIFIR_RUN_DIR/hostapd.pid
HLR_HOSTAPD_LOG=$WIFIR_RUN_DIR/hostapd.log
HLR_HOSTAPD_CTRL=$WIFIR_RUN_DIR/hostapd
HLR_WPA_CONF=$WIFIR_RUN_DIR/wpa_supplicant.conf
HLR_WPA_PID=$WIFIR_RUN_DIR/wpa_supplicant.pid
HLR_WPA_LOG=$WIFIR_RUN_DIR/wpa_supplicant.log
HLR_WPA_CTRL=$WIFIR_RUN_DIR/wpa_supplicant
# Written per session (orchestrator or pilot), not by setup: the characterised excess E per family
# (wifi_real_char.sh, only when the rule passes) and the isolation reference (wifi_real_isoref.sh).
HLR_EXCESS_FILE=$WIFIR_RUN_DIR/link_excess
HLR_ISOREF_FILE=$WIFIR_RUN_DIR/isolation_ref
# Every file the testbed writes under WIFIR_RUN_DIR (teardown removes exactly these, then the directories).
HLR_FILES=("$HLR_STATE" "$HLR_SURVEY" "$HLR_HOSTAPD_CONF" "$HLR_HOSTAPD_PID" "$HLR_HOSTAPD_LOG"
           "$HLR_WPA_CONF" "$HLR_WPA_PID" "$HLR_WPA_LOG" "$HLR_HOSTAPD_CTRL/$WIFIR_IF_S" "$HLR_WPA_CTRL/$WIFIR_IF_C"
           "$HLR_EXCESS_FILE" "$HLR_ISOREF_FILE")
# Where the host namespace's NetworkManager CLI is (restore runs it as root, never in a lab namespace).
HLR_NMCLI=${HLR_NMCLI:-nmcli}

# --- parsers (pure text, tested in src/tests/test_wifi_real_lab.py) --------------------------------

# hlr_kernel_check RUNNING EXPECTED: one PASS/FAIL line; exit 0/1.
hlr_kernel_check() {
    if [[ $1 == "$2" ]]; then echo "PASS kernel $1 (the wifi-sim kernel)"; return 0; fi
    echo "FAIL kernel is $1, expected $2 (boot $2 from GRUB; the campaign runs on the kernel wifi-sim ran on)"
    return 1
}

# hlr_reg_country: `iw reg get` on stdin -> the global domain's country code (e.g. 00, IN), or NA.
hlr_reg_country() {
    awk '/^global/ { g = 1; next } g && /^country / { c = $2; sub(/:$/, "", c); print c; f = 1; exit }
         END { if (!f) print "NA" }'
}

# hlr_chan_state FREQ_MHZ: `iw phy PHY channels` (or `iw phy PHY info`) on stdin -> one line
#   chan freq=F state=usable|blocked|disabled|absent flags=no-ir,radar,passive-scan|-
# usable means none of no-IR, radar detection, passive scan or disabled is listed for that channel.
hlr_chan_state() {
    awk -v want="$1" '
        function flush() {
            if (!cur) return
            fl = ""
            if (noir) fl = fl ",no-ir"
            if (radar) fl = fl ",radar"
            if (passive) fl = fl ",passive-scan"
            st = dis ? "disabled" : (fl == "" ? "usable" : "blocked")
            printf "chan freq=%s state=%s flags=%s\n", want, st, (fl == "" ? "-" : substr(fl, 2))
            done = 1; cur = 0
        }
        function flags(s,   l) {
            l = tolower(s)
            if (l ~ /no ir|no-ir|no_ir/) noir = 1
            if (l ~ /radar detection/) radar = 1
            if (l ~ /passive scan/) passive = 1
            if (l ~ /\(disabled\)/) dis = 1
        }
        /^[ \t]*\* [0-9.]+ MHz \[/ {
            flush()
            f = $2 + 0
            if (f == want + 0 && !done) { cur = 1; noir = 0; radar = 0; passive = 0; dis = 0; flags($0) }
            next
        }
        /^[^ \t]/ || /^\t[^ \t*]/ { flush(); next }   # a new section ends the channel block
        cur { flags($0) }
        END { flush(); if (!done) printf "chan freq=%s state=absent flags=-\n", want }'
}

# hlr_chan_freq CHANNEL -> centre frequency in MHz (2.4 GHz 1-13, 5 GHz 36-177); exit 2 otherwise.
hlr_chan_freq() {
    local c=$1
    [[ $c =~ ^[0-9]+$ ]] || { echo "error: bad channel '$c'" >&2; return 2; }
    if ((c >= 1 && c <= 13)); then echo $((2407 + 5 * c))
    elif ((c >= 36 && c <= 177)); then echo $((5000 + 5 * c))
    else echo "error: channel $c not supported here" >&2; return 2; fi
}

# hlr_survey FREQ[,FREQ...]: `iw dev STA scan` on stdin -> one line per requested frequency:
#   survey freq=F bss=N strongest_dbm=S      (S = NA when no BSS was heard there)
# Only counts and the strongest signal are kept: no SSID or BSSID (they belong to neighbours).
hlr_survey() {
    awk -v want="$1" '
        BEGIN { n = split(want, w, ",") }
        /^BSS / { if (f != "") rec(); f = ""; s = "" ; inb = 1; next }
        inb && /^[ \t]+freq:/ { f = $2 + 0 }
        inb && /^[ \t]+signal:/ { s = $2 + 0 }
        function rec() { cnt[f]++; if (s != "" && (!(f in best) || s > best[f])) best[f] = s }
        END {
            if (f != "") rec()
            for (i = 1; i <= n; i++) {
                k = w[i] + 0
                printf "survey freq=%d bss=%d strongest_dbm=%s\n", k, cnt[k] + 0, ((k in best) ? sprintf("%.2f", best[k]) : "NA")
            }
        }'
}

# hlr_pick_channel CHANNELS (comma list, e.g. 1,6,11): survey lines on stdin -> the channel with the
# fewest BSSes; ties go to the lowest channel number. A channel that was not scanned (bss=NA) is never
# picked. Exit 1 if a channel has no survey line, or if no channel was scanned.
hlr_pick_channel() {
    local ch freq best="" bestn="" n line survey
    survey=$(cat)
    for ch in $(tr ',' '\n' <<<"$1" | sort -n); do
        freq=$(hlr_chan_freq "$ch") || return 2
        line=$(grep -E "^survey freq=$freq " <<<"$survey" || true)
        [[ -n $line ]] || { echo "error: no survey line for channel $ch ($freq MHz)" >&2; return 1; }
        n=${line#*bss=}; n=${n%% *}
        [[ $n =~ ^[0-9]+$ ]] || continue
        if [[ -z $bestn ]] || ((n < bestn)); then best=$ch bestn=$n; fi
    done
    [[ -n $best ]] || { echo "error: none of channels $1 was scanned" >&2; return 1; }
    echo "$best"
}

# hlr_sta_counters: `iw dev AP station dump` (one station) on stdin -> one line
#   air tx_retries=N tx_failed=N rx_drop_misc=N beacon_loss=N signal_dbm=S   (NA where the driver gives none)
hlr_sta_counters() {
    awk '
        /^[ \t]*tx retries:/ { r = $3 } /^[ \t]*tx failed:/ { f = $3 } /^[ \t]*rx drop misc:/ { d = $4 }
        /^[ \t]*beacon loss:/ { b = $3 } /^[ \t]*signal:/ && s == "" { s = $2 }
        function v(x) { return x == "" ? "NA" : x }
        END { printf "air tx_retries=%s tx_failed=%s rx_drop_misc=%s beacon_loss=%s signal_dbm=%s\n", v(r), v(f), v(d), v(b), v(s) }'
}

# hlr_wiphy_index: `iw phy PHY info` on stdin -> its wiphy index (the kernel's default name is phy<index>).
hlr_wiphy_index() {
    awk '/wiphy index:/ { print $3; f = 1; exit } END { if (!f) exit 1 }'
}

# hlr_default_route_devs: `ip -4 route show default; ip -6 route show default` on stdin -> the devices, one per line.
hlr_default_route_devs() {
    awk '{ for (i = 1; i < NF; i++) if ($i == "dev") print $(i + 1) }' | sort -u
}

# hlr_nm_managed: `nmcli -t -f GENERAL.STATE device show IF` on stdin -> yes, no or NA.
hlr_nm_managed() {
    awk -F: '/^GENERAL.STATE:/ { s = $2; f = 1 }
             END { if (!f) print "NA"; else if (s ~ /unmanaged/) print "no"; else print "yes" }'
}

# hlr_state_get KEY [FILE]: a KEY=value line from the state file (empty if absent).
hlr_state_get() {
    local f=${2:-$HLR_STATE}
    [[ -r $f ]] || return 0
    awk -v k="$1" 'index($0, k "=") == 1 { print substr($0, length(k) + 2); exit }' "$f"
}

# hlr_ping_summary: ping output on stdin (one run, or several runs one after another) -> one line
#   n=N sent=S median_ms=X p95_ms=X p99_ms=X max_ms=X sd_ms=X loss_pct=X
# n is the number of replies; percentiles are nearest-rank over the reply RTTs; NA when there is none.
hlr_ping_summary() {
    awk '
        match($0, /time=[0-9.]+/) { t[++n] = substr($0, RSTART + 5, RLENGTH - 5) + 0 }
        /packets transmitted/ { sent += $1; for (i = 2; i <= NF; i++) if ($i == "received," || $i == "received") recv += $(i - 1) }
        function rank(p,   k) { k = int(p * n + 0.999999); if (k < 1) k = 1; if (k > n) k = n; return t[k] }
        END {
            loss = sent ? 100 * (sent - recv) / sent : 100
            if (n == 0) { printf "n=0 sent=%d median_ms=NA p95_ms=NA p99_ms=NA max_ms=NA sd_ms=NA loss_pct=%g\n", sent, loss; exit }
            for (i = 2; i <= n; i++) { v = t[i]; j = i - 1; while (j > 0 && t[j] > v) { t[j + 1] = t[j]; j-- } t[j + 1] = v }
            med = (n % 2) ? t[(n + 1) / 2] : (t[n / 2] + t[n / 2 + 1]) / 2
            for (i = 1; i <= n; i++) s += t[i]; mean = s / n
            for (i = 1; i <= n; i++) ss += (t[i] - mean) ^ 2
            printf "n=%d sent=%d median_ms=%.3f p95_ms=%.3f p99_ms=%.3f max_ms=%.3f sd_ms=%.3f loss_pct=%g\n",
                   n, sent, med, rank(0.95), rank(0.99), t[n], sqrt(ss / n), loss
        }'
}

# hlr_char_rule FAMILY RADIO CTL IDLE MAX_EXCESS_MS MAX_LOSS_PCT MAX_P95_EXCESS_MS: the pre-registered
# characterisation rule (docs/findings/wifi_real.md) for one family; RADIO, CTL and IDLE are
# hlr_ping_summary lines (steady pings over the radio link, the concurrent ctl veth pings, the idle-gap
# pings). Prints one line and exits 0 on PASS, 1 on FAIL:
#   CHAR FAM RULE PASS|FAIL excess_ms=.. p95_excess_ms=.. p99_excess_ms=.. loss_pct=.. idle_median_ms=..
#        idle_minus_steady_ms=.. [reason]
# excess = radio median - ctl median; pXX_excess = radio pXX - ctl median. The rule judges excess,
# p95_excess and the radio loss only; the p99 and idle-gap figures are recorded for the prediction (L3, L4).
hlr_char_rule() {
    awk -v fam="$1" -v radio="$2" -v ctl="$3" -v idle="$4" -v mx="$5" -v ml="$6" -v mp="$7" '
        function kv(line, arr,   n, i, p, a) { n = split(line, a, " "); for (i = 1; i <= n; i++) { split(a[i], p, "="); arr[p[1]] = p[2] } }
        function f(x) { return x == "NA" ? "NA" : sprintf("%.3f", x) }
        BEGIN {
            kv(radio, r); kv(ctl, c); kv(idle, d)
            if (r["median_ms"] == "NA" || c["median_ms"] == "NA" || r["median_ms"] == "" || c["median_ms"] == "") {
                printf "CHAR %s RULE FAIL excess_ms=NA p95_excess_ms=NA p99_excess_ms=NA loss_pct=%s idle_median_ms=NA idle_minus_steady_ms=NA (no replies)\n", fam, (r["loss_pct"] == "" ? "NA" : r["loss_pct"])
                exit 1
            }
            ex = r["median_ms"] - c["median_ms"]; p95 = r["p95_ms"] - c["median_ms"]; p99 = r["p99_ms"] - c["median_ms"]
            loss = r["loss_pct"] + 0
            im = (d["median_ms"] == "" ? "NA" : d["median_ms"]); id = (im == "NA") ? "NA" : im - r["median_ms"]
            why = ""
            if (ex > mx + 0) why = why sprintf("; median excess above %g ms", mx)
            if (loss > ml + 0) why = why sprintf("; loss above %g%%", ml)
            if (p95 > mp + 0) why = why sprintf("; p95 excess above %g ms", mp)
            printf "CHAR %s RULE %s excess_ms=%.3f p95_excess_ms=%.3f p99_excess_ms=%.3f loss_pct=%g idle_median_ms=%s idle_minus_steady_ms=%s%s\n",
                   fam, (why == "" ? "PASS" : "FAIL"), ex, p95, p99, loss, f(im), f(id), (why == "" ? "" : " (" substr(why, 3) ")")
            exit (why == "" ? 0 : 1)
        }'
}

# hlr_target_plus NOMINAL EXCESS_MS: a point verify target on this link, nominal + E to 0.1 ms
# ("blackhole" passes through). orchestrate.py computes the same with wifi_real_lab.effective_target.
hlr_target_plus() {
    if [[ $1 == blackhole ]]; then echo blackhole; return 0; fi
    awk -v n="$1" -v e="$2" 'BEGIN { printf "%.1f\n", n + e }'
}

hlr_hostapd_conf() {  # hlr_hostapd_conf CHANNEL
    local ch=$1 mode=g
    ((ch >= 36)) && mode=a
    cat <<EOF
# HappyLab lab-only hostapd config (wifi-real, written by src/lab/wifi_real_setup.sh).
# No country_code, no 802.11d or 802.11h: the regulatory domain is set at runtime by the setup script only.
interface=$WIFIR_IF_S
driver=nl80211
ctrl_interface=$HLR_HOSTAPD_CTRL
ssid=$WIFIR_SSID
hw_mode=$mode
channel=$ch
ieee80211n=1
wmm_enabled=1
auth_algs=1
wpa=2
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP
wpa_passphrase=$WIFIR_PSK
wpa_group_rekey=0
wpa_gmk_rekey=0
wpa_ptk_rekey=0
skip_inactivity_poll=1
ap_max_inactivity=864000
disassoc_low_ack=0
EOF
}

hlr_wpa_conf() {  # hlr_wpa_conf FREQ_MHZ
    cat <<EOF
# HappyLab lab-only wpa_supplicant config (wifi-real, written by src/lab/wifi_real_setup.sh). No bgscan.
ctrl_interface=$HLR_WPA_CTRL
update_config=0
ap_scan=1
p2p_disabled=1
network={
    ssid="$WIFIR_SSID"
    psk="$WIFIR_PSK"
    key_mgmt=WPA-PSK
    proto=RSN
    pairwise=CCMP
    group=CCMP
    scan_freq=$1
    freq_list=$1
}
EOF
}

# --- radios: where they are (read-only) -------------------------------------------------------------

# hlr_in NS CMD...: run CMD in NS ("host" = the host namespace), with an empty environment.
hlr_in() {
    local ns=$1
    shift
    if [[ $ns == host ]]; then env -i PATH="$HL_WIFI_PATH" "$@"; else ns_run "$ns" "$@"; fi
}

# hlr_phys_in NS: the phy names visible in NS (sysfs of that namespace; /sys/class/ieee80211 is tagged).
hlr_phys_in() {
    hlr_in "$1" ls /sys/class/ieee80211 2>/dev/null || true
}

# hlr_find_in NS DRIVER: the phys in NS whose driver is DRIVER, one per line.
hlr_find_in() {
    local ns=$1 drv=$2 phy d
    for phy in $(hlr_phys_in "$ns"); do
        d=$(hlr_in "$ns" readlink "/sys/class/ieee80211/$phy/device/driver" 2>/dev/null || true)
        if [[ ${d##*/} == "$drv" ]]; then printf '%s\n' "$phy"; fi
    done
}

# hlr_locate DRIVER: "NS PHY" for the one radio with that driver (NS: host, hl-server or hl-client);
# nothing if none; exit 1 (with every match on stderr) if more than one.
hlr_locate() {
    local ns phy found=()
    for ns in host "$NS_SERVER" "$NS_CLIENT"; do
        if [[ $ns != host ]] && ! ns_exists "$ns"; then continue; fi
        for phy in $(hlr_find_in "$ns" "$1"); do found+=("$ns $phy"); done
    done
    if ((${#found[@]} > 1)); then
        printf 'error: more than one radio has driver %s: %s\n' "$1" "${found[*]}" >&2
        return 1
    fi
    if ((${#found[@]} == 1)); then printf '%s\n' "${found[0]}"; fi
}

# hlr_permaddr NS PHY: the phy's permanent MAC (lower case), from its own sysfs; empty if unreadable.
hlr_permaddr() {
    hlr_in "$1" cat "/sys/class/ieee80211/$2/macaddress" 2>/dev/null | tr 'A-F' 'a-f' || true
}

# hlr_host_if ROLE MAC: the radio's host interface name (station: WIFIR_STA_HOST_IF; AP: wlx<MAC>).
hlr_host_if() {
    case $1 in
        sta) echo "$WIFIR_STA_HOST_IF" ;;
        ap)  [[ $WIFIR_AP_HOST_IF_RULE == mac ]] || { echo "error: unknown WIFIR_AP_HOST_IF_RULE" >&2; return 2; }
             [[ $2 =~ ^[0-9a-f]{2}(:[0-9a-f]{2}){5}$ ]] || { echo "error: bad MAC '$2'" >&2; return 2; }
             echo "wlx${2//:/}" ;;
        *) echo "error: role must be ap or sta" >&2; return 2 ;;
    esac
}

# hlr_phy_ifs NS PHY: the network interfaces of PHY in NS, one per line.
hlr_phy_ifs() {
    local ns=$1 phy=$2 dev p
    for dev in $(hlr_in "$ns" ls /sys/class/net 2>/dev/null || true); do
        p=$(hlr_in "$ns" cat "/sys/class/net/$dev/phy80211/name" 2>/dev/null || true)
        if [[ $p == "$phy" ]]; then printf '%s\n' "$dev"; fi
    done
}

# --- restore (wifi_real_restore.sh; also teardown and setup's failure trap) -------------------------

hlr_ip() {  # hlr_ip NS ARGS...: ip in NS
    local ns=$1
    shift
    if [[ $ns == host ]]; then run ip "$@"; else run ip -n "$ns" "$@"; fi
}

hlr_iw() {  # hlr_iw NS ARGS...: iw in NS
    local ns=$1
    shift
    if [[ $ns == host ]]; then run env -i PATH="$HL_WIFI_PATH" iw "$@"; else run ns_run "$ns" iw "$@"; fi
}

# hlr_stop_daemons: stop the lab hostapd and wpa_supplicant (from their pid files), TERM then KILL.
hlr_stop_daemons() {
    local pf pid i
    for pf in "$HLR_WPA_PID" "$HLR_HOSTAPD_PID"; do
        [[ -s $pf ]] || continue
        pid=$(<"$pf")
        [[ $pid =~ ^[0-9]+$ ]] || continue
        # only a process started with this run directory in its command line
        if ! tr '\0' ' ' <"/proc/$pid/cmdline" 2>/dev/null | grep -F -- "$WIFIR_RUN_DIR/" >/dev/null; then continue; fi
        run kill "$pid" || true
        for i in 1 2 3 4 5 6 7 8 9 10; do
            [[ -e /proc/$pid ]] || break
            sleep 0.2
        done
        if [[ -e /proc/$pid ]]; then run kill -9 "$pid" || true; fi
    done
}

# hlr_restore_radio ROLE (ap|sta): put one radio back in the host namespace under its original names,
# with its permanent MAC, and hand it back to NetworkManager. Idempotent; prints what it does.
hlr_restore_radio() {
    local role=$1 drv mac host_if nm_key where ns phy idx dev devs managed
    case $role in
        ap)  drv=$WIFIR_AP_DRIVER nm_key=nm_ap_managed ;;
        sta) drv=$WIFIR_STA_DRIVER nm_key=nm_sta_managed ;;
        *) echo "error: role must be ap or sta" >&2; return 2 ;;
    esac
    where=$(hlr_locate "$drv") || return 1
    if [[ -z $where ]]; then
        echo "WARNING: $role radio ($drv) not found in the host or a lab namespace (unplugged?); nothing to restore" >&2
        return 0
    fi
    ns=${where%% *} phy=${where#* }
    mac=$(hlr_permaddr "$ns" "$phy")
    host_if=$(hlr_host_if "$role" "$mac") || return 1
    idx=$(hlr_in "$ns" iw phy "$phy" info | hlr_wiphy_index) || { echo "error: no wiphy index for $phy in $ns" >&2; return 1; }
    devs=$(hlr_phy_ifs "$ns" "$phy")
    # Already the host's, under its own names and MAC: change nothing (restore is safe to run any time).
    if [[ $ns == host && $phy == "phy$idx" && $devs == "$host_if" \
          && $(tr 'A-F' 'a-f' <"/sys/class/net/$host_if/address" 2>/dev/null) == "${mac,,}" ]]; then
        echo "already restored: $role radio phy$idx ($host_if) in the host namespace"
        return 0
    fi
    if [[ -z $devs ]]; then
        hlr_iw "$ns" phy "$phy" interface add "$host_if" type managed
        devs=$host_if
    fi
    for dev in $devs; do
        hlr_ip "$ns" link set dev "$dev" down
        hlr_ip "$ns" link set dev "$dev" address "$mac"
        if [[ $dev != "$host_if" ]]; then hlr_ip "$ns" link set dev "$dev" name "$host_if"; fi
        break   # one interface per radio is all the lab ever made
    done
    if [[ $phy != "phy$idx" ]]; then hlr_iw "$ns" phy "$phy" set name "phy$idx"; fi
    if [[ $ns != host ]]; then
        # "netns 1": the network namespace of PID 1, the host's
        hlr_iw "$ns" phy "phy$idx" set netns 1
    else
        echo "in host: $role radio phy$idx"
    fi
    managed=$(hlr_state_get "$nm_key")
    [[ $managed == no ]] || managed=yes
    if command -v "$HLR_NMCLI" >/dev/null 2>&1; then
        local i
        for i in $(seq 1 25); do   # the device reappears in NetworkManager shortly after the move
            "$HLR_NMCLI" -t -f GENERAL.DEVICE device show "$host_if" >/dev/null 2>&1 && break
            sleep 0.2
        done
        run "$HLR_NMCLI" device set "$host_if" managed "$managed" || echo "WARNING: nmcli could not set $host_if managed $managed" >&2
    fi
}

# hlr_restore_reg: set the global regulatory domain back to WIFIR_REG_RESTORE and check it.
hlr_restore_reg() {
    local now
    run iw reg set "$WIFIR_REG_RESTORE"
    sleep 1
    now=$(iw reg get 2>/dev/null | hlr_reg_country)
    if [[ $now == "$WIFIR_REG_RESTORE" ]]; then
        echo "PASS regulatory domain back to $WIFIR_REG_RESTORE"
    else
        echo "FAIL regulatory domain is $now after restore, expected $WIFIR_REG_RESTORE"
        return 1
    fi
}

# hlr_restore_check ROLE: PASS/FAIL lines for one radio after restore (host namespace, names, MAC, NM).
hlr_restore_check() {
    local role=$1 drv mac host_if where phy idx dev addr nm
    case $role in
        ap)  drv=$WIFIR_AP_DRIVER ;;
        sta) drv=$WIFIR_STA_DRIVER ;;
    esac
    where=$(hlr_locate "$drv" 2>&1) || { echo "FAIL $role radio: $where"; return 0; }
    if [[ -z $where ]]; then echo "FAIL $role radio ($drv) present (not found anywhere)"; return 0; fi
    phy=${where#* }
    mac=$(hlr_permaddr "${where%% *}" "$phy")
    host_if=$(hlr_host_if "$role" "$mac" 2>&1) || { echo "FAIL $role radio: $host_if"; return 0; }
    if [[ ${where%% *} != host ]]; then echo "FAIL $role radio in the host namespace (it is in ${where%% *} as $phy)"; return 0; fi
    echo "PASS $role radio in the host namespace ($phy)"
    idx=$(iw phy "$phy" info 2>/dev/null | hlr_wiphy_index || echo NA)
    if [[ $phy == "phy$idx" ]]; then echo "PASS $role phy name is the kernel default (phy$idx)"
    else echo "FAIL $role phy name is the kernel default (got $phy, index $idx)"; fi
    dev=$(hlr_phy_ifs host "$phy" | head -1)
    if [[ $dev == "$host_if" ]]; then echo "PASS $role interface named $host_if"
    else echo "FAIL $role interface named $host_if (got ${dev:-none})"; fi
    addr=$(cat "/sys/class/net/$dev/address" 2>/dev/null || echo NA)
    if [[ ${addr,,} == "${mac,,}" ]]; then echo "PASS $role interface has its permanent MAC"
    else echo "FAIL $role interface has its permanent MAC (got $addr)"; fi
    if command -v "$HLR_NMCLI" >/dev/null 2>&1; then
        local want
        want=$(hlr_state_get "nm_${role}_managed")
        [[ $want == no ]] || want=yes
        nm=$("$HLR_NMCLI" -t -f GENERAL.STATE device show "$host_if" 2>/dev/null | hlr_nm_managed)
        if [[ $nm == "$want" ]]; then echo "PASS $role NetworkManager managed=$nm (as before setup)"
        else echo "FAIL $role NetworkManager managed=$nm, expected $want (as before setup)"; fi
    fi
}
