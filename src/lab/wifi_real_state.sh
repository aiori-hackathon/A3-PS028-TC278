#!/usr/bin/env bash
# Print the state of the wifi-real link as lines. Read-only: it changes nothing.
#
#   sudo src/lab/wifi_real_state.sh          # per-run snapshot (counters, association, air counters)
#   sudo src/lab/wifi_real_state.sh static   # the session's link description (radios, channel, domain)
#
# The per-run snapshot has wifi_state.sh's lines (the same parser reads both: runner/wifi_lab.py
# parse_snapshot), with the wifi-real names, plus one "air" line: the AP's counters for the lab station
# (tx retries, tx failed, rx drop misc, beacon loss, signal; NA where the driver reports none, never 0).
# The orchestrator reads a snapshot just before the capture starts and just after it stops; the deltas of
# the air counters are the run's air_retries and air_failed (docs/findings/wifi_real.md). They are recorded,
# never used to adjust a result.
#
# static: one key=value per line. Radio drivers are read in each phy's own namespace. No hardware address
# is printed: on air and here the radios carry the lab's locally administered MACs. ethtool gives driver,
# version and firmware only (not bus addresses). From setup's state file only these keys are copied:
# setup_utc, kernel, reg_before, reg_set, reg_after, chan_ap_*, chan_sta_*, channel, freq_mhz,
# channel_reason; the survey (BSS counts and strongest signal per frequency, no SSID or BSSID) as one line.
# Exits 1 if the wifi-real testbed is not up.
set -euo pipefail

# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
# shellcheck source=wifi.sh
source "$(dirname "${BASH_SOURCE[0]}")/wifi.sh"
# shellcheck source=wifi_real.sh
source "$(dirname "${BASH_SOURCE[0]}")/wifi_real.sh"
need_root

if [[ $(hl_link_type) != wifi-real ]]; then
    echo "error: the wifi-real testbed is not up" >&2
    exit 1
fi

first_line() { head -n 1 | tr -d '\r'; }
ethtool_brief() {  # ethtool_brief NS DEV: driver, version and firmware-version only
    ns_run "$1" ethtool -i "$2" 2>/dev/null \
        | awk -F': ' '$1 ~ /^(driver|version|firmware-version)$/ { printf "%s%s=%s", (n++ ? " " : ""), $1, $2 } END { if (!n) printf "NA" }'
}

if [[ ${1:-} == static ]]; then
    echo "link=wifi-real"
    echo "medium=real 802.11 radios over the air, isolated lab BSS (the drivers' own rate control and retries)"
    echo "kernel_running=$(uname -r)"
    echo "kernel_required=$WIFIR_KERNEL"
    echo "phy_ap=$WIFIR_PHY_S"
    echo "phy_ap_driver=$(hl_phy_driver "$NS_SERVER" "$WIFIR_PHY_S")"
    echo "phy_sta=$WIFIR_PHY_C"
    echo "phy_sta_driver=$(hl_phy_driver "$NS_CLIENT" "$WIFIR_PHY_C")"
    echo "ap_if_ethtool=$(ethtool_brief "$NS_SERVER" "$WIFIR_IF_S")"
    echo "sta_if_ethtool=$(ethtool_brief "$NS_CLIENT" "$WIFIR_IF_C")"
    echo "ap_if=$WIFIR_IF_S"
    echo "sta_if=$WIFIR_IF_C"
    echo "ifb=$WIFIR_IFB"
    echo "hostapd_version=$( (hostapd -v 2>&1 || true) | grep -m1 -o 'hostapd v[^ ]*' || echo NA)"
    echo "wpa_supplicant_version=$( (wpa_supplicant -v 2>&1 || true) | grep -m1 -o 'wpa_supplicant v[^ ]*' || echo NA)"
    echo "iw_version=$( (iw --version 2>&1 || true) | first_line)"
    for k in setup_utc kernel reg_before reg_set reg_after channel freq_mhz channel_reason; do
        echo "setup_$k=$(hlr_state_get "$k")"
    done
    if [[ -r $HLR_STATE ]]; then
        grep -E '^chan_(ap|sta)_[0-9]+=' "$HLR_STATE" | sed 's/^/setup_/' || true
    fi
    echo "survey=$( [[ -r $HLR_SURVEY ]] && paste -sd';' "$HLR_SURVEY" || echo NA)"
    echo "reg_now=$(iw reg get 2>/dev/null | hlr_reg_country)"
    link_out=$(ns_run "$NS_CLIENT" iw dev "$WIFIR_IF_C" link 2>/dev/null || true)
    awk '/^Connected to/ {printf "bssid=%s\n", $3} /freq:/ {printf "freq_mhz=%s\n", $2} /signal:/ {printf "sta_signal_dbm=%s\n", $2}' <<<"$link_out"
    hl_bitrates sta_link <<<"$link_out"
    ns_run "$NS_CLIENT" wpa_cli -p "$HLR_WPA_CTRL" -i "$WIFIR_IF_C" status 2>/dev/null \
        | awk -F= '$1 ~ /^(wpa_state|ssid|key_mgmt|pairwise_cipher|group_cipher)$/ { print }'
    sd=$(ns_run "$NS_SERVER" iw dev "$WIFIR_IF_S" station dump 2>/dev/null || true)
    hl_bitrates ap_station <<<"$sd"
    ns_run "$NS_SERVER" hostapd_cli -p "$HLR_HOSTAPD_CTRL" -i "$WIFIR_IF_S" all_sta 2>/dev/null | hl_ap_sta
    echo "configured_channel=$(hlr_state_get channel)"
    echo "configured_standard=802.11n, 20 MHz (hostapd ieee80211n=1, no ht_capab, wmm_enabled=1)"
    echo "configured_security=WPA2-PSK, CCMP"
    echo "hostapd_country=none (the domain is set at runtime by setup: iw reg set $WIFIR_REG_SET)"
    echo "power_save=$(ns_run "$NS_CLIENT" iw dev "$WIFIR_IF_C" get power_save 2>/dev/null | hl_power_save)"
    exit 0
fi

echo "ap_counts $(tc -s -n "$NS_SERVER" qdisc show dev "$WIFIR_IF_S" | hl_fam_counts)"
echo "ifb_counts $(tc -s -n "$NS_SERVER" qdisc show dev "$WIFIR_IFB" | hl_fam_counts)"
echo "client_qdisc kinds=$(tc -n "$NS_CLIENT" qdisc show dev "$WIFIR_IF_C" | hl_qdisc_kinds | tr ' ' ',')"
echo "client_qdisc_stats $(tc -s -n "$NS_CLIENT" qdisc show dev "$WIFIR_IF_C" | hl_qdisc_drops)"
sd=$(ns_run "$NS_SERVER" iw dev "$WIFIR_IF_S" station dump 2>/dev/null || true)
hl_station_dump <<<"$sd"
hlr_sta_counters <<<"$sd"
echo "power_save state=$(ns_run "$NS_CLIENT" iw dev "$WIFIR_IF_C" get power_save 2>/dev/null | hl_power_save)"
echo "rfkill phy=$WIFIR_PHY_S $(hl_rfkill "$NS_SERVER" "$WIFIR_PHY_S")"
echo "rfkill phy=$WIFIR_PHY_C $(hl_rfkill "$NS_CLIENT" "$WIFIR_PHY_C")"
