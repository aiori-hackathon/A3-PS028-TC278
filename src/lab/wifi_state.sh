#!/usr/bin/env bash
# Print the state of the wifi-hwsim link as key=value lines. Read-only: it changes nothing.
#
#   sudo src/lab/wifi_state.sh          # per-run snapshot (counters, association, client qdisc)
#   sudo src/lab/wifi_state.sh static   # the session's link description (versions, channel, BSSID)
#
# The orchestrator reads a snapshot just before the capture starts and just after it stops, and
# records both (schema 0.7 link block): per-band intake counters on the AP interface and its ifb (the
# per-run proof that each family's packets went only to its own netem band), the client interface's
# qdisc counters (drops there would be invisible to tcpdump), the station's connected time (it must
# grow: no reassociation during the run) and the power-save state.
# Exits 1 if the wifi-hwsim lab is not up.
set -euo pipefail

# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
# shellcheck source=wifi.sh
source "$(dirname "${BASH_SOURCE[0]}")/wifi.sh"
need_root

if [[ $(hl_link_type) != wifi-hwsim ]]; then
    echo "error: the wifi-hwsim lab is not up" >&2
    exit 1
fi

first_line() { head -n 1 | tr -d '\r'; }

if [[ ${1:-} == static ]]; then
    # One key=value per line; the value is the rest of the line.
    echo "link=wifi-hwsim"
    echo "medium=mac80211_hwsim in-kernel frame delivery, no wmediumd (no loss, contention or airtime model)"
    echo "phy_ap=$WIFI_PHY_S"
    echo "phy_ap_driver=$(hl_phy_driver "$WIFI_PHY_S")"
    echo "phy_sta=$WIFI_PHY_C"
    echo "phy_sta_driver=$(hl_phy_driver "$WIFI_PHY_C")"
    echo "ap_if=$WIFI_IF_S"
    echo "sta_if=$WIFI_IF_C"
    echo "ifb=$WIFI_IFB"
    echo "hostapd_version=$( (hostapd -v 2>&1 || true) | grep -m1 -o 'hostapd v[^ ]*' || echo NA)"
    echo "wpa_supplicant_version=$( (wpa_supplicant -v 2>&1 || true) | grep -m1 -o 'wpa_supplicant v[^ ]*' || echo NA)"
    echo "iw_version=$( (iw --version 2>&1 || true) | first_line)"
    echo "module_vermagic=$(modinfo -F vermagic mac80211_hwsim 2>/dev/null | awk '{print $1}')"
    ns_run "$NS_CLIENT" iw dev "$WIFI_IF_C" link 2>/dev/null \
        | awk '/^Connected to/ {printf "bssid=%s\n", $3} /freq:/ {printf "freq_mhz=%s\n", $2}
               /tx bitrate:/ {sub(/^[ \t]*tx bitrate:[ \t]*/, ""); printf "tx_bitrate=%s\n", $0}'
    ns_run "$NS_CLIENT" wpa_cli -p "$HL_WPA_CTRL" -i "$WIFI_IF_C" status 2>/dev/null \
        | awk -F= '$1 ~ /^(wpa_state|ssid|key_mgmt|pairwise_cipher|group_cipher)$/ { print }'
    echo "channel=$WIFI_CHANNEL"
    echo "standard=802.11n (2.4 GHz)"
    echo "security=WPA2-PSK, CCMP"
    echo "country_code=none (never set: the regulatory domain is global)"
    echo "power_save=$(ns_run "$NS_CLIENT" iw dev "$WIFI_IF_C" get power_save 2>/dev/null | hl_power_save)"
    exit 0
fi

echo "ap_counts $(tc -s -n "$NS_SERVER" qdisc show dev "$WIFI_IF_S" | hl_fam_counts)"
echo "ifb_counts $(tc -s -n "$NS_SERVER" qdisc show dev "$WIFI_IFB" | hl_fam_counts)"
echo "client_qdisc kinds=$(tc -n "$NS_CLIENT" qdisc show dev "$WIFI_IF_C" | hl_qdisc_kinds | tr ' ' ',')"
echo "client_qdisc_stats $(tc -s -n "$NS_CLIENT" qdisc show dev "$WIFI_IF_C" | hl_qdisc_drops)"
ns_run "$NS_SERVER" iw dev "$WIFI_IF_S" station dump 2>/dev/null | hl_station_dump
echo "power_save state=$(ns_run "$NS_CLIENT" iw dev "$WIFI_IF_C" get power_save 2>/dev/null | hl_power_save)"
