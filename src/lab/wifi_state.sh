#!/usr/bin/env bash
# Print the state of the wifi-hwsim link as key=value lines. Read-only: it changes nothing.
#
#   sudo src/lab/wifi_state.sh          # per-run snapshot (counters, association, client qdisc)
#   sudo src/lab/wifi_state.sh static   # the session's link description (versions, channel, BSSID)
#
# static keys: configured_* are what the lab asked for (hostapd/wpa_supplicant configs); sta_link_*,
# ap_station_* and ap_sta_* are what the stack reports for the association (iw on the station, iw
# station dump and hostapd_cli on the AP). Bitrates are the rates of the last frames, as reported;
# hwsim without wmediumd has no airtime model, so they do not set frame timing.
#
# The orchestrator reads a snapshot just before the capture starts and just after it stops, and
# records both (schema 0.7 link block): per-band intake counters on the AP interface and its ifb (the
# per-run proof that each family's packets went only to its own netem band), the client interface's
# qdisc counters (drops there would be invisible to tcpdump), the station's connected time (it must
# grow: no reassociation during the run), the power-save state and both radios' rfkill state (global:
# Wi-Fi off or airplane mode on the host blocks the lab radios too).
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
    echo "phy_ap_driver=$(hl_phy_driver "$NS_SERVER" "$WIFI_PHY_S")"
    echo "phy_sta=$WIFI_PHY_C"
    echo "phy_sta_driver=$(hl_phy_driver "$NS_CLIENT" "$WIFI_PHY_C")"
    echo "ap_if_driver_ethtool=$(hl_if_driver "$NS_SERVER" "$WIFI_IF_S")"
    echo "sta_if_driver_ethtool=$(hl_if_driver "$NS_CLIENT" "$WIFI_IF_C")"
    echo "ap_if=$WIFI_IF_S"
    echo "sta_if=$WIFI_IF_C"
    echo "ifb=$WIFI_IFB"
    echo "hostapd_version=$( (hostapd -v 2>&1 || true) | grep -m1 -o 'hostapd v[^ ]*' || echo NA)"
    echo "wpa_supplicant_version=$( (wpa_supplicant -v 2>&1 || true) | grep -m1 -o 'wpa_supplicant v[^ ]*' || echo NA)"
    echo "iw_version=$( (iw --version 2>&1 || true) | first_line)"
    echo "module_vermagic=$(modinfo -F vermagic mac80211_hwsim 2>/dev/null | awk '{print $1}')"
    # negotiated / reported (station side, then AP side)
    link_out=$(ns_run "$NS_CLIENT" iw dev "$WIFI_IF_C" link 2>/dev/null || true)
    awk '/^Connected to/ {printf "bssid=%s\n", $3} /freq:/ {printf "freq_mhz=%s\n", $2}' <<<"$link_out"
    hl_bitrates sta_link <<<"$link_out"
    ns_run "$NS_CLIENT" wpa_cli -p "$HL_WPA_CTRL" -i "$WIFI_IF_C" status 2>/dev/null \
        | awk -F= '$1 ~ /^(wpa_state|ssid|key_mgmt|pairwise_cipher|group_cipher)$/ { print }'
    ns_run "$NS_SERVER" iw dev "$WIFI_IF_S" station dump 2>/dev/null | hl_bitrates ap_station
    ns_run "$NS_SERVER" hostapd_cli -p "$HL_HOSTAPD_CTRL" -i "$WIFI_IF_S" all_sta 2>/dev/null | hl_ap_sta
    echo "airtime_model=none (hwsim without wmediumd: the reported bitrates do not set frame timing)"
    # configured (what the lab's hostapd and wpa_supplicant configs ask for)
    echo "configured_channel=$WIFI_CHANNEL"
    echo "configured_standard=802.11n (hostapd hw_mode=g, ieee80211n=1, wmm_enabled=1; 2.4 GHz)"
    echo "configured_security=WPA2-PSK, CCMP"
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
echo "rfkill phy=$WIFI_PHY_S $(hl_rfkill "$NS_SERVER" "$WIFI_PHY_S")"
echo "rfkill phy=$WIFI_PHY_C $(hl_rfkill "$NS_CLIENT" "$WIFI_PHY_C")"
