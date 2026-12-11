#!/usr/bin/env bash
# Remove the HappyLab lab completely, then verify nothing is left.
#
#   sudo src/lab/teardown.sh
#
# Idempotent: safe to run when the lab is partly or fully gone.
# Deleting a namespace also deletes its veths, qdiscs, routes and neighbour entries.
# The wifi-hwsim variant is detected (its AP interface, its run directory or a lab radio): its daemons
# are stopped and its radios deleted by name before the namespaces go. The mac80211_hwsim module is
# left loaded; unloading it is a separate command (printed by verify.sh down).
# Only files written by setup.sh are removed; it never uses rm -r.
set -euo pipefail

# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
# shellcheck source=wifi.sh
source "$(dirname "${BASH_SOURCE[0]}")/wifi.sh"
need_root

echo "== HappyLab teardown: $(date -u +%Y-%m-%dT%H:%M:%SZ) =="

# The wifi-real testbed holds the host's own radios: they are put back by wifi_real_restore.sh (via
# wifi_real_teardown.sh) before any namespace goes. Never rely on namespace deletion to return them.
if [[ $(hl_link_type) == wifi-real || -e $WIFIR_RUN_DIR ]]; then
    echo "error: the wifi-real testbed is up; run sudo src/lab/wifi_real_teardown.sh (it restores the radios first)" >&2
    exit 1
fi

stop_processes() {  # stop_processes NS: TERM, wait up to 2 s, then KILL
    local ns=$1 pids i
    pids=$(ip netns pids "$ns" 2>/dev/null || true)
    if [[ -z $pids ]]; then
        echo "none: processes in $ns"
        return 0
    fi
    # shellcheck disable=SC2086  # word splitting of the PID list is intended
    run kill $pids || true
    for i in 1 2 3 4 5 6 7 8 9 10; do
        pids=$(ip netns pids "$ns" 2>/dev/null || true)
        [[ -z $pids ]] && return 0
        sleep 0.2
    done
    # shellcheck disable=SC2086
    run kill -9 $pids || true
}

wifi=0
if [[ $(hl_link_type) == wifi-hwsim || -e $WIFI_RUN_DIR ]] \
   || { ns_exists "$NS_CLIENT" && hl_phy_in_ns "$NS_CLIENT" "$WIFI_PHY_C"; } \
   || { ns_exists "$NS_SERVER" && { hl_phy_in_ns "$NS_SERVER" "$WIFI_PHY_S" || hl_phy_in_ns "$NS_SERVER" "$WIFI_PHY_C"; }; }; then
    wifi=1
    echo "wifi-hwsim lab found: stopping its daemons and deleting its radios first"
    for ns in "$NS_CLIENT" "$NS_SERVER"; do
        if ns_exists "$ns"; then stop_processes "$ns"; fi
    done
    hl_wifi_teardown_radios
fi

for ns in "$NS_CLIENT" "$NS_SERVER"; do
    if ns_exists "$ns"; then
        stop_processes "$ns"
        run ip netns del "$ns"
    else
        echo "absent: namespace $ns"
    fi
done

for f in resolv.conf gai.conf; do
    if [[ -e $NETNS_ETC/$f ]]; then
        run rm -f "$NETNS_ETC/$f"
    else
        echo "absent: $NETNS_ETC/$f"
    fi
done

remove_dir_if_empty "$NETNS_ETC"
remove_dir_if_empty "$(dirname "$NETNS_ETC")"

if ((wifi)); then
    hl_wifi_teardown_files
fi

echo "== teardown done; verifying =="
exec "$HL_LAB_DIR/verify.sh" down
