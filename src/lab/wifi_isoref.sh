#!/usr/bin/env bash
# The session's own C0 reference for verify.sh's isolation check on the wifi-hwsim link.
#
#   sudo src/lab/wifi_isoref.sh [LABEL]       # LABEL: the session ID (default "manual")
#
# Run with both families at the baseline (C0), at the start of every session: orchestrate.py and
# wifi_pilot.py do it before their first scenario. Each family is pinged WIFI_ISOLATION_PINGS times,
# every WIFI_ISOLATION_INTERVAL_S, from hl-client; each must pass the C0 point check (the same as
# verify.sh). The medians are written to /run/hl-wifi/isolation_ref (removed by teardown.sh). While one
# family is impaired, verify.sh then compares the other family's median, from the same number of
# pings, with this reference (within WIFI_ISOLATION_TOL_MS). Revised after the pilot of 5 Dec 2026,
# which compared a 10-ping median with the nominal 20 ms: see docs/findings/wifi_sim.md.
# Exit 1 (and no file) if the link is not at C0.
set -euo pipefail

# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
# shellcheck source=wifi.sh
source "$(dirname "${BASH_SOURCE[0]}")/wifi.sh"
need_root

label=${1:-manual}
if [[ ! $label =~ ^[A-Za-z0-9_.:-]+$ ]]; then
    echo "error: bad label '$label'" >&2
    exit 2
fi
if [[ $(hl_link_type) != wifi-hwsim ]]; then
    echo "error: the wifi-hwsim lab is not up" >&2
    exit 1
fi

measured=$(date -u +%Y-%m-%dT%H:%M:%SZ)
echo "== wifi isolation reference ($label): $measured, $WIFI_ISOLATION_PINGS pings per family every ${WIFI_ISOLATION_INTERVAL_S} s =="
lines=() ok=1
for spec in "v4:4:$V4_ADDR_S" "v6:6:$V6_ADDR_S"; do
    IFS=: read -r fam num dst <<<"$spec"
    stats=$(hl_iso_ping "$num" "$dst") || { echo "ISOREF $fam FAIL could not read ping output"; ok=0; continue; }
    if verdict=$(hl_rtt_check "$BASELINE_RTT_MS" "$stats"); then
        echo "ISOREF $fam $stats $verdict"
        lines+=("$fam $stats")
    else
        echo "ISOREF $fam $stats $verdict"
        ok=0
    fi
done
if ((!ok)); then
    echo "ISOREF FAIL: the link is not at C0; no reference written" >&2
    exit 1
fi
printf 'label=%s\nmeasured_utc=%s\n%s\n%s\n' "$label" "$measured" "${lines[0]}" "${lines[1]}" | write_file "$HL_ISOREF_FILE"
echo "ISOREF PASS label=$label measured_utc=$measured"
