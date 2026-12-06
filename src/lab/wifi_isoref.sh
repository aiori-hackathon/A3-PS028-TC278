#!/usr/bin/env bash
# The session's own C0 reference for verify.sh's isolation check on the wifi-hwsim link.
#
#   sudo src/lab/wifi_isoref.sh [LABEL]       # LABEL: the session ID (default "manual")
#
# Run with both families at the baseline (C0), at the start of every session: orchestrate.py and
# wifi_pilot.py do it before their first scenario. For each family it runs a full C0 verify
# (`verify.sh up 20 20 --isoref FAM`), which pings that family WIFI_ISOLATION_PINGS times, every
# WIFI_ISOLATION_INTERVAL_S, at the isolation check's own place in a verify: after the same RTT, ctl and
# counter reads. So the reference and the isolation check are measured the same way and differ only in
# the other family's netem. (Until 6 Dec 2026 the reference was pinged on its own, straight after the
# session's static read; in that pilot all 15 isolation differences were positive: see
# docs/findings/wifi_sim.md.) Each verify must pass, and each family the C0 point check. The medians are
# written to /run/hl-wifi/isolation_ref (removed by teardown.sh); while one family is impaired, verify.sh
# compares the other family's median with them (within WIFI_ISOLATION_TOL_MS). Revised first after the
# pilot of 5 Dec 2026, which compared a 10-ping median with the nominal 20 ms.
# Exit 1 (and no file) if the link is not at C0 or a verify fails.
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
echo "== wifi isolation reference ($label): $measured, $WIFI_ISOLATION_PINGS pings per family every ${WIFI_ISOLATION_INTERVAL_S} s, each inside a C0 verify =="
lines=() ok=1
for fam in v4 v6; do
    rc=0
    out=$("$HL_LAB_DIR/verify.sh" up "$BASELINE_RTT_MS" "$BASELINE_RTT_MS" --isoref "$fam" 2>&1) || rc=$?
    grep -E '^(FAIL |VERIFY )' <<<"$out" | sed "s/^/  C0 verify ($fam): /" || true
    stats=$(hl_isoref_extract "$fam" <<<"$out")
    verdict=$(grep -E "^(PASS|FAIL) ISOREF $fam " <<<"$out" | head -n 1 | awk '{ print $NF }' || true)
    if ((rc == 0)) && [[ -n $stats && $verdict == PASS ]]; then
        echo "ISOREF $fam $stats PASS"
        lines+=("$fam $stats")
    else
        echo "ISOREF $fam ${stats:-no stats} FAIL (C0 verify exit $rc)"
        ok=0
    fi
done
if ((!ok)); then
    echo "ISOREF FAIL: the link is not at C0; no reference written" >&2
    exit 1
fi
printf 'label=%s\nmeasured_utc=%s\n%s\n%s\n' "$label" "$measured" "${lines[0]}" "${lines[1]}" | write_file "$HL_ISOREF_FILE"
echo "ISOREF PASS label=$label measured_utc=$measured"
