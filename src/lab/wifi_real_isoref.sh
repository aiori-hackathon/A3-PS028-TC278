#!/usr/bin/env bash
# The session's own C0 reference for the isolation check on the wifi-real link.
#
#   sudo src/lab/wifi_real_isoref.sh [LABEL]       # LABEL: the session ID (default "manual")
#
# As wifi_isoref.sh does for wifi-hwsim, unchanged in method (docs/findings/wifi_real.md: "Isolation
# check: unchanged"): for each family, a full C0 verify (`wifi_real_verify.sh up T4 T6 --nominal 20 20
# --isoref FAM`) pings that family WIFI_ISOLATION_PINGS times at the isolation check's own place in a
# verify. The C0 point targets are nominal + E from this session's characterisation
# (wifi_real_char.sh must have passed: its excess file is required). Each verify must pass. The medians
# go to $WIFIR_RUN_DIR/isolation_ref, which wifi_real_verify.sh compares the unimpaired family with
# while the other family is impaired (within WIFI_ISOLATION_TOL_MS).
# Exit 1 (and no file) if the excess file is missing, the link is not at C0, or a verify fails.
set -euo pipefail

# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
# shellcheck source=wifi.sh
source "$(dirname "${BASH_SOURCE[0]}")/wifi.sh"
# shellcheck source=wifi_real.sh
source "$(dirname "${BASH_SOURCE[0]}")/wifi_real.sh"
need_root

label=${1:-manual}
if [[ ! $label =~ ^[A-Za-z0-9_.:-]+$ ]]; then
    echo "error: bad label '$label'" >&2
    exit 2
fi
if [[ $(hl_link_type) != wifi-real ]]; then
    echo "error: the wifi-real testbed is not up" >&2
    exit 1
fi
e4=$(hlr_state_get v4 "$HLR_EXCESS_FILE") e6=$(hlr_state_get v6 "$HLR_EXCESS_FILE")
if [[ -z $e4 || -z $e6 ]]; then
    echo "error: no characterised excess ($HLR_EXCESS_FILE): run sudo src/lab/wifi_real_char.sh first" >&2
    exit 1
fi
t4=$(hlr_target_plus "$BASELINE_RTT_MS" "$e4") t6=$(hlr_target_plus "$BASELINE_RTT_MS" "$e6")

rm -f "$HLR_ISOREF_FILE"
measured=$(date -u +%Y-%m-%dT%H:%M:%SZ)
echo "== wifi-real isolation reference ($label): $measured, $WIFI_ISOLATION_PINGS pings per family every" \
     "${WIFI_ISOLATION_INTERVAL_S} s, each inside a C0 verify (targets v4=$t4 v6=$t6: 20 + E) =="
lines=() ok=1
for fam in v4 v6; do
    rc=0
    out=$("$HL_LAB_DIR/wifi_real_verify.sh" up "$t4" "$t6" --nominal "$BASELINE_RTT_MS" "$BASELINE_RTT_MS" --isoref "$fam" 2>&1) || rc=$?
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
printf 'label=%s\nmeasured_utc=%s\n%s\n%s\n' "$label" "$measured" "${lines[0]}" "${lines[1]}" | write_file "$HLR_ISOREF_FILE"
echo "ISOREF PASS label=$label measured_utc=$measured"
