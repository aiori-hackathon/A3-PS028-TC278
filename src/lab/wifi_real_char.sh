#!/usr/bin/env bash
# Characterise the wifi-real link's own delay (start of every wifi-real session; no clients run).
#
#   sudo src/lab/wifi_real_char.sh [LABEL]     # LABEL: the session ID (default "manual")
#
# orchestrate.py --link wifi-real runs it at the start of every session, and wifi_pilot.py --link wifi-real
# at the start of the pilot. The rule is pre-registered in docs/findings/wifi_real.md (Scenarios,
# "Characterisation rule"); its numbers are WIFIR_CHAR_* in lab.env.
#
# 1. Removes any earlier excess file, then sets both families' netem to 0 ms (no loss), so ping sees the
#    radio path plus a zero-delay netem only. A trap restores the 10 ms baseline and runs
#    wifi_real_verify.sh up (reachability) on any exit.
# 2. Steady state, per family: WIFIR_CHAR_PINGS pings every WIFIR_CHAR_INTERVAL_S over the radio link and,
#    at the same time, the same pings over the ctl veth (never on air), as the in-situ reference.
# 3. Idle gap, per family: WIFIR_CHAR_IDLE_N single pings, each after WIFIR_CHAR_IDLE_S s of silence.
# 4. Per family: excess = radio median - ctl median (E), p95 and p99 excess, loss, idle-gap median.
#    Proceed only if excess <= WIFIR_CHAR_MAX_EXCESS_MS, loss <= WIFIR_CHAR_MAX_LOSS_PCT and p95 excess
#    <= WIFIR_CHAR_MAX_P95_EXCESS_MS for both families. On PASS it writes E per family to
#    $WIFIR_RUN_DIR/link_excess; verify targets on this link then become nominal + E (never netem).
#    On FAIL no file is written, so no session can start: the numbers go to review.
# Packet-level: ICMP echo RTT measured by ping inside hl-client. Exit 0 on PASS, 1 on FAIL or error.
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
    echo "error: the wifi-real testbed is not up (sudo src/lab/wifi_real_setup.sh)" >&2
    exit 1
fi
hlr_kernel_check "$(uname -r)" "$WIFIR_KERNEL" || exit 1

rm -f "$HLR_EXCESS_FILE"

restore() {
    local rc=$?
    echo "== restoring the baseline and verifying =="
    hl_set_link v4 "$BASELINE_DELAY_MS" 0 || rc=1
    hl_set_link v6 "$BASELINE_DELAY_MS" 0 || rc=1
    "$HL_LAB_DIR/wifi_real_verify.sh" up || rc=1
    exit "$rc"
}
trap restore EXIT

measured=$(date -u +%Y-%m-%dT%H:%M:%SZ)
echo "== HappyLab wifi-real characterisation ($label): $measured =="
echo "rule: median excess <= ${WIFIR_CHAR_MAX_EXCESS_MS} ms, loss <= ${WIFIR_CHAR_MAX_LOSS_PCT}%," \
     "p95 excess <= ${WIFIR_CHAR_MAX_P95_EXCESS_MS} ms, per family"
hl_set_link v4 0 0
hl_set_link v6 0 0

verdict=PASS
excess=()
for fam in v4 v6; do
    if [[ $fam == v4 ]]; then dst=$V4_ADDR_S; n=4; else dst=$V6_ADDR_S; n=6; fi
    tmp_w=$(mktemp) tmp_c=$(mktemp)
    LC_ALL=C ip netns exec "$NS_CLIENT" ping "-$n" -n -c "$WIFIR_CHAR_PINGS" -i "$WIFIR_CHAR_INTERVAL_S" -W 2 "$dst" >"$tmp_w" 2>&1 &
    pw=$!
    LC_ALL=C ip netns exec "$NS_CLIENT" ping -4 -n -c "$WIFIR_CHAR_PINGS" -i "$WIFIR_CHAR_INTERVAL_S" -W 2 "$CTL_ADDR_S" >"$tmp_c" 2>&1 &
    pc=$!
    wait "$pw" || true
    wait "$pc" || true
    sw=$(hlr_ping_summary <"$tmp_w") sc=$(hlr_ping_summary <"$tmp_c")
    rm -f "$tmp_w" "$tmp_c"
    echo "CHAR $fam radio $sw"
    echo "CHAR $fam ctl $sc"

    idle_out=""
    for _ in $(seq 1 "$WIFIR_CHAR_IDLE_N"); do
        sleep "$WIFIR_CHAR_IDLE_S"
        idle_out+=$(LC_ALL=C ip netns exec "$NS_CLIENT" ping "-$n" -n -c 1 -W 2 "$dst" 2>&1 || true)$'\n'
    done
    si=$(hlr_ping_summary <<<"$idle_out")
    echo "CHAR $fam idle $si"

    if line=$(hlr_char_rule "$fam" "$sw" "$sc" "$si" "$WIFIR_CHAR_MAX_EXCESS_MS" "$WIFIR_CHAR_MAX_LOSS_PCT" \
                  "$WIFIR_CHAR_MAX_P95_EXCESS_MS"); then
        excess+=("$fam=$(awk '{ for (i = 1; i <= NF; i++) if ($i ~ /^excess_ms=/) { sub(/^excess_ms=/, "", $i); print $i } }' <<<"$line")")
    else
        verdict=FAIL
    fi
    echo "$line"
done

if [[ $verdict == PASS ]]; then
    printf 'label=%s\nmeasured_utc=%s\n%s\n%s\n' "$label" "$measured" "${excess[0]}" "${excess[1]}" | write_file "$HLR_EXCESS_FILE"
    echo "CHAR VERDICT PASS label=$label measured_utc=$measured (verify targets on this link: nominal + E per family)"
else
    echo "CHAR VERDICT FAIL label=$label measured_utc=$measured (no campaign: the numbers go to review)"
    exit 1
fi
