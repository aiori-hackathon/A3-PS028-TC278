#!/usr/bin/env bash
# Characterise the wifi-hwsim link's own delay and jitter (verify-only pilot; no clients run).
#
#   sudo src/lab/wifi_char.sh
#
# 1. Sets both families' netem to 0 ms (no loss) on the shared link, so ping sees the 802.11 path
#    plus a zero-delay netem only. A trap restores the 10 ms baseline and runs verify.sh on any exit.
# 2. Steady state, per family: CHAR_PINGS pings every CHAR_INTERVAL_S over the 802.11 link and, at the
#    same time, the same pings over the ctl veth (unimpaired), as an in-situ veth reference.
# 3. Idle gap, per family: CHAR_IDLE_N single pings, each after CHAR_IDLE_S s of silence on the link,
#    to catch first-packet effects (a BlockAck session set up again, a power-save wake-up).
# 4. Prints the numbers and the verdict of the rule below. Changes nothing else.
#
# RULE (fixed before any wifi RTT data existed; the same text is in docs/datasets/wifi-sim.md and in
# src/analysis/wifi_vs_veth.py CHAR_RULE). For each family:
#   excess = median RTT over the 802.11 link - median RTT over the ctl veth (concurrent)  <= 0.5 ms
#   sd of the 802.11 RTT samples                                                         <= 0.5 ms
#   every idle-gap RTT within 1 ms of the steady 802.11 median
# PASS: netem values and verify targets stay identical to the veth lab (C0 20 ms, S2/S5 620 ms,
# S3 170 ms) and nothing is compensated. FAIL: stop; the numbers go to review before any campaign.
# Packet-level: ICMP echo RTT measured by ping inside hl-client.
set -euo pipefail

# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
# shellcheck source=wifi.sh
source "$(dirname "${BASH_SOURCE[0]}")/wifi.sh"
need_root

CHAR_PINGS=500
CHAR_INTERVAL_S=0.02
CHAR_IDLE_N=10
CHAR_IDLE_S=10
RULE_EXCESS_MS=0.5
RULE_SD_MS=0.5
RULE_IDLE_MS=1

if [[ $(hl_link_type) != wifi-hwsim ]]; then
    echo "error: the wifi-hwsim lab is not up (sudo src/lab/setup.sh --link wifi)" >&2
    exit 1
fi

restore() {
    local rc=$?
    echo "== restoring the baseline and verifying =="
    hl_set_link v4 "$BASELINE_DELAY_MS" 0 || rc=1
    hl_set_link v6 "$BASELINE_DELAY_MS" 0 || rc=1
    "$HL_LAB_DIR/verify.sh" up "$BASELINE_RTT_MS" "$BASELINE_RTT_MS" || rc=1
    exit "$rc"
}
trap restore EXIT

# summary < ping output: "n=N median_ms=X sd_ms=X p99_ms=X max_ms=X loss_pct=X"
summary() {
    awk '
        match($0, /time=[0-9.]+/) { t[++n] = substr($0, RSTART + 5, RLENGTH - 5) + 0 }
        /packets transmitted/ { sent = $1 + 0; for (i = 2; i <= NF; i++) if ($i == "received," || $i == "received") recv = $(i - 1) + 0 }
        END {
            if (n == 0) { printf "n=0 median_ms=NA sd_ms=NA p99_ms=NA max_ms=NA loss_pct=%g\n", (sent ? 100 * (sent - recv) / sent : 100); exit }
            for (i = 2; i <= n; i++) { v = t[i]; j = i - 1; while (j > 0 && t[j] > v) { t[j + 1] = t[j]; j-- } t[j + 1] = v }
            med = (n % 2) ? t[(n + 1) / 2] : (t[n / 2] + t[n / 2 + 1]) / 2
            for (i = 1; i <= n; i++) s += t[i]; mean = s / n
            for (i = 1; i <= n; i++) ss += (t[i] - mean) ^ 2
            k = int(0.99 * n + 0.999999); if (k < 1) k = 1; if (k > n) k = n
            printf "n=%d median_ms=%.3f sd_ms=%.3f p99_ms=%.3f max_ms=%.3f loss_pct=%g\n", n, med, sqrt(ss / n), t[k], t[n], 100 * (sent - recv) / sent
        }'
}
val() { awk -v k="$1" '{ for (i = 1; i <= NF; i++) { split($i, p, "="); if (p[1] == k) print p[2] } }' <<<"$2"; }

echo "== HappyLab wifi characterisation: $(date -u +%Y-%m-%dT%H:%M:%SZ) =="
echo "rule: excess <= ${RULE_EXCESS_MS} ms, sd <= ${RULE_SD_MS} ms, idle gap within ${RULE_IDLE_MS} ms of the steady median"
hl_set_link v4 0 0
hl_set_link v6 0 0

verdict=PASS
for fam in v4 v6; do
    if [[ $fam == v4 ]]; then dst=$V4_ADDR_S; n=4; else dst=$V6_ADDR_S; n=6; fi
    tmp_w=$(mktemp) tmp_c=$(mktemp)
    LC_ALL=C ip netns exec "$NS_CLIENT" ping "-$n" -n -c "$CHAR_PINGS" -i "$CHAR_INTERVAL_S" -W 2 "$dst" >"$tmp_w" 2>&1 &
    pw=$!
    LC_ALL=C ip netns exec "$NS_CLIENT" ping -4 -n -c "$CHAR_PINGS" -i "$CHAR_INTERVAL_S" -W 2 "$CTL_ADDR_S" >"$tmp_c" 2>&1 &
    pc=$!
    wait "$pw" || true
    wait "$pc" || true
    sw=$(summary <"$tmp_w") sc=$(summary <"$tmp_c")
    rm -f "$tmp_w" "$tmp_c"
    echo "CHAR $fam steady 802.11: $sw"
    echo "CHAR $fam steady ctl veth (concurrent): $sc"

    idle=()
    for i in $(seq 1 "$CHAR_IDLE_N"); do
        sleep "$CHAR_IDLE_S"
        one=$(LC_ALL=C ip netns exec "$NS_CLIENT" ping "-$n" -n -c 1 -W 2 "$dst" 2>&1 | summary)
        idle+=("$(val median_ms "$one")")
    done
    echo "CHAR $fam idle-gap RTTs (ms, each after ${CHAR_IDLE_S} s idle): ${idle[*]}"

    line=$(awk -v wm="$(val median_ms "$sw")" -v cm="$(val median_ms "$sc")" -v sd="$(val sd_ms "$sw")" \
               -v wl="$(val loss_pct "$sw")" -v idle="${idle[*]}" -v re="$RULE_EXCESS_MS" -v rs="$RULE_SD_MS" -v ri="$RULE_IDLE_MS" '
        BEGIN {
            if (wm == "NA" || cm == "NA" || sd == "NA") { print "FAIL no replies"; exit }
            ex = wm - cm; n = split(idle, a, " "); md = 0; bad = 0
            for (i = 1; i <= n; i++) { if (a[i] == "NA") { bad = 1; continue } d = a[i] - wm; if (d < 0) d = -d; if (d > md) md = d }
            ok = (ex <= re && sd <= rs && md <= ri && !bad && n > 0 && wl == 0)
            printf "%s excess_ms=%.3f sd_ms=%.3f idle_max_dev_ms=%.3f idle_lost=%d loss_pct=%g\n", ok ? "PASS" : "FAIL", ex, sd, md, bad, wl
        }')
    echo "CHAR $fam RULE $line"
    [[ $line == PASS* ]] || verdict=FAIL
done
echo "CHAR VERDICT $verdict (PASS: keep the veth netem values and targets; FAIL: stop and review)"
