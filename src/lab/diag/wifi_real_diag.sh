#!/usr/bin/env bash
# DIAGNOSTIC PILOT on the wifi-real testbed. No clients, no run records, never campaign data.
# Plan and decision rule: docs/findings/wifi_real.md, "Diagnostic pilot plan (12 Dec 2026)".
#
#   sudo src/lab/wifi_real_setup.sh
#   sudo src/lab/diag/wifi_real_diag.sh
#   sudo src/lab/wifi_real_teardown.sh      # always, also after a failure: see below
#
# Changes only qdiscs on hl-rap and hl-ifbr inside hl-server, and leaves hl-rap WITHOUT netem (or with
# other delays than the baseline if it stops part-way). Output: captures/diag/<UTC>_PILOT_wifi_real_diag/.
set -euo pipefail
DIAG_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$DIAG_DIR/../../.." && pwd)
HOLD=$DIAG_DIR/hold.py
# shellcheck disable=SC1090
for f in lib wifi wifi_real; do source "$REPO/src/lab/$f.sh"; done
need_root
[[ $(hl_link_type) == wifi-real ]] || { echo "wifi-real is not up" >&2; exit 1; }
AP=$WIFIR_IF_S IFB=$WIFIR_IFB STA=$WIFIR_IF_C PORT=45999
out=$REPO/captures/diag/$(date -u +%Y%m%dT%H%M%SZ)_PILOT_wifi_real_diag
install -d -m 0755 -o "${SUDO_UID:-0}" -g "${SUDO_GID:-0}" "$REPO/captures/diag" "$out"
exec > >(tee "$out/diag.log") 2>&1
pids=(); trap 'kill -TERM "${pids[@]}" 2>/dev/null || true; sleep 1' EXIT

cap() { ip netns exec "$1" tcpdump -i "$2" --immediate-mode -n -s 128 -B 8192 -U -Z "${SUDO_USER:-root}" \
            -w "$out/$2.pcap" "icmp or icmp6 or udp port $PORT" 2>"$out/$2.tcpdump.log" & pids+=($!); }
netem() {  # netem FAM IFB_MS AP_MS: client->server delay, server->client delay
    local band; band=$(hl_fam_band "$1")
    tc -n "$NS_SERVER" qdisc replace dev "$IFB" parent "${band% *}" handle "${band#* }" netem delay "${2}ms"
    tc -n "$NS_SERVER" qdisc replace dev "$AP"  parent "${band% *}" handle "${band#* }" netem delay "${3}ms"
}
png() {  # png ARM FAM INTERVAL COUNT
    local dst=$V4_ADDR_S; [[ $2 == v6 ]] && dst=$V6_ADDR_S
    sleep 1
    echo "ARM $1 $2 int=$3 start=$(date +%s.%N) $(LC_ALL=C ip netns exec "$NS_CLIENT" ping "-${2#v}" -n -c "$4" -i "$3" -W 2 "$dst" | hlr_ping_summary)"
}
udp() {  # udp ARM HOLD_MS: the same gap between request and reply, made by the server process
    sleep 1
    echo "ARM $1 v4 int=0.1 start=$(date +%s.%N) $(ip netns exec "$NS_CLIENT" env -i PATH="$HL_WIFI_PATH" python3 -I "$HOLD" client "$V4_ADDR_S" $PORT 200 0.1 "$2")"
}

g() { git --no-optional-locks -c safe.directory="$REPO" -C "$REPO" "$@"; }   # no index write as root
echo "PILOT diagnostic $(date -u +%FT%TZ) kernel $(uname -r) code $(g rev-parse --short HEAD)$([[ -z $(g status --porcelain -uno) ]] || echo -dirty)"
"$REPO/src/lab/wifi_real_state.sh"
for d in "$AP" "$IFB"; do echo "-- $d"; tc -n "$NS_SERVER" qdisc show dev "$d"; done
echo "-- $STA"; tc -n "$NS_CLIENT" qdisc show dev "$STA"
cap "$NS_CLIENT" "$STA"; cap "$NS_SERVER" "$AP"; cap "$NS_SERVER" "$IFB"
ip netns exec "$NS_SERVER" env -i PATH="$HL_WIFI_PATH" python3 -I "$HOLD" server "$V4_ADDR_S" $PORT & pids+=($!)
sleep 2
for p in "${pids[@]}"; do
    kill -0 "$p" 2>/dev/null || { echo "error: a capture or the UDP server did not start; see $out/*.tcpdump.log" >&2; exit 1; }
done

for round in 1 2 3; do
    echo "== round $round"
    for d in 0 10; do                                   # ping procedure x netem
        netem v4 $d $d; netem v6 $d $d
        png "netem$d/$d" v4 0.02 500; png "netem$d/$d" v4 0.1 200; png "netem$d/$d" v4 0.2 100
        png "netem$d/$d" v6 0.1 200
    done
    netem v4 10 0; png "netem10/0(ifb only)" v4 0.1 200    # one side at a time
    netem v4 0 10; png "netem0/10(AP egress only)" v4 0.1 200
    netem v4 0 0;  udp "hold0" 0; udp "hold20" 20          # same 20 ms gap, no netem delay
done

echo "== no qdisc at all on the AP interface"
tc -n "$NS_SERVER" qdisc del dev "$AP" ingress; tc -n "$NS_SERVER" qdisc del dev "$AP" root
tc -n "$NS_SERVER" qdisc show dev "$AP"
png "noqdisc" v4 0.02 500; png "noqdisc" v4 0.1 200; udp "noqdisc-hold20" 20
"$REPO/src/lab/wifi_real_state.sh"
echo "DONE: $out (now run: sudo src/lab/wifi_real_teardown.sh)"
