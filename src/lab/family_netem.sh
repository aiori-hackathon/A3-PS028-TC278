# shellcheck shell=bash
# Per-family netem on ONE server-side interface that carries both IPv4 and IPv6.
# Sourced by lib.sh, never executed. Reusable: every function takes the namespace, the device and its
# ifb as arguments, so any single-interface server (the wifi-hwsim variant here, a real Wi-Fi server
# later) uses the same layout. Needs the `run` helper from lib.sh.
#
# Layout, the same on DEV (server->client, egress) and on IFB (client->server: DEV's ingress is
# redirected there with matchall + mirred, as on the veth links):
#
#   root 1: prio bands 3, priomap all 0      everything not matched by a filter goes to band 1:1
#     1:1 -> 10: pfifo                       default band, never impaired (ARP, EAPOL, anything non-IP)
#     1:2 -> 20: netem                       IPv4 band   (filter: protocol ip   matchall -> 1:2)
#     1:3 -> 30: netem                       IPv6 band   (filter: protocol ipv6 matchall -> 1:3)
#
# The filters match the skb's ethertype, which is still the Ethernet one at the qdisc on an 802.11
# device (mac80211 builds the 802.11 header after the qdisc). IPv6 neighbour discovery and MLD are
# ICMPv6, so they take the IPv6 band, as they cross the v6 netem on the veth lab; with permanent
# neighbour entries no ND is needed. 802.11 management and control frames never pass a qdisc.
# prio serves bands in strict order: when an IPv4 and an IPv6 packet leave their netem at the same
# instant, the IPv4 one is dequeued first (a packet's dequeue time, microseconds). prio is the
# documented parent for netem children; classful round-robin qdiscs warn about non-work-conserving
# children.

HL_FAM_PRIOMAP=(0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0)

# hl_fam_band FAMILY -> "PARENT HANDLE" of that family's band ("1:2 20:" or "1:3 30:"); exit 2 otherwise.
hl_fam_band() {
    case $1 in
        v4) echo "1:2 20:" ;;
        v6) echo "1:3 30:" ;;
        *) echo "error: family must be v4 or v6, got '$1'" >&2; return 2 ;;
    esac
}

# hl_fam_tree NS DEV NETEM_V4... -- NETEM_V6...: the prio tree and filters on one device.
# Converges: the root is replaced, the filters on 1: are flushed and added again.
hl_fam_tree() {
    local ns=$1 dev=$2
    shift 2
    local v4=() v6=() seen=0 a
    for a in "$@"; do
        if [[ $a == -- ]]; then seen=1; continue; fi
        if ((seen)); then v6+=("$a"); else v4+=("$a"); fi
    done
    run tc -n "$ns" qdisc replace dev "$dev" root handle 1: prio bands 3 priomap "${HL_FAM_PRIOMAP[@]}"
    run tc -n "$ns" qdisc replace dev "$dev" parent 1:1 handle 10: pfifo
    run tc -n "$ns" qdisc replace dev "$dev" parent 1:2 handle 20: "${v4[@]}"
    run tc -n "$ns" qdisc replace dev "$dev" parent 1:3 handle 30: "${v6[@]}"
    if [[ -n $(tc -n "$ns" filter show dev "$dev" parent 1: 2>/dev/null) ]]; then
        run tc -n "$ns" filter del dev "$dev" parent 1:
    fi
    run tc -n "$ns" filter add dev "$dev" parent 1: protocol ip prio 1 matchall classid 1:2
    run tc -n "$ns" filter add dev "$dev" parent 1: protocol ipv6 prio 2 matchall classid 1:3
}

# hl_fam_plumb NS DEV IFB NETEM_ARGS...: the whole layout on DEV and IFB, both families starting with
# the same netem arguments (the baseline). IFB must already exist in NS and be up.
hl_fam_plumb() {
    local ns=$1 dev=$2 ifb=$3
    shift 3
    hl_fam_tree "$ns" "$dev" "$@" -- "$@"
    hl_fam_tree "$ns" "$ifb" "$@" -- "$@"
    if [[ $(tc -n "$ns" qdisc show dev "$dev" ingress) == *ingress* ]]; then
        run tc -n "$ns" qdisc del dev "$dev" ingress
    fi
    run tc -n "$ns" qdisc add dev "$dev" handle ffff: ingress
    run tc -n "$ns" filter add dev "$dev" parent ffff: protocol all prio 1 \
        matchall action mirred egress redirect dev "$ifb"
}

# hl_fam_set NS DEV IFB FAMILY NETEM_ARGS...: replace one family's netem on DEV and IFB (both directions).
hl_fam_set() {
    local ns=$1 dev=$2 ifb=$3 family=$4 band parent handle
    shift 4
    band=$(hl_fam_band "$family") || return 2
    parent=${band% *} handle=${band#* }
    run tc -n "$ns" qdisc replace dev "$dev" parent "$parent" handle "$handle" "$@"
    run tc -n "$ns" qdisc replace dev "$ifb" parent "$parent" handle "$handle" "$@"
}

# hl_fam_counts: read `tc -s qdisc show dev DEV` on stdin and print one line
#   default=N v4=N v6=N
# where N is the number of packets that band's qdisc has taken in: sent + dropped + backlog.
# (A netem blackhole drops on enqueue; a delayed packet sits in the backlog.) Exit 1 if a band is missing.
hl_fam_counts() {
    awk '
        /^qdisc / { cur = ""; if ($3 == "10:") cur = "default"; else if ($3 == "20:") cur = "v4"; else if ($3 == "30:") cur = "v6" }
        cur != "" && /^ *Sent / {
            for (i = 1; i <= NF; i++) {
                if ($i == "pkt") sent[cur] = $(i - 1) + 0
                if ($i == "(dropped") { d = $(i + 1); sub(/,$/, "", d); drop[cur] = d + 0 }
            }
            have[cur] = 1
        }
        cur != "" && /^ *backlog / {
            for (i = 1; i <= NF; i++) if ($i ~ /^[0-9]+p$/) { b = $i; sub(/p$/, "", b); back[cur] = b + 0 }
        }
        END {
            if (!have["default"] || !have["v4"] || !have["v6"]) { print "error=bands_missing"; exit 1 }
            printf "default=%d v4=%d v6=%d\n", sent["default"] + drop["default"] + back["default"],
                sent["v4"] + drop["v4"] + back["v4"], sent["v6"] + drop["v6"] + back["v6"]
        }'
}

# hl_fam_class_check LABEL FAMILY SENT BEFORE AFTER
# Classification verdict for one ping window on one device: BEFORE and AFTER are hl_fam_counts lines.
# The other family's band and the default band must not have grown at all. On the ifb (client->server)
# the family's own band must have taken at least SENT packets (echo requests); pass SENT=0 to skip that
# part (server->client, where a blackhole sends no replies). Prints PASS/FAIL with the deltas; exit 0/1.
hl_fam_class_check() {
    awk -v label="$1" -v fam="$2" -v sent="$3" -v before="$4" -v after="$5" '
        function load(s, a,   n, kv, i, p) { n = split(s, kv, " "); for (i = 1; i <= n; i++) { split(kv[i], p, "="); a[p[1]] = p[2] + 0 } }
        BEGIN {
            if (fam != "v4" && fam != "v6") { print "error: family must be v4 or v6"; exit 2 }
            other = (fam == "v4") ? "v6" : "v4"
            load(before, b); load(after, a)
            dd = a["default"] - b["default"]; dm = a[fam] - b[fam]; do_ = a[other] - b[other]
            head = sprintf("class %s %s window: %s_band_delta=%d %s_band_delta=%d default_band_delta=%d", label, fam, fam, dm, other, do_, dd)
            # The counters show how many packets entered a band during the window, not what they were.
            if (do_ != 0) { printf "FAIL %s (packets in the %s band during the %s window)\n", head, other, fam; exit 1 }
            if (dd != 0) { printf "FAIL %s (packets in the default band during the %s window)\n", head, fam; exit 1 }
            if (dm < sent) { printf "FAIL %s (expected at least %d in the %s band)\n", head, sent, fam; exit 1 }
            printf "PASS %s\n", head; exit 0
        }'
}

# hl_fam_settle NS DEV IFB QUIET_S TIMEOUT_S: wait until the band counters on DEV and IFB have not
# changed for QUIET_S seconds, polling every HL_FAM_SETTLE_POLL_S (default 0.5 s). Every change seen
# is printed with its time, so the packets that arrived after setup are on record. Exit 1 (with the
# last counters) if the link is not quiet within TIMEOUT_S. Read-only: it changes nothing, it waits.
hl_fam_settle() {
    local ns=$1 dev=$2 ifb=$3 quiet_s=$4 timeout_s=$5 poll=${HL_FAM_SETTLE_POLL_S:-0.5}
    local need max i quiet=0 prev="" cur
    need=$(awk -v q="$quiet_s" -v p="$poll" 'BEGIN { n = q / p; printf "%d", (n == int(n)) ? n : int(n) + 1 }')
    max=$(awk -v t="$timeout_s" -v p="$poll" 'BEGIN { n = t / p; printf "%d", (n == int(n)) ? n : int(n) + 1 }')
    for ((i = 0; i <= max; i++)); do
        cur="ap $(tc -s -n "$ns" qdisc show dev "$dev" | hl_fam_counts) ifb $(tc -s -n "$ns" qdisc show dev "$ifb" | hl_fam_counts)"
        if [[ $cur == "$prev" ]]; then
            quiet=$((quiet + 1))
            if ((quiet >= need)); then
                echo "settled: band counters unchanged for ${quiet_s} s, t=$(awk -v i="$i" -v p="$poll" 'BEGIN { printf "%.1f", i * p }') s ($cur)"
                return 0
            fi
        else
            echo "settle: t=$(awk -v i="$i" -v p="$poll" 'BEGIN { printf "%.1f", i * p }') s $cur"
            quiet=0
            prev=$cur
        fi
        if ((i < max)); then sleep "$poll"; fi
    done
    echo "error: band counters on $dev/$ifb not quiet for ${quiet_s} s within ${timeout_s} s (last: $cur)" >&2
    return 1
}

# hl_qdisc_kinds: read `tc qdisc show dev DEV` on stdin; print the qdisc kinds, space-separated, in order.
hl_qdisc_kinds() {
    awk '/^qdisc / { printf "%s%s", sep, $2; sep = " " } END { printf "\n" }'
}

# hl_client_qdisc_ok KINDS: a client capture interface may carry only the kernel's work-conserving
# defaults (noqueue, or mq with fq_codel / pfifo_fast children). Anything else (netem, tbf, ...) could
# delay or drop a packet before tcpdump's tap. Exit 0 if allowed, 1 otherwise.
hl_client_qdisc_ok() {
    local k
    [[ -n $1 ]] || return 1
    for k in $1; do
        case $k in
            noqueue|mq|fq_codel|pfifo_fast) ;;
            *) return 1 ;;
        esac
    done
}

# hl_qdisc_drops: read `tc -s qdisc show dev DEV` on stdin; print "drops=N requeues=N overlimits=N backlog_pkts=N"
# summed over every qdisc on the device except an mq root (its counters are the sum of its children).
hl_qdisc_drops() {
    awk '
        /^qdisc / { skip = ($2 == "mq") }
        skip { next }
        /^ *Sent / {
            for (i = 1; i <= NF; i++) {
                if ($i == "(dropped") { v = $(i + 1); sub(/,$/, "", v); d += v }
                if ($i == "overlimits") { v = $(i + 1); o += v }
                if ($i == "requeues") { v = $(i + 1); sub(/\)$/, "", v); r += v }
            }
        }
        /^ *backlog / { for (i = 1; i <= NF; i++) if ($i ~ /^[0-9]+p$/) { v = $i; sub(/p$/, "", v); bl += v } }
        END { printf "drops=%d requeues=%d overlimits=%d backlog_pkts=%d\n", d, r, o, bl }'
}
