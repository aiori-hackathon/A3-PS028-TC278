#!/usr/bin/env bash
# Bring the HappyLab lab to its baseline state, then verify it.
#
#   sudo src/lab/setup.sh               # the veth lab (default)
#   sudo src/lab/setup.sh --link wifi   # the wifi-hwsim variant: one dual-stack 802.11 link (wifi.sh)
#   sudo src/lab/setup.sh --link wifi --no-settle   # diagnostics only (wifi_diag_capture.sh): verify at once
#
# Idempotent: it converges to the target state, so running it again (or after a
# half-finished run) completes the lab instead of failing or duplicating anything.
# Touches only the hl-client and hl-server namespaces and /etc/netns/hl-client/.
# Nothing is created in the host namespace: veths are created directly inside the namespaces.
# The wifi variant also loads mac80211_hwsim with radios=0 (its only host-namespace artefact is the
# module's hwsim0 monitor device, left down) and writes its daemon configs in /run/hl-wifi/.
# The two variants are never up together: switching needs a teardown first.
# Undo with src/lab/teardown.sh.
set -euo pipefail

# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
# shellcheck source=wifi.sh
source "$(dirname "${BASH_SOURCE[0]}")/wifi.sh"
need_root

link=veth
settle=1
case "${1:-}:${2:-}" in
    :) ;;
    --link:veth) ;;
    --link:wifi) link=wifi-hwsim ;;
    *) echo "usage: $0 [--link veth|wifi]" >&2; exit 2 ;;
esac
if [[ $link == wifi-hwsim && ${3:-} == --no-settle && $# == 3 ]]; then
    settle=0
elif (($# > 2)); then
    echo "usage: $0 [--link veth|wifi]  (wifi only: --no-settle, for diagnostics)" >&2
    exit 2
fi
if ns_exists "$NS_SERVER" && [[ $(hl_link_type) != "$link" ]]; then
    echo "error: the $(hl_link_type) lab is up; run sudo src/lab/teardown.sh before setting up $link" >&2
    exit 1
fi

if [[ $link == veth ]]; then
    echo "== HappyLab setup: $(date -u +%Y-%m-%dT%H:%M:%SZ) =="
else
    echo "== HappyLab setup ($link): $(date -u +%Y-%m-%dT%H:%M:%SZ) =="
fi

# Load modules now so a missing one fails here, with a clear message, not halfway through.
# numifbs=0 stops the ifb module creating default ifb0/ifb1 devices in the host namespace.
run modprobe sch_netem
run modprobe ifb numifbs=0

# --- namespaces --------------------------------------------------------------
for ns in "$NS_CLIENT" "$NS_SERVER"; do
    if ns_exists "$ns"; then
        echo "exists: namespace $ns"
    else
        run ip netns add "$ns"
    fi
    run ip -n "$ns" link set dev lo up
    # Per-namespace only. No duplicate-address detection or router adverts in the lab:
    # DAD would leave IPv6 addresses "tentative" for about a second after setup.
    run ip netns exec "$ns" sysctl -qw net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0
    run ip netns exec "$ns" sysctl -qw net.ipv6.conf.all.accept_ra=0 net.ipv6.conf.default.accept_ra=0
done

# --- veth pairs (client end in hl-client, server end in hl-server) -----------
make_link() {  # make_link CLIENT_IF SERVER_IF
    if ip -n "$NS_CLIENT" link show dev "$1" >/dev/null 2>&1; then
        echo "exists: veth $1 <-> $2"
    else
        run ip link add "$1" netns "$NS_CLIENT" type veth peer name "$2" netns "$NS_SERVER"
    fi
}

# configure_end NS IF MAC FAMILY ADDR/LEN
configure_end() {
    local ns=$1 dev=$2 mac=$3 family=$4 addr=$5 current
    current=$(ip -n "$ns" -o link show dev "$dev" | awk '{for (i = 1; i < NF; i++) if ($i == "link/ether") print $(i + 1)}')
    if [[ $current != "$mac" ]]; then
        run ip -n "$ns" link set dev "$dev" down
        run ip -n "$ns" link set dev "$dev" address "$mac"
    fi
    if [[ $family == 4 ]]; then
        run ip netns exec "$ns" sysctl -qw "net.ipv6.conf.$dev.disable_ipv6=1"
        run ip -n "$ns" addr replace "$addr" dev "$dev"
    else
        run ip netns exec "$ns" sysctl -qw "net.ipv6.conf.$dev.disable_ipv6=0"
        run ip netns exec "$ns" sysctl -qw "net.ipv6.conf.$dev.accept_dad=0"
        run ip netns exec "$ns" sysctl -qw "net.ipv6.conf.$dev.accept_ra=0"
        run ip -n "$ns" addr replace "$addr" dev "$dev" nodad
    fi
    run ip -n "$ns" link set dev "$dev" up
}

if [[ $link == veth ]]; then
    make_link "$V4_IF_C" "$V4_IF_S"
    make_link "$V6_IF_C" "$V6_IF_S"
fi
make_link "$CTL_IF_C" "$CTL_IF_S"

if [[ $link == veth ]]; then
    configure_end "$NS_CLIENT" "$V4_IF_C"  "$V4_MAC_C"  4 "$V4_ADDR_C/$V4_PREFIX_LEN"
    configure_end "$NS_SERVER" "$V4_IF_S"  "$V4_MAC_S"  4 "$V4_ADDR_S/$V4_PREFIX_LEN"
    configure_end "$NS_CLIENT" "$V6_IF_C"  "$V6_MAC_C"  6 "$V6_ADDR_C/$V6_PREFIX_LEN"
    configure_end "$NS_SERVER" "$V6_IF_S"  "$V6_MAC_S"  6 "$V6_ADDR_S/$V6_PREFIX_LEN"
fi
configure_end "$NS_CLIENT" "$CTL_IF_C" "$CTL_MAC_C" 4 "$CTL_ADDR_C/$CTL_PREFIX_LEN"
configure_end "$NS_SERVER" "$CTL_IF_S" "$CTL_MAC_S" 4 "$CTL_ADDR_S/$CTL_PREFIX_LEN"

if [[ $link == veth ]]; then
# --- static neighbours on the impaired links ----------------------------------
# With permanent entries, a later "netem loss 100%" drops data only: ARP/ND cannot
# fail, so a blackhole stays silent instead of turning into "host unreachable".
run ip -n "$NS_CLIENT" neigh replace "$V4_ADDR_S" lladdr "$V4_MAC_S" dev "$V4_IF_C" nud permanent
run ip -n "$NS_SERVER" neigh replace "$V4_ADDR_C" lladdr "$V4_MAC_C" dev "$V4_IF_S" nud permanent
run ip -n "$NS_CLIENT" neigh replace "$V6_ADDR_S" lladdr "$V6_MAC_S" dev "$V6_IF_C" nud permanent
run ip -n "$NS_SERVER" neigh replace "$V6_ADDR_C" lladdr "$V6_MAC_C" dev "$V6_IF_S" nud permanent

# --- client default routes ---------------------------------------------------
# Chromium decides whether IPv6 is usable by looking up a route to a global
# address, so the client needs an IPv6 default route, not just the on-link /64.
run ip -n "$NS_CLIENT" -4 route replace default via "$V4_ADDR_S" dev "$V4_IF_C"
run ip -n "$NS_CLIENT" -6 route replace default via "$V6_ADDR_S" dev "$V6_IF_C"
fi

# nginx and the DNS server run as the normal user inside hl-server on ports 80 and 53.
run ip netns exec "$NS_SERVER" sysctl -qw net.ipv4.ip_unprivileged_port_start=0

if [[ $link == veth ]]; then
# --- impairment plumbing (server side only; ctl is never impaired) -----------
# The client interfaces are the capture point and must carry no qdisc: an egress
# qdisc acts before tcpdump sees a packet, so it would hide dropped SYNs and
# timestamp delayed ones late. Remove any left over from an older setup.
for dev in "$V4_IF_C" "$V6_IF_C" "$CTL_IF_C"; do
    if [[ $(tc -n "$NS_CLIENT" qdisc show dev "$dev") == *netem* ]]; then
        run tc -n "$NS_CLIENT" qdisc del dev "$dev" root
    fi
done

# One ifb device per impaired link, inside hl-server, for the client->server direction.
for ifb in "$V4_IFB" "$V6_IFB"; do
    if ip -n "$NS_SERVER" link show dev "$ifb" >/dev/null 2>&1; then
        echo "exists: ifb $ifb"
    else
        run ip -n "$NS_SERVER" link add "$ifb" type ifb
    fi
    run ip -n "$NS_SERVER" link set dev "$ifb" up
done

# Redirect everything arriving on the server end to its ifb (rebuilt each time, so it converges).
for pair in "$V4_IF_S:$V4_IFB" "$V6_IF_S:$V6_IFB"; do
    dev=${pair%%:*} ifb=${pair#*:}
    if [[ $(tc -n "$NS_SERVER" qdisc show dev "$dev" ingress) == *ingress* ]]; then
        run tc -n "$NS_SERVER" qdisc del dev "$dev" ingress
    fi
    run tc -n "$NS_SERVER" qdisc add dev "$dev" handle ffff: ingress
    run tc -n "$NS_SERVER" filter add dev "$dev" parent ffff: protocol all prio 1 \
        matchall action mirred egress redirect dev "$ifb"
done

# Baseline: same delay in both directions on v4 and v6, no loss.
hl_set_link v4 "$BASELINE_DELAY_MS" 0
hl_set_link v6 "$BASELINE_DELAY_MS" 0
else
# --- the wifi-hwsim link: radios, daemons, addresses, neighbours, routes, per-family netem
# (wifi.sh). The client interface keeps the kernel's default qdisc and is never shaped.
hl_wifi_setup
fi

# --- lab-only resolver and address-selection policy for hl-client -------------
run install -d -m 0755 "$NETNS_ETC"
hl_resolv_conf | write_file "$NETNS_ETC/resolv.conf"
hl_gai_conf | write_file "$NETNS_ETC/gai.conf"

# wifi: wait until nothing has entered the per-family bands for WIFI_SETTLE_QUIET_S (packets that the
# new link and its daemons send just after association would otherwise land in the first verify's
# classification windows). Every change is printed. The per-run band deltas stay strict.
if [[ $link == wifi-hwsim ]]; then
    if ((settle)); then
        echo "== settling: waiting for ${WIFI_SETTLE_QUIET_S} s without a packet in any band (at most ${WIFI_SETTLE_TIMEOUT_S} s) =="
        hl_fam_settle "$NS_SERVER" "$WIFI_IF_S" "$WIFI_IFB" "$WIFI_SETTLE_QUIET_S" "$WIFI_SETTLE_TIMEOUT_S"
    else
        echo "== no settle step (--no-settle, diagnostics) =="
    fi
fi

echo "== setup done; verifying =="
exec "$HL_LAB_DIR/verify.sh" up "$BASELINE_RTT_MS" "$BASELINE_RTT_MS"
