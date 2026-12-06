#!/usr/bin/env python3
"""One line per packet of a `tcpdump -i any` (SLL2) capture, with the interface named from the lab's
ifmap, not from the host. Stdlib only; read-only.

    python3 -I src/lab/sll2_table.py CAPTURE.pcap IFMAP [--all]

IFMAP is `ip -n NS -o link show` saved when the capture was taken (wifi_diag_capture.sh writes one
next to each pcap). An SLL2 record stores only the interface number; tcpdump names it from the host it
is read on, so its names are wrong for a lab namespace.

By default ICMP/ICMPv6 echo and the ctl link (198.51.100.0/24) are left out: what remains is the
traffic no lab test sends. Each line gives the time, the interface, the direction (in-host, in-bcast,
in-mcast, in-other, out), the SLL2 protocol field (the skb's protocol when the packet was tapped) and
what the bytes are. An SLL2 protocol of 0x0001 (ETH_P_802_3) means the payload starts with a complete
Ethernet header; tcpdump decodes such a record as raw 802.3/IPX and prints "(invalid)".
"""

from __future__ import annotations

import ipaddress
import re
import struct
import sys

DIRECTION = {0: "in-host", 1: "in-bcast", 2: "in-mcast", 3: "in-other", 4: "out"}
CTL_NET = ipaddress.ip_network("198.51.100.0/24")


def read_pcap(data: bytes):
    """Yield (time_s, record bytes) from a classic pcap file (micro- or nanosecond, either byte order)."""
    magic = struct.unpack_from("<I", data)[0]
    if magic in (0xA1B2C3D4, 0xA1B23C4D):
        end, nano = "<", magic == 0xA1B23C4D
    elif magic in (0xD4C3B2A1, 0x4D3CB2A1):
        end, nano = ">", magic == 0x4D3CB2A1
    else:
        raise ValueError("not a pcap file")
    linktype = struct.unpack_from(end + "I", data, 20)[0]
    if linktype != 276:
        raise ValueError(f"link type {linktype}, not LINUX_SLL2 (276)")
    off = 24
    while off + 16 <= len(data):
        sec, frac, incl, _ = struct.unpack_from(end + "IIII", data, off)
        off += 16
        yield sec + frac / (1e9 if nano else 1e6), data[off:off + incl]
        off += incl


def parse_ifmap(text: str) -> dict[int, str]:
    """`ip -o link show` -> {ifindex: name} (the peer suffix "@ifN" removed)."""
    out = {}
    for line in text.splitlines():
        m = re.match(r"^(\d+):\s+([^:@\s]+)", line)
        if m:
            out[int(m.group(1))] = m.group(2)
    return out


def describe(proto: int, p: bytes) -> tuple[str, bool]:
    """(what the payload is, whether it is lab test or ctl traffic that the default table leaves out)."""
    if proto == 0x0800 and len(p) >= 20:
        src, dst = ipaddress.ip_address(p[12:16]), ipaddress.ip_address(p[16:20])
        ihl = (p[0] & 0x0F) * 4
        if p[9] == 1 and len(p) > ihl and p[ihl] in (0, 8):
            return f"IPv4 {src} > {dst} ICMP echo", True
        return f"IPv4 {src} > {dst} proto {p[9]}", src in CTL_NET or dst in CTL_NET
    if proto == 0x86DD and len(p) >= 40:
        src, dst = ipaddress.ip_address(p[8:24]), ipaddress.ip_address(p[24:40])
        nh, rest = p[6], p[40:]
        if nh == 0 and len(rest) >= 8:          # hop-by-hop options header first (MLD carries one)
            nh, rest = rest[0], rest[(rest[1] + 1) * 8:]
            hbh = "HBH "
        else:
            hbh = ""
        if nh == 58 and rest:
            t = rest[0]
            name = {128: "echo request", 129: "echo reply", 133: "router solicitation", 135: "neighbour solicitation",
                    136: "neighbour advertisement", 143: "MLDv2 report"}.get(t, f"type {t}")
            return f"IPv6 {src} > {dst} {hbh}ICMPv6 {name}", t in (128, 129)
        return f"IPv6 {src} > {dst} {hbh}next header {nh}", False
    if proto == 0x0001 and len(p) >= 14:
        et = struct.unpack_from(">H", p, 12)[0]
        inner, _ = describe(et, p[14:])
        return (f"complete Ethernet frame (SLL2 protocol 0x0001) dst {p[0:6].hex(':')} src {p[6:12].hex(':')} "
                f"ethertype {et:#06x}: {inner}"), False
    if proto == 0x0004 and len(p) >= 3:
        xid = (p[2] & 0xEF) == 0xAF
        return f"802.2 LLC dsap {p[0]:#04x} ssap {p[1]:#04x} ctrl {p[2]:#04x}{' (XID)' if xid else ''}", False
    if proto == 0x0806:
        return "ARP", False
    if proto == 0x888E:
        return "EAPOL", False
    return f"SLL2 protocol {proto:#06x}", False


def table(data: bytes, ifmap: dict[int, str], show_all: bool = False) -> list[str]:
    lines = []
    for ts, rec in read_pcap(data):
        if len(rec) < 20:
            continue
        proto, _, ifindex, _, pkttype, alen = struct.unpack_from(">HHIHBB", rec, 0)
        what, routine = describe(proto, rec[20:])
        if routine and not show_all:
            continue
        lladdr = rec[12:12 + min(alen, 8)].hex(":")
        lines.append(f"{ts:.6f} {ifmap.get(ifindex, f'if{ifindex}'):8} {DIRECTION.get(pkttype, str(pkttype)):8} "
                     f"proto={proto:#06x} lladdr={lladdr} {what}")
    return lines


def main(argv: list[str]) -> int:
    if len(argv) not in (2, 3) or (len(argv) == 3 and argv[2] != "--all"):
        print(__doc__, file=sys.stderr)
        return 2
    with open(argv[0], "rb") as f:
        data = f.read()
    with open(argv[1], encoding="utf-8") as f:
        ifmap = parse_ifmap(f.read())
    for line in table(data, ifmap, show_all=len(argv) == 3):
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
