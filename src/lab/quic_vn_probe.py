#!/usr/bin/env python3
"""UDP 443 round-trip probe for the QUIC lab: Version Negotiation instead of ICMP echo.

    ip netns exec hl-client /usr/bin/python3 -I src/lab/quic_vn_probe.py -4 192.0.2.2 -c 10 -i 0.2 -W 2

Sends COUNT datagrams to DST:443, each a 1200-byte QUIC long-header packet with a reserved version
(0x?a?a?a?a, RFC 9000 section 15) and a fresh 8-byte Destination Connection ID. A QUIC server answers a
version it does not support with a Version Negotiation packet (RFC 9000 section 6) echoing the
connection IDs, so each reply is matched to its probe. Nothing else is sent: no handshake starts and
no connection state is created on the server.

Output imitates ping's, so verify.sh reads it with the same hl_rtt_stats and hl_rtt_check as the ICMP
RTT lines:
    1208 bytes from 192.0.2.2: vn_seq=1 time=20.4 ms
    10 packets transmitted, 10 received, 0% packet loss
An ICMP error (port unreachable: no listener) shows up as ECONNREFUSED on the connected socket and is
counted like ping's "+N errors". Standard library only; run with python3 -I (no ROS paths, no site).
"""

from __future__ import annotations

import argparse
import os
import select
import socket
import sys
import time

PORT = 443
SIZE = 1200
RESERVED_VERSION = 0x1A2A3A4A   # matches 0x?a?a?a?a: never a real version, always negotiated


def probe_packet(dcid: bytes, scid: bytes, size: int = SIZE) -> bytes:
    """A long-header packet (Initial type bits) with the reserved version, padded to size bytes."""
    head = bytes([0xC0]) + RESERVED_VERSION.to_bytes(4, "big") + bytes([len(dcid)]) + dcid + bytes([len(scid)]) + scid
    return head + bytes(size - len(head))


def is_vn_reply(data: bytes, dcid: bytes, scid: bytes) -> bool:
    """A Version Negotiation packet (version 0) whose DCID is our SCID and whose SCID is our DCID."""
    if len(data) < 7 or not data[0] & 0x80 or data[1:5] != b"\x00\x00\x00\x00":
        return False
    i = 5
    dl = data[i]
    rd = data[i + 1:i + 1 + dl]
    i += 1 + dl
    if i >= len(data):
        return False
    sl = data[i]
    rs = data[i + 1:i + 1 + sl]
    return rd == scid and rs == dcid


def run(family: int, dst: str, count: int, interval: float, wait: float, out=sys.stdout, port: int = PORT) -> int:
    af = socket.AF_INET6 if family == 6 else socket.AF_INET
    sock = socket.socket(af, socket.SOCK_DGRAM)
    sock.connect((dst, port))
    sent = received = errors = 0
    print(f"QUIC-VN {dst}:{port} {SIZE} bytes, version 0x{RESERVED_VERSION:08x}", file=out)
    for seq in range(1, count + 1):
        dcid, scid = os.urandom(8), os.urandom(8)
        t0 = time.monotonic()
        try:
            sock.send(probe_packet(dcid, scid))
            sent += 1
        except ConnectionRefusedError:
            errors += 1
            sent += 1
            print(f"From {dst} vn_seq={seq} Destination Port Unreachable", file=out)
            time.sleep(interval)
            continue
        deadline = t0 + wait
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                break
            ready, _, _ = select.select([sock], [], [], left)
            if not ready:
                break
            try:
                data = sock.recv(65535)
            except ConnectionRefusedError:
                errors += 1
                print(f"From {dst} vn_seq={seq} Destination Port Unreachable", file=out)
                break
            if is_vn_reply(data, dcid, scid):
                ms = (time.monotonic() - t0) * 1000
                received += 1
                print(f"{len(data)} bytes from {dst}: vn_seq={seq} time={ms:.3f} ms", file=out)
                break
        rest = interval - (time.monotonic() - t0)
        if rest > 0 and seq < count:
            time.sleep(rest)
    sock.close()
    loss = 100 * (sent - received) / sent if sent else 100
    err = f", +{errors} errors" if errors else ""
    print(f"{sent} packets transmitted, {received} received{err}, {loss:g}% packet loss", file=out)
    return 0 if received else 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    fam = ap.add_mutually_exclusive_group(required=True)
    fam.add_argument("-4", dest="family", action="store_const", const=4)
    fam.add_argument("-6", dest="family", action="store_const", const=6)
    ap.add_argument("dst")
    ap.add_argument("-c", dest="count", type=int, default=10)
    ap.add_argument("-i", dest="interval", type=float, default=0.2)
    ap.add_argument("-W", dest="wait", type=float, default=2.0)
    ap.add_argument("--port", type=int, default=PORT, help=argparse.SUPPRESS)   # tests only
    a = ap.parse_args(argv)
    if a.count < 1 or a.interval < 0 or a.wait <= 0:
        ap.error("need -c >= 1, -i >= 0, -W > 0")
    return run(a.family, a.dst, a.count, a.interval, a.wait, port=a.port)


if __name__ == "__main__":
    sys.exit(main())
