"""Where a packet spends its time on the wifi-real link, from simultaneous captures on three interfaces.

hl-rsta (client radio), hl-rap (AP radio) and hl-ifbr (the ifb that holds the client-to-server netem) are captured
on one host, so their timestamps share one kernel clock. Packet-level facts only. For one echo or handshake:

    client -> server   hl-rsta (request out) -> hl-rap (request in) -> hl-ifbr (request out, netem done)
    server -> client   hl-ifbr (request out) -> hl-rap (reply out, netem done) -> hl-rsta (reply in)

    uplink, downlink   the two radio legs                         radio = uplink + downlink
    netem_up           hl-rap (in) to hl-ifbr (out)
    netem_down         hl-ifbr (request out) to hl-rap (reply out); includes the server's own reply time
    server_side        hl-rap (request in) to hl-rap (reply out) = netem_up + netem_down

Used by runner/wifi_real_v2.py (the check around each run) and analysis/wifi_real_v2.py. Design and rules:
docs/findings/wifi_real_v2.md.
"""

from __future__ import annotations

import statistics
import struct
from dataclasses import dataclass
from pathlib import Path

STA, AP, IFB = "hl-rsta", "hl-rap", "hl-ifbr"
IFACES = (STA, AP, IFB)
_MAGIC = {b"\xd4\xc3\xb2\xa1": ("<", 1000), b"\x4d\x3c\xb2\xa1": ("<", 1),
          b"\xa1\xb2\xc3\xd4": (">", 1000), b"\xa1\xb2\x3c\x4d": (">", 1)}
_ECHO = {("v4", 8): "request", ("v4", 0): "reply", ("v6", 128): "request", ("v6", 129): "reply"}
HTTP_PORT = 80
SYN, ACK = 0x02, 0x10


@dataclass(frozen=True)
class Event:
    ts_ns: int
    family: str          # v4 or v6
    proto: str           # echo or tcp
    kind: str            # echo: request, reply; tcp: syn, synack
    key: tuple           # echo: (id, seq); tcp: (client port,)


def read_events(path: str | Path) -> list[Event]:
    """Echo packets and handshake segments of one Ethernet capture, in file order.

    A record cut off at the end of the file is ignored: the capture may still be running (tcpdump -U)."""
    data = Path(path).read_bytes()
    if len(data) < 24:
        return []
    if data[:4] not in _MAGIC:
        raise ValueError(f"{path}: not a classic pcap file")
    endian, unit = _MAGIC[data[:4]]
    if struct.unpack(endian + "I", data[20:24])[0] & 0x0FFFFFFF != 1:
        raise ValueError(f"{path}: not an Ethernet capture (tcpdump -i DEVICE)")
    out, off = [], 24
    while off + 16 <= len(data):
        sec, frac, incl, _ = struct.unpack(endian + "IIII", data[off:off + 16])
        frame = data[off + 16:off + 16 + incl]
        if len(frame) < incl:
            break
        off += 16 + incl
        ev = _event(sec * 1_000_000_000 + frac * unit, frame)
        if ev is not None:
            out.append(ev)
    return out


def _event(ts_ns: int, frame: bytes) -> Event | None:
    ethertype, ip = frame[12:14], frame[14:]
    if ethertype == b"\x08\x00" and len(ip) >= 20:
        family, proto, l4 = "v4", ip[9], ip[(ip[0] & 0x0F) * 4:]
    elif ethertype == b"\x86\xdd" and len(ip) >= 40:
        family, proto, l4 = "v6", ip[6], ip[40:]
    else:
        return None
    if proto == (1 if family == "v4" else 58) and len(l4) >= 8:
        kind = _ECHO.get((family, l4[0]))
        return Event(ts_ns, family, "echo", kind, struct.unpack(">HH", l4[4:8])) if kind else None
    if proto == 6 and len(l4) >= 14 and l4[13] & SYN:
        sport, dport = struct.unpack(">HH", l4[:4])
        if dport == HTTP_PORT and not l4[13] & ACK:
            return Event(ts_ns, family, "tcp", "syn", (sport,))
        if sport == HTTP_PORT and l4[13] & ACK:
            return Event(ts_ns, family, "tcp", "synack", (dport,))
    return None


def _first(events: list[Event], proto: str, kind: str, family: str, window: tuple[int, int]) -> dict[tuple, int]:
    out: dict[tuple, int] = {}
    for e in events:
        if e.proto == proto and e.kind == kind and e.family == family and window[0] <= e.ts_ns <= window[1]:
            out.setdefault(e.key, e.ts_ns)
    return out


def _legs(sta_out, ap_in, ifb, ap_out, sta_in) -> dict[str, float | None]:
    def ms(a, b):
        return None if a is None or b is None else round((b - a) / 1e6, 3)
    up, down = ms(sta_out, ap_in), ms(ap_out, sta_in)
    return {"uplink_ms": up, "netem_up_ms": ms(ap_in, ifb), "netem_down_ms": ms(ifb, ap_out), "downlink_ms": down,
            "server_side_ms": ms(ap_in, ap_out), "radio_ms": None if up is None or down is None else round(up + down, 3),
            "total_ms": ms(sta_out, sta_in)}


def echo_legs(events: dict[str, list[Event]], family: str, window: tuple[int, int]) -> list[dict]:
    """One dict per echo request seen leaving hl-rsta in the window, in order; a missing leg is None."""
    req = {i: _first(events[i], "echo", "request", family, window) for i in IFACES}
    rep = {i: _first(events[i], "echo", "reply", family, window) for i in (AP, STA)}
    return [_legs(t, req[AP].get(k), req[IFB].get(k), rep[AP].get(k), rep[STA].get(k))
            for k, t in sorted(req[STA].items(), key=lambda kv: kv[1])]


def handshake_legs(events: dict[str, list[Event]], window: tuple[int, int]) -> list[dict]:
    """One dict per connection attempt (client port) whose first SYN leaves hl-rsta in the window: each leg of its
    first SYN and first SYN-ACK. With a retransmitted SYN the legs still use the first one seen at each point."""
    out = []
    for family in ("v4", "v6"):
        syn = {i: _first(events[i], "tcp", "syn", family, window) for i in IFACES}
        sa = {i: _first(events[i], "tcp", "synack", family, window) for i in (AP, STA)}
        for (port,), t in syn[STA].items():
            k = (port,)
            out.append({"family": family, "src_port": port, "first_syn_ns": t,
                        **_legs(t, syn[AP].get(k), syn[IFB].get(k), sa[AP].get(k), sa[STA].get(k))})
    return sorted(out, key=lambda a: a["first_syn_ns"])


def median(values) -> float | None:
    v = [x for x in values if x is not None]
    return round(statistics.median(v), 3) if v else None
