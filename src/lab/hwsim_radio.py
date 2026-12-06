#!/usr/bin/env python3
"""Create, delete and list mac80211_hwsim radios by name, over generic netlink (stdlib only).

    ip netns exec hl-server python3 -I src/lab/hwsim_radio.py new hl-phyap
    ip netns exec hl-client python3 -I src/lab/hwsim_radio.py del hl-physta
    ip netns exec hl-server python3 -I src/lab/hwsim_radio.py list

Run by setup.sh and teardown.sh (as root, inside a lab namespace, with `env -i`). Why netlink and not
`modprobe mac80211_hwsim radios=2`: module radios are created in the host namespace, where NetworkManager
would see them (and hwsim's source hands such radios back to the host namespace when the namespace
they were moved to is deleted; not tested here). A radio created over netlink belongs to the namespace of the socket that asked for it (and
to that namespace's hwsim netgroup: only radios in one netgroup hear each other). Both lab radios are
therefore created inside hl-server; setup.sh then moves the STA radio to hl-client, and it keeps its
netgroup. Radios are created with HWSIM_ATTR_NO_VIF (no default interface); setup.sh adds the named
interfaces itself. A radio is only ever addressed by its name, never by an index, so nothing here can
reach the host's own Wi-Fi radio.

Delete and list act on the radios of the caller's namespace only (that is how hwsim scopes them).
teardown.sh deletes the lab radios by name before deleting the namespaces; it does not rely on what
hwsim does with a radio whose namespace is deleted (checked once by src/lab/hwsim_netns_check.sh).
The message encoding and decoding are pure functions, tested in src/tests/test_hwsim_radio.py.
"""

from __future__ import annotations

import os
import socket
import struct
import sys

NETLINK_GENERIC = 16
GENL_ID_CTRL = 0x10
CTRL_CMD_GETFAMILY = 3
CTRL_ATTR_FAMILY_ID = 1
CTRL_ATTR_FAMILY_NAME = 2

NLM_F_REQUEST = 0x1
NLM_F_ACK = 0x4
NLM_F_DUMP = 0x300
NLMSG_ERROR = 2
NLMSG_DONE = 3

HWSIM_FAMILY = "MAC80211_HWSIM"
HWSIM_GENL_VERSION = 1
HWSIM_CMD_NEW_RADIO = 4
HWSIM_CMD_DEL_RADIO = 5
HWSIM_CMD_GET_RADIO = 6
HWSIM_ATTR_RADIO_ID = 10
HWSIM_ATTR_RADIO_NAME = 17
HWSIM_ATTR_NO_VIF = 18

NAME_PREFIX = "hl-"      # the only radios this tool creates or deletes
MAX_NAME = 31


class NetlinkError(Exception):
    def __init__(self, errno_: int, what: str):
        super().__init__(f"{what}: {os.strerror(errno_)} (errno {errno_})")
        self.errno = errno_


# --- pure encoding / decoding -----------------------------------------------------------------

def nla(attr_type: int, payload: bytes = b"") -> bytes:
    """One netlink attribute, padded to 4 bytes."""
    length = 4 + len(payload)
    return struct.pack("=HH", length, attr_type) + payload + b"\0" * ((4 - length % 4) % 4)


def nla_str(attr_type: int, text: str) -> bytes:
    return nla(attr_type, text.encode() + b"\0")


def genl_msg(family: int, cmd: int, version: int, attrs: bytes, flags: int, seq: int) -> bytes:
    """nlmsghdr + genlmsghdr + attributes."""
    body = struct.pack("=BBH", cmd, version, 0) + attrs
    return struct.pack("=IHHII", 16 + len(body), family, flags, seq, 0) + body


def parse_attrs(data: bytes) -> dict[int, bytes]:
    out, i = {}, 0
    while i + 4 <= len(data):
        length, attr_type = struct.unpack_from("=HH", data, i)
        if length < 4:
            break
        out[attr_type & 0x3FFF] = data[i + 4:i + length]
        i += (length + 3) & ~3
    return out


def parse_messages(buf: bytes) -> list[tuple[int, int, bytes]]:
    """Split a netlink datagram into (type, seq, payload after nlmsghdr)."""
    out, i = [], 0
    while i + 16 <= len(buf):
        length, msg_type, _flags, seq, _pid = struct.unpack_from("=IHHII", buf, i)
        if length < 16:
            break
        out.append((msg_type, seq, buf[i + 16:i + length]))
        i += (length + 3) & ~3
    return out


def error_code(payload: bytes) -> int:
    """NLMSG_ERROR payload: a signed int (0 = ACK; hwsim's NEW_RADIO acks with the new radio's id, >= 0)."""
    return struct.unpack_from("=i", payload, 0)[0]


def radio_from_attrs(attrs: dict[int, bytes]) -> dict:
    name = attrs.get(HWSIM_ATTR_RADIO_NAME, b"").split(b"\0", 1)[0].decode(errors="replace")
    rid = struct.unpack("=I", attrs[HWSIM_ATTR_RADIO_ID][:4])[0] if HWSIM_ATTR_RADIO_ID in attrs else None
    return {"id": rid, "name": name}


def check_name(name: str) -> str:
    if not (name.startswith(NAME_PREFIX) and 0 < len(name) <= MAX_NAME and name.isascii()
            and all(c.isalnum() or c in "-_" for c in name)):
        raise ValueError(f"radio name must start with {NAME_PREFIX!r}, be at most {MAX_NAME} characters "
                         f"of [A-Za-z0-9_-]; got {name!r}")
    return name


# --- socket I/O -------------------------------------------------------------------------------

class Genl:
    def __init__(self):
        self.sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_GENERIC)
        self.sock.bind((0, 0))
        self.seq = 0

    def request(self, family: int, cmd: int, version: int, attrs: bytes, dump: bool = False, what: str = ""):
        """Send one request; return (ack code, [attribute dicts of every reply message])."""
        self.seq += 1
        flags = NLM_F_REQUEST | NLM_F_ACK | (NLM_F_DUMP if dump else 0)
        self.sock.send(genl_msg(family, cmd, version, attrs, flags, self.seq))
        replies = []
        while True:
            for msg_type, seq, payload in parse_messages(self.sock.recv(65536)):
                if seq != self.seq:
                    continue
                if msg_type == NLMSG_ERROR:
                    code = error_code(payload)
                    if code < 0:
                        raise NetlinkError(-code, what or f"genl cmd {cmd}")
                    return code, replies
                if msg_type == NLMSG_DONE:   # end of a dump (a dump ends here, with no separate ACK)
                    code = error_code(payload) if len(payload) >= 4 else 0
                    if code < 0:
                        raise NetlinkError(-code, what or f"genl cmd {cmd}")
                    return 0, replies
                replies.append(parse_attrs(payload[4:]))  # skip genlmsghdr

    def family_id(self, name: str) -> int:
        try:
            _, replies = self.request(GENL_ID_CTRL, CTRL_CMD_GETFAMILY, 1, nla_str(CTRL_ATTR_FAMILY_NAME, name),
                                      what=f"look up generic netlink family {name}")
        except NetlinkError as exc:
            if exc.errno == 2:
                raise SystemExit(f"error: {name} not available: load it first with "
                                 "`sudo modprobe mac80211_hwsim radios=0`") from exc
            raise
        for attrs in replies:
            if CTRL_ATTR_FAMILY_ID in attrs:
                return struct.unpack("=H", attrs[CTRL_ATTR_FAMILY_ID][:2])[0]
        raise SystemExit(f"error: no family id for {name}")


def list_radios(g: Genl, fam: int) -> list[dict]:
    _, replies = g.request(fam, HWSIM_CMD_GET_RADIO, HWSIM_GENL_VERSION, b"", dump=True, what="list radios")
    return [radio_from_attrs(a) for a in replies]


def main(argv: list[str]) -> int:
    if len(argv) < 1 or argv[0] not in ("new", "del", "list") or (argv[0] != "list" and len(argv) != 2):
        print(__doc__.strip().splitlines()[0], file=sys.stderr)
        print("usage: hwsim_radio.py new NAME | del NAME | list", file=sys.stderr)
        return 2
    cmd = argv[0]
    try:
        name = check_name(argv[1]) if cmd != "list" else None
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    g = Genl()
    fam = g.family_id(HWSIM_FAMILY)
    radios = list_radios(g, fam)
    if cmd == "list":
        for r in radios:
            print(f"radio id={r['id']} name={r['name']}")
        return 0
    present = [r for r in radios if r["name"] == name]
    if cmd == "new":
        if present:
            print(f"exists: hwsim radio {name} (id {present[0]['id']})")
            return 0
        attrs = nla_str(HWSIM_ATTR_RADIO_NAME, name) + nla(HWSIM_ATTR_NO_VIF)
        rid, _ = g.request(fam, HWSIM_CMD_NEW_RADIO, HWSIM_GENL_VERSION, attrs, what=f"create radio {name}")
        print(f"created: hwsim radio {name} (id {rid})")
        return 0
    if not present:
        print(f"absent: hwsim radio {name} (in this namespace)")
        return 0
    g.request(fam, HWSIM_CMD_DEL_RADIO, HWSIM_GENL_VERSION, nla_str(HWSIM_ATTR_RADIO_NAME, name),
              what=f"delete radio {name}")
    print(f"deleted: hwsim radio {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
