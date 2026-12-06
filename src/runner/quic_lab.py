"""The QUIC lab server (Caddy, installed by src/lab/quic_server.sh) as the runner uses it.

Paths, a read-only check that the install is complete, the rendered Caddy config, the server command
line, and the record's quic.server block. Nothing here downloads or installs anything: that is
src/lab/quic_server.sh's job, run by the user (no sudo).

What the record says about the server is either configuration (what the runner told Caddy) or an
interpretation from Caddy's source, labelled as such. Packet-level facts (Retry, 0-RTT, PSK in the
hellos) come from the pcap, in quic_metrics.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

from runner import tls_lab

REPO = Path(__file__).resolve().parents[2]
QUIC_DIR = REPO / "data" / "generated" / "quic"
CADDY_VERSION = "2.11.9"
QUIC_GO_VERSION = "v0.63.0"
CADDY_ARCHIVE_SHA512 = ("0e85544340290a16ce4bfb76fe7d65e9de1bf3a6e67f5ccfff30b30d27ea4c73e078077b7bf3e58ae60b6b12e443"
                        "27705287059c775bca5782e8ee85ea7edd75")
CADDY_DIR = QUIC_DIR / f"caddy-{CADDY_VERSION}"
CADDY_BIN = CADDY_DIR / "caddy"
BUILD_INFO = CADDY_DIR / "build-info.txt"
STATE_DIR = QUIC_DIR / "state"
TEMPLATE = REPO / "src" / "config" / "caddy_quic.json"
QUIC_PORT = 443
PLACEHOLDERS = ("@TLS_DIR@", "@STATE_DIR@", "@LOG_DIR@")

# quic-go's UDP GSO would hand tcpdump datagrams larger than the MTU; off, so each datagram is captured as sent.
SERVER_ENV = {"QUIC_GO_DISABLE_GSO": "true"}

FRAMING = "with QUIC forced by --origin-to-force-quic-on (a test flag)"
LIMITATION = ("QUIC was forced for www.hl.test:443 with Chromium's --origin-to-force-quic-on, a test flag, and the "
              "lab server offers HTTP/3 only (no TCP listener). These runs say nothing about normal browsing, where "
              "Chromium learns HTTP/3 from Alt-Svc or an HTTPS DNS record and TCP remains available.")

SERVER_SETTINGS = {
    "protocols": "h3 only (no TCP listener on 443 or 80)",
    "tls": "TLS 1.3 only; key exchange x25519 only; lab leaf certificate from src/lab/tls.sh",
    "session_tickets": "disabled (apps.tls.session_tickets.disabled), so no NewSessionTicket and no resumption",
    "zero_rtt": "refused (allow_0rtt false)",
    "admin_api": "disabled; config not persisted",
    "gso": "disabled (QUIC_GO_DISABLE_GSO=true)",
}
RETRY_STATEMENT = (
    "Interpretation (source reading, Caddy v2.11.9 listeners.go:474-480): the server asks for address validation "
    "(a Retry packet) only when more than 1000 handshakes per second (burst 1000) arrive; a run makes a handful. "
    "Packet-level evidence: quic.retry_packets counts Retry packets in this run's capture.")


def missing(quic_dir: Path = QUIC_DIR) -> list[str]:
    """What is missing for a QUIC session ([] = complete). Run src/lab/quic_server.sh verify for the full check."""
    need = [quic_dir / f"caddy-{CADDY_VERSION}" / "caddy", quic_dir / f"caddy-{CADDY_VERSION}" / "build-info.txt"]
    return [str(p.relative_to(REPO) if p.is_relative_to(REPO) else p) for p in need if not p.is_file()]


def render_caddy_config(prefix: Path, tls_dir: Path = tls_lab.TLS_DIR, state_dir: Path = STATE_DIR,
                        template: Path = TEMPLATE) -> tuple[Path, str]:
    """Write <prefix>/caddy_quic.json from the template (logs to <prefix>/logs); return (path, SHA-256)."""
    text = template.read_text(encoding="utf-8")
    absent = [p for p in PLACEHOLDERS if p not in text]
    if absent:
        raise ValueError(f"{template}: placeholders missing: {', '.join(absent)}")
    (prefix / "logs").mkdir(parents=True, exist_ok=True)
    out = (text.replace("@TLS_DIR@", str(tls_dir)).replace("@STATE_DIR@", str(state_dir))
           .replace("@LOG_DIR@", str(prefix / "logs")))
    path = prefix / "caddy_quic.json"
    path.write_text(out, encoding="utf-8")
    return path, hashlib.sha256(out.encode("utf-8")).hexdigest()


def server_argv(config: Path, state_dir: Path = STATE_DIR, caddy: Path = CADDY_BIN,
                qlog_dir: Path | None = None) -> list[str]:
    """Caddy's command line, behind `env` so the variables reach it through runuser. qlog_dir (pilot only)
    turns on quic-go's qlog output (QLOGDIR), which Caddy enables through its connection tracer."""
    env = {"HOME": str(state_dir), "XDG_DATA_HOME": str(state_dir / "data"),
           "XDG_CONFIG_HOME": str(state_dir / "config"), **SERVER_ENV}
    if qlog_dir is not None:
        env["QLOGDIR"] = str(qlog_dir)
    return ["env", *(f"{k}={v}" for k, v in env.items()), str(caddy), "run", "--config", str(config)]


def parse_build_info(text: str) -> dict:
    """`caddy build-info` (Go's debug.BuildInfo) -> {"go": "go1.26.0", "caddy": "v2.11.9", "quic_go": "v0.63.0"}."""
    out = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "go":
            out["go"] = parts[1]
        elif len(parts) >= 3 and parts[0] in ("mod", "dep"):
            if parts[1] == "github.com/caddyserver/caddy/v2":
                out["caddy"] = parts[2]
            elif parts[1] == "github.com/quic-go/quic-go":
                out["quic_go"] = parts[2]
    return out


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def server_block(config_sha256: str, build_info: str | None = None, caddy: Path = CADDY_BIN) -> dict:
    """The record's quic.server: what ran, how it was configured, and the Retry statement."""
    info = parse_build_info(build_info if build_info is not None else BUILD_INFO.read_text(encoding="utf-8"))
    return {
        "software": f"Caddy v{CADDY_VERSION} (official release binary, archive SHA-512 pinned in src/lab/quic_server.sh)",
        "binary_sha256": file_sha256(caddy) if caddy.is_file() else None,
        "build_info": info,
        "config": "src/config/caddy_quic.json (rendered per session)",
        "config_sha256": config_sha256,
        "settings": dict(SERVER_SETTINGS),
        "environment": dict(SERVER_ENV),
        "retry": RETRY_STATEMENT,
        "certificate": {"ca_sha256": tls_lab.cert_sha256(tls_lab.CA_PEM),
                        "server_cert_sha256": tls_lab.cert_sha256(tls_lab.SERVER_PEM)},
    }


_SS_UDP = re.compile(r"^\S+\s+\S+\s+\S+\s+(\S+)\s")


def udp_listening(ss_output: str, addrs: tuple[str, ...], port: int = QUIC_PORT) -> bool:
    """True if `ss -Hlun` output shows a UDP socket bound to every addr:port (IPv6 in brackets)."""
    bound = set()
    for line in ss_output.splitlines():
        m = _SS_UDP.match(line.strip())
        if m:
            bound.add(m.group(1))
    want = {f"[{a}]:{port}" if ":" in a else f"{a}:{port}" for a in addrs}
    return want <= bound
