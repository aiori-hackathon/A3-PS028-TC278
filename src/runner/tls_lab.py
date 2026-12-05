"""The lab's TLS material (made by src/lab/tls.sh) as the runner uses it for HTTPS sessions.

Paths, a read-only check that the material is complete, certificate fingerprints for the run
record, and the rendered nginx HTTPS config. Nothing here generates keys or changes trust: that is
src/lab/tls.sh's job, run by the user (no sudo).
"""

from __future__ import annotations

import hashlib
import ssl
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
TLS_DIR = REPO / "data" / "generated" / "tls"
CA_PEM = TLS_DIR / "ca.pem"
SERVER_PEM = TLS_DIR / "server.pem"
SERVER_KEY = TLS_DIR / "server.key"
# Chromium on Linux reads trusted roots from the NSS database under $HOME/.pki/nssdb. The runner
# sets HOME to this directory for the browser process only (client_chromium.py --trust-home).
CHROMIUM_HOME = TLS_DIR / "chromium-home"
NSSDB = CHROMIUM_HOME / ".pki" / "nssdb"
NGINX_HTTPS_TEMPLATE = REPO / "src" / "config" / "nginx_https.conf"
TLS_PORT = 443

CURL_TRUST = "lab CA only, passed with --cacert data/generated/tls/ca.pem (made by src/lab/tls.sh)"
CHROMIUM_TRUST = ("lab CA in the NSS database data/generated/tls/chromium-home/.pki/nssdb, trusted for TLS "
                  "servers (C,,); HOME points there for the browser process only. No certificate-error "
                  "override (no --ignore-certificate-errors, no ignoreHTTPSErrors)")


def missing(tls_dir: Path = TLS_DIR) -> list[str]:
    """What is missing for an HTTPS session ([] = complete). Run src/lab/tls.sh verify for the full check."""
    need = [tls_dir / "ca.pem", tls_dir / "server.pem", tls_dir / "server.key",
            tls_dir / "chromium-home" / ".pki" / "nssdb" / "cert9.db"]
    return [str(p.relative_to(REPO) if p.is_relative_to(REPO) else p) for p in need if not p.is_file()]


def cert_sha256(pem: Path) -> str:
    """SHA-256 of the DER certificate (what `openssl x509 -fingerprint -sha256` prints, lower-case, no colons)."""
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem.read_text(encoding="ascii"))).hexdigest()


def render_nginx_conf(prefix: Path, tls_dir: Path = TLS_DIR, template: Path = NGINX_HTTPS_TEMPLATE) -> tuple[Path, str]:
    """Write <prefix>/nginx_https.conf from the template; return (path, SHA-256 of what was written)."""
    text = template.read_text(encoding="utf-8")
    if "@TLS_DIR@" not in text:
        raise ValueError(f"{template}: no @TLS_DIR@ placeholder")
    out = text.replace("@TLS_DIR@", str(tls_dir))
    path = prefix / "nginx_https.conf"
    path.write_text(out, encoding="utf-8")
    return path, hashlib.sha256(out.encode("utf-8")).hexdigest()


def trust_block(client_name: str, tls_dir: Path = TLS_DIR) -> dict:
    """The record's tls.trust: which CA and leaf the run used, and how the client trusted the CA."""
    return {"ca_sha256": cert_sha256(tls_dir / "ca.pem"), "server_cert_sha256": cert_sha256(tls_dir / "server.pem"),
            "client_trust": CHROMIUM_TRUST if client_name == "chromium" else CURL_TRUST}
