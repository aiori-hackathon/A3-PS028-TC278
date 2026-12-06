#!/usr/bin/env bash
# The QUIC (HTTP/3) lab server: a pinned Caddy release binary. Run as the normal user, never with sudo:
#
#   src/lab/quic_server.sh install    # download, check SHA-512, extract the binary only, then verify
#   src/lab/quic_server.sh verify     # check binary, version, quic-go version and a rendered config; exit 1 on FAIL
#   src/lab/quic_server.sh teardown   # remove data/generated/quic/, then check that nothing is left
#
# Everything lives in data/generated/quic/ (gitignored); nothing is installed system-wide.
#   download/caddy_2.11.9_linux_amd64.tar.gz   the release archive as published on GitHub
#   caddy-2.11.9/caddy                         the binary (only this member is extracted)
#   caddy-2.11.9/build-info.txt                `caddy build-info` output, for the run record
#   state/                                     XDG data and config directories for the server (runner-owned)
# The SHA-512 below is from the release's caddy_2.11.9_checksums.txt; install refuses any other archive.
# The server itself is started by the orchestrator inside hl-server (orchestrate.py --scheme quic).
# install needs network access to github.com once; verify and teardown work offline.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
QUIC_DIR="${HL_QUIC_DIR:-$REPO/data/generated/quic}"
VERSION=2.11.9
QUIC_GO=v0.63.0
ARCHIVE="caddy_${VERSION}_linux_amd64.tar.gz"
URL="https://github.com/caddyserver/caddy/releases/download/v${VERSION}/${ARCHIVE}"
SHA512=0e85544340290a16ce4bfb76fe7d65e9de1bf3a6e67f5ccfff30b30d27ea4c73e078077b7bf3e58ae60b6b12e44327705287059c775bca5782e8ee85ea7edd75
BIN_DIR="$QUIC_DIR/caddy-$VERSION"
BIN="$BIN_DIR/caddy"

if [[ $EUID -eq 0 ]]; then
    echo "error: run src/lab/quic_server.sh as your normal user, not with sudo (the files must be yours)" >&2
    exit 1
fi

run() {
    printf '+ %s\n' "$*"
    "$@"
}

fail=0
pass() { echo "PASS $*"; }
bad() { echo "FAIL $*"; fail=1; }

# A clean environment for the binary: no ROS variables, no proxy, state kept under data/generated/quic/.
caddy_env() {
    env -i PATH=/usr/bin:/bin HOME="$QUIC_DIR/state" XDG_DATA_HOME="$QUIC_DIR/state/data" \
        XDG_CONFIG_HOME="$QUIC_DIR/state/config" "$@"
}

archive_ok() {
    local got
    got="$(sha512sum "$1" | cut -d' ' -f1)"
    [[ $got == "$SHA512" ]]
}

do_install() {
    command -v curl >/dev/null || { echo "error: curl not found" >&2; exit 1; }
    mkdir -p "$QUIC_DIR/download" "$QUIC_DIR/state/data" "$QUIC_DIR/state/config"
    local a="$QUIC_DIR/download/$ARCHIVE"
    if [[ -f $a ]] && archive_ok "$a"; then
        echo "archive already present and its SHA-512 matches: $a"
    else
        rm -f "$a" "$a.part"
        run curl --fail --location --proto '=https' --tlsv1.2 --silent --show-error -o "$a.part" "$URL"
        if ! archive_ok "$a.part"; then
            echo "error: SHA-512 of the download does not match the pinned value; nothing installed" >&2
            rm -f "$a.part"
            exit 1
        fi
        mv "$a.part" "$a"
        echo "SHA-512 matches the pinned value"
    fi
    # Extract the one member into a fresh, empty directory; never anything else from the archive.
    local tmp="$QUIC_DIR/extract.tmp"
    rm -rf "$tmp"
    mkdir "$tmp"
    run tar -xzf "$a" -C "$tmp" --no-same-owner --no-same-permissions caddy
    [[ -f $tmp/caddy && ! -L $tmp/caddy ]] || { echo "error: archive has no regular file 'caddy'" >&2; exit 1; }
    mkdir -p "$BIN_DIR"
    install -m 0755 "$tmp/caddy" "$BIN"
    rm -rf "$tmp"
    caddy_env "$BIN" build-info > "$BIN_DIR/build-info.txt"
    do_verify
}

do_verify() {
    if [[ ! -x $BIN ]]; then
        bad "binary: $BIN missing (run src/lab/quic_server.sh install)"
        return
    fi
    pass "binary: $BIN ($(sha256sum "$BIN" | cut -d' ' -f1))"
    local a="$QUIC_DIR/download/$ARCHIVE"
    if [[ -f $a ]] && archive_ok "$a"; then
        pass "archive SHA-512 matches the pinned value"
    else
        bad "archive: $a missing or its SHA-512 does not match"
    fi
    local v
    v="$(caddy_env "$BIN" version 2>&1 || true)"
    if [[ $v == "v$VERSION "* || $v == "v$VERSION" ]]; then
        pass "caddy version: $v"
    else
        bad "caddy version: expected v$VERSION, got: $v"
    fi
    local bi
    bi="$(caddy_env "$BIN" build-info 2>&1 || true)"
    if grep -E "^[[:space:]]*dep[[:space:]]+github.com/quic-go/quic-go[[:space:]]+$QUIC_GO([[:space:]]|$)" <<<"$bi" >/dev/null; then
        pass "quic-go $QUIC_GO in build-info"
    else
        bad "quic-go: $QUIC_GO not found in caddy build-info"
    fi
    if grep -E "^go[[:space:]]+go1\.[0-9]+" <<<"$bi" >/dev/null; then
        pass "Go toolchain: $(grep -E "^go[[:space:]]+go1\." <<<"$bi" | head -n1 | awk '{print $2}')"
    else
        bad "Go toolchain: not found in build-info"
    fi
    # Validate the lab config as the runner renders it (needs the TLS material from src/lab/tls.sh).
    # caddy validate loads the certificates but binds no socket.
    local cfg
    cfg="$(mktemp -d)"
    if env -u PYTHONPATH -u LD_LIBRARY_PATH "$REPO/.venv/bin/python" -I -c '
import sys
sys.path.insert(0, sys.argv[1])
from pathlib import Path
from runner.quic_lab import render_caddy_config
print(render_caddy_config(Path(sys.argv[2]))[0])' "$REPO/src" "$cfg" > "$cfg/path" 2>"$cfg/err"; then
        if caddy_env "$BIN" validate --config "$(cat "$cfg/path")" >"$cfg/out" 2>&1; then
            pass "caddy validate: lab config accepted"
        else
            bad "caddy validate: $(tail -n 3 "$cfg/out")"
        fi
    else
        bad "render config: $(tail -n 3 "$cfg/err")"
    fi
    rm -rf "$cfg"
}

do_teardown() {
    if [[ $(basename "$QUIC_DIR") != quic ]]; then
        echo "error: refusing to remove $QUIC_DIR (expected a directory named quic)" >&2
        exit 1
    fi
    if [[ -d $QUIC_DIR ]]; then
        run rm -rf -- "$QUIC_DIR"
    fi
    if [[ -e $QUIC_DIR ]]; then
        bad "teardown: $QUIC_DIR still exists"
    else
        pass "teardown: $QUIC_DIR removed"
    fi
}

case "${1:-}" in
    install) do_install ;;
    verify) do_verify ;;
    teardown) do_teardown ;;
    *) echo "usage: $0 install|verify|teardown" >&2; exit 2 ;;
esac
exit $fail
