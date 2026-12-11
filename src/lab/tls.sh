#!/usr/bin/env bash
# Lab TLS material for the HTTPS dataset: a lab certificate authority, a certificate for
# www.hl.test, and an NSS trust store for Chromium. Run as the normal user, never with sudo:
#
#   src/lab/tls.sh setup      # generate (idempotent: keeps existing, valid material), then verify
#   src/lab/tls.sh verify     # check everything; exit 1 on any FAIL
#   src/lab/tls.sh teardown   # remove the generated files, then check that nothing is left
#
# Everything is written to data/generated/tls/ (gitignored); no private key ever enters git.
#   ca.key, ca.pem            lab CA (EC P-256). nameConstraints permit only hl.test, so even if this
#                             CA were trusted somewhere else it could not vouch for a real site.
#   server.key, server.pem    leaf for www.hl.test (EC P-256), signed by the lab CA
#   chromium-home/.pki/nssdb  NSS database with the lab CA trusted for TLS servers ("C,,").
#                             The runner points only the browser process's HOME here, so the user's
#                             own ~/.pki/nssdb is never read or changed.
# Nothing outside data/generated/tls/ is touched: no system trust store, no host configuration.
#
# HL_TLS_DIR overrides the directory and HL_TLS_NSS=0 skips the NSS store; both are for the
# unit tests only (src/tests/test_tls_setup.py). The runner refuses material without the NSS store.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
TLS_DIR="${HL_TLS_DIR:-$REPO/data/generated/tls}"
NSS="${HL_TLS_NSS:-1}"
HOST=www.hl.test
ZONE=hl.test
CA_NICK="HappyLab lab CA"
DAYS=90          # covers a campaign; verify fails when fewer than 2 days are left
MIN_LEFT_S=172800

NSSDB="$TLS_DIR/chromium-home/.pki/nssdb"
FILES=(ca.key ca.pem server.key server.pem)
NSS_FILES=(cert9.db key4.db pkcs11.txt)

run() {
    printf '+ %s\n' "$*"
    "$@"
}

if [[ $EUID -eq 0 ]]; then
    echo "error: run src/lab/tls.sh as your normal user, not with sudo (the files must be yours)" >&2
    exit 1
fi

fail=0
pass() { echo "PASS $*"; }
bad() { echo "FAIL $*"; fail=1; }

have_nss_tool() {
    command -v certutil >/dev/null 2>&1
}

# no_tracked_keys REPO: no tracked file of that checkout holds a private key
no_tracked_keys() {
    if git -C "$1" grep -lE -- '-----BEGIN ([A-Z]+ )?PRIVATE KEY-----' >/dev/null 2>&1; then
        bad "a tracked file in git ($1) contains a private key: $(git -C "$1" grep -lE -- '-----BEGIN ([A-Z]+ )?PRIVATE KEY-----' | tr '\n' ' ')"
    else
        pass "no private key in any tracked file ($1)"
    fi
}

# check_ignored: the key material cannot be committed. git check-ignore refuses a path beyond a symlink
# ("beyond a symbolic link"), and a worktree may symlink data/generated to the main checkout. So:
#   no symlink between REPO and TLS_DIR: TLS_DIR/ca.key is ignored here (as always);
#   a symlink L on the way: (a) this checkout ignores L itself, and (b) the real path of ca.key is
#   ignored by the git repository that contains it (found from its real directory), or lies outside
#   any repository. That repository's tracked files must not hold a private key either.
check_ignored() {
    local rel part p="$REPO" link="" real owner
    rel=${TLS_DIR#"$REPO"/}
    IFS=/ read -ra parts <<<"$rel"
    for part in "${parts[@]}"; do
        p="$p/$part"
        if [[ -L $p ]]; then link=$p; break; fi
    done
    if [[ -z $link ]]; then
        if git -C "$REPO" check-ignore -q -- "$TLS_DIR/ca.key"; then
            pass "$TLS_DIR is gitignored"
        else
            bad "$TLS_DIR is not gitignored"
        fi
        return 0
    fi
    if git -C "$REPO" check-ignore -q -- "${link#"$REPO"/}"; then
        pass "symlink ${link#"$REPO"/} is gitignored in $REPO"
    else
        bad "symlink ${link#"$REPO"/} is not gitignored in $REPO (add /${link#"$REPO"/} to .gitignore)"
    fi
    real=$(realpath -e -- "$TLS_DIR/ca.key" 2>/dev/null) || { bad "cannot resolve $TLS_DIR/ca.key"; return 0; }
    if ! owner=$(git -C "$(dirname "$real")" rev-parse --show-toplevel 2>/dev/null); then
        pass "symlink target $(dirname "$real") is outside any git repository"
        return 0
    fi
    if git -C "$owner" check-ignore -q -- "$real"; then
        pass "symlink target $(dirname "$real") is gitignored in $owner"
    else
        bad "symlink target $(dirname "$real") is not gitignored in $owner"
    fi
    if [[ $owner != "$REPO" ]]; then
        no_tracked_keys "$owner"
    fi
}

need_tools() {
    command -v openssl >/dev/null || { echo "error: openssl not found" >&2; exit 1; }
    if [[ $NSS == 1 ]] && ! have_nss_tool; then
        echo "error: certutil not found (Chromium's trust store needs it): sudo apt install libnss3-tools" >&2
        exit 1
    fi
}

gen_ca() {
    run openssl ecparam -name prime256v1 -genkey -noout -out "$TLS_DIR/ca.key"
    run openssl req -x509 -new -key "$TLS_DIR/ca.key" -sha256 -days "$DAYS" \
        -subj "/O=HappyLab/CN=HappyLab lab CA (hl.test only)" \
        -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" \
        -addext "nameConstraints=critical,permitted;DNS:$ZONE" \
        -addext "subjectKeyIdentifier=hash" \
        -out "$TLS_DIR/ca.pem"
}

gen_server() {
    local ext csr
    ext=$(mktemp) csr=$(mktemp)
    # No AIA or CRL distribution point: the client has nothing to fetch, so no revocation traffic.
    cat > "$ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:$HOST
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
EOF
    run openssl ecparam -name prime256v1 -genkey -noout -out "$TLS_DIR/server.key"
    run openssl req -new -key "$TLS_DIR/server.key" -subj "/O=HappyLab/CN=$HOST" -out "$csr"
    run openssl x509 -req -in "$csr" -CA "$TLS_DIR/ca.pem" -CAkey "$TLS_DIR/ca.key" \
        -set_serial "0x$(openssl rand -hex 16)" -days "$DAYS" -sha256 -extfile "$ext" \
        -out "$TLS_DIR/server.pem"
    rm -f "$ext" "$csr"
}

gen_nss() {
    run mkdir -p "$NSSDB"
    run chmod 0700 "$TLS_DIR/chromium-home" "$TLS_DIR/chromium-home/.pki" "$NSSDB"
    if [[ ! -f $NSSDB/cert9.db ]]; then
        run certutil -N -d "sql:$NSSDB" --empty-password
    fi
    if certutil -L -d "sql:$NSSDB" -n "$CA_NICK" >/dev/null 2>&1; then
        run certutil -D -d "sql:$NSSDB" -n "$CA_NICK"
    fi
    run certutil -A -d "sql:$NSSDB" -n "$CA_NICK" -t "C,," -i "$TLS_DIR/ca.pem"
}

material_ok() {  # the existing CA and leaf are complete, match and have time left
    [[ -f $TLS_DIR/ca.key && -f $TLS_DIR/ca.pem && -f $TLS_DIR/server.key && -f $TLS_DIR/server.pem ]] || return 1
    openssl x509 -in "$TLS_DIR/ca.pem" -noout -checkend "$MIN_LEFT_S" >/dev/null 2>&1 || return 1
    openssl x509 -in "$TLS_DIR/server.pem" -noout -checkend "$MIN_LEFT_S" >/dev/null 2>&1 || return 1
    openssl verify -CAfile "$TLS_DIR/ca.pem" "$TLS_DIR/server.pem" >/dev/null 2>&1 || return 1
}

fingerprint() {  # SHA-256 of the DER certificate, lower-case hex without colons
    openssl x509 -in "$1" -noout -fingerprint -sha256 | sed 's/.*=//; s/://g' | tr 'A-F' 'a-f'
}

pubkey() {
    openssl pkey -in "$1" -pubout 2>/dev/null
}

cmd_setup() {
    need_tools
    echo "== HappyLab TLS setup: $(date -u +%Y-%m-%dT%H:%M:%SZ), $TLS_DIR =="
    umask 077
    run mkdir -p "$TLS_DIR"
    run chmod 0700 "$TLS_DIR"
    if material_ok; then
        echo "exists: CA and $HOST certificate (valid, kept; run teardown first to regenerate)"
    else
        gen_ca
        gen_server
    fi
    if [[ $NSS == 1 ]]; then
        gen_nss
    fi
    echo "== setup done; verifying =="
    cmd_verify
}

cmd_verify() {
    echo "== HappyLab TLS verify: $TLS_DIR =="
    for f in "${FILES[@]}"; do
        if [[ -f $TLS_DIR/$f ]]; then pass "file $f"; else bad "file $f missing"; fi
    done
    if [[ $fail == 1 ]]; then
        echo "TLS verify: FAIL (run src/lab/tls.sh setup)"
        exit 1
    fi
    for k in ca.key server.key; do
        mode=$(stat -c %a "$TLS_DIR/$k")
        if [[ $mode == 600 ]]; then pass "mode $k 600"; else bad "mode $k is $mode, expected 600"; fi
    done
    if openssl verify -CAfile "$TLS_DIR/ca.pem" -purpose sslserver -verify_hostname "$HOST" \
            "$TLS_DIR/server.pem" >/dev/null 2>&1; then
        pass "chain server.pem -> ca.pem for $HOST (sslserver)"
    else
        bad "chain server.pem -> ca.pem for $HOST"
    fi
    if [[ "$(pubkey "$TLS_DIR/server.key")" == "$(openssl x509 -in "$TLS_DIR/server.pem" -noout -pubkey)" ]]; then
        pass "server.key matches server.pem"
    else
        bad "server.key does not match server.pem"
    fi
    if openssl x509 -in "$TLS_DIR/ca.pem" -noout -ext nameConstraints 2>/dev/null | grep -q "DNS:$ZONE"; then
        pass "CA name constraint DNS:$ZONE"
    else
        bad "CA has no name constraint to $ZONE"
    fi
    for c in ca.pem server.pem; do
        if openssl x509 -in "$TLS_DIR/$c" -noout -checkend "$MIN_LEFT_S" >/dev/null; then
            pass "validity $c ($(openssl x509 -in "$TLS_DIR/$c" -noout -enddate))"
        else
            bad "validity $c: fewer than 2 days left (teardown, then setup)"
        fi
    done
    if [[ $NSS == 1 ]]; then
        if ! have_nss_tool; then
            bad "certutil not found: sudo apt install libnss3-tools"
        elif trust=$(certutil -L -d "sql:$NSSDB" 2>/dev/null | awk -v n="$CA_NICK" 'index($0, n) == 1 {print $NF}') \
                && [[ $trust == "C,," ]]; then
            nss_fp=$(certutil -L -d "sql:$NSSDB" -n "$CA_NICK" -a | openssl x509 -noout -fingerprint -sha256 \
                     | sed 's/.*=//; s/://g' | tr 'A-F' 'a-f')
            if [[ $nss_fp == "$(fingerprint "$TLS_DIR/ca.pem")" ]]; then
                pass "NSS store trusts the lab CA for TLS servers (C,,) at $NSSDB"
            else
                bad "NSS store holds a different CA than ca.pem (re-run setup)"
            fi
        else
            bad "NSS store at $NSSDB does not trust '$CA_NICK' as C,, (got '${trust:-nothing}')"
        fi
    else
        echo "SKIP NSS store (HL_TLS_NSS=0: unit tests only; the runner refuses this material)"
    fi
    no_tracked_keys "$REPO"
    if [[ $TLS_DIR == "$REPO"/* ]]; then
        check_ignored
    fi
    echo "ca.pem sha256 $(fingerprint "$TLS_DIR/ca.pem")"
    echo "server.pem sha256 $(fingerprint "$TLS_DIR/server.pem")"
    if [[ $fail == 1 ]]; then
        echo "TLS verify: FAIL"
        exit 1
    fi
    echo "TLS verify: PASS"
}

cmd_teardown() {
    echo "== HappyLab TLS teardown: $TLS_DIR =="
    for f in "${FILES[@]}" ca.srl; do
        [[ -e $TLS_DIR/$f ]] && run rm -f "$TLS_DIR/$f"
    done
    for f in "${NSS_FILES[@]}"; do
        [[ -e $NSSDB/$f ]] && run rm -f "$NSSDB/$f"
    done
    # Chromium writes its own cache and config under the HOME it is given; remove only that tree.
    if [[ -d $TLS_DIR/chromium-home ]]; then
        run rm -rf --one-file-system "$TLS_DIR/chromium-home"
    fi
    [[ -d $TLS_DIR ]] && run rmdir "$TLS_DIR"
    if [[ -e $TLS_DIR ]]; then
        echo "FAIL $TLS_DIR still exists"
        exit 1
    fi
    echo "PASS nothing left at $TLS_DIR"
}

case "${1:-}" in
    setup) cmd_setup ;;
    verify) cmd_verify ;;
    teardown) cmd_teardown ;;
    *) echo "usage: $0 setup|verify|teardown" >&2; exit 2 ;;
esac
