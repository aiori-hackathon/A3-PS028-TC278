#!/usr/bin/env bash
# Remove the wifi-real testbed completely, then verify nothing is left.
#
#   sudo src/lab/wifi_real_teardown.sh
#
# Idempotent. Order: the restore first (daemons stopped, both radios back in the host namespace under their
# own names and MACs, NetworkManager managing them again, regulatory domain WIFIR_REG_RESTORE), only then the
# run directory, then src/lab/teardown.sh for the namespaces and /etc/netns files (it refuses while a
# wifi-real radio is still in a lab namespace), then both verify steps. It never relies on namespace
# deletion to return a radio. Only files written by wifi_real_setup.sh are removed; never rm -r.
set -euo pipefail

# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
# shellcheck source=wifi.sh
source "$(dirname "${BASH_SOURCE[0]}")/wifi.sh"
# shellcheck source=wifi_real.sh
source "$(dirname "${BASH_SOURCE[0]}")/wifi_real.sh"
need_root

echo "== HappyLab wifi-real teardown: $(date -u +%Y-%m-%dT%H:%M:%SZ) =="
"$HL_LAB_DIR/wifi_real_restore.sh"

for f in "${HLR_FILES[@]}"; do
    if [[ -e $f ]]; then run rm -f "$f"; fi
done
for d in "$HLR_HOSTAPD_CTRL" "$HLR_WPA_CTRL" "$WIFIR_RUN_DIR"; do
    remove_dir_if_empty "$d"
done

"$HL_LAB_DIR/teardown.sh"
exec "$HL_LAB_DIR/wifi_real_verify.sh" down
