#!/usr/bin/env bash
# Put the wifi-real radios back: both radios in the host namespace, under their original names (interface
# WIFIR_STA_HOST_IF or wlx<MAC>, phy phy<index>), with their permanent MACs, handed back to NetworkManager; the lab
# hostapd and wpa_supplicant stopped; the global regulatory domain set back to WIFIR_REG_RESTORE.
#
#   sudo src/lab/wifi_real_restore.sh
#
# Safe at any time and idempotent: each radio is found by driver wherever it is (hl-client,
# hl-server or the host, under lab or original names); a radio already restored is left alone. It does not
# delete the namespaces (wifi_real_teardown.sh does, after calling this). Called by wifi_real_teardown.sh
# and by wifi_real_setup.sh on any failure. Ends with its own check; exit 1 if any check failed.
# Last resort if this cannot run: a reboot (namespaces, /run and NM's runtime "managed no" do not survive it).
set -euo pipefail

# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
# shellcheck source=wifi.sh
source "$(dirname "${BASH_SOURCE[0]}")/wifi.sh"
# shellcheck source=wifi_real.sh
source "$(dirname "${BASH_SOURCE[0]}")/wifi_real.sh"
need_root

echo "== HappyLab wifi-real restore: $(date -u +%Y-%m-%dT%H:%M:%SZ) =="
rc=0
hlr_stop_daemons
hlr_restore_radio sta || rc=1
hlr_restore_radio ap || rc=1
echo "regulatory domain before restore: $(iw reg get 2>/dev/null | hlr_reg_country) (before setup: $(hlr_state_get reg_before))"
hlr_restore_reg || rc=1

echo "== restore check =="
fails=0
while IFS= read -r line; do
    printf '%s\n' "$line"
    [[ $line == FAIL* ]] && fails=$((fails + 1))
done < <(hlr_restore_check sta; hlr_restore_check ap)
if ((rc == 0 && fails == 0)); then echo "RESTORE: PASS"; else echo "RESTORE: FAIL"; exit 1; fi
