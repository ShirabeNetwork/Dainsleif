#!/system/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Dainsleif — KernelSU / Magisk Manager Action button quick diagnostics.

set -u

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
printf '=== Dainsleif Module Status ===\n'
if [ -x "$SCRIPT_DIR/ca_ctl.sh" ] || [ -f "$SCRIPT_DIR/ca_ctl.sh" ]; then
    sh "$SCRIPT_DIR/ca_ctl.sh" status
else
    printf 'ca_ctl.sh not found in %s\n' "$SCRIPT_DIR"
fi
printf 'Tip: Use KernelSU WebUI or Mac adb bridge (tools/dainsleif_adb_monitor.py webui) to validate & inject CAs.\n'
