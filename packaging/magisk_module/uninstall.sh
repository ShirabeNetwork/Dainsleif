#!/system/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Dainsleif — Magisk module uninstall cleanup script (preserves user-authored config/certs).

set -u

DATA_DIR="${DAINSLEIF_DATA_DIR:-/data/adb/dainsleif}"
STATE_DIR="${DATA_DIR}/state"

if [ -d "$STATE_DIR" ] && [ ! -L "$STATE_DIR" ]; then
    rm -rf "$STATE_DIR"
fi

exit 0
