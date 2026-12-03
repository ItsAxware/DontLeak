#!/usr/bin/env bash
set -euo pipefail

INSTALL_DIR="${DONT_LEAK_INSTALL_DIR:-/opt/dont-leak}"
CONFIG_DIR="${DONT_LEAK_CONFIG_DIR:-/etc/dont-leak}"
DATA_DIR="${DONT_LEAK_DATA_DIR:-/var/lib/dont-leak}"
PURGE=0

if [[ "${1:-}" == "--purge-data" ]]; then
  PURGE=1
fi

if [[ -d /run/systemd/system ]] && systemctl list-unit-files | grep -q '^dont-leak\.service'; then
  systemctl stop dont-leak.service || true
  systemctl disable dont-leak.service || true
fi

rm -f /etc/systemd/system/dont-leak.service
if [[ -d /run/systemd/system ]]; then
  systemctl daemon-reload
fi

rm -rf "$INSTALL_DIR"

if [[ "$PURGE" -eq 1 ]]; then
  rm -rf "$CONFIG_DIR" "$DATA_DIR"
  echo "ok: uninstalled Don't Leak and purged $CONFIG_DIR and $DATA_DIR."
else
  echo "ok: uninstalled Don't Leak binaries. Config and audit data preserved in $CONFIG_DIR and $DATA_DIR."
fi
