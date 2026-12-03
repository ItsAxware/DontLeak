#!/usr/bin/env bash
set -euo pipefail

APP_USER="${DONT_LEAK_USER:-dont-leak}"
INSTALL_DIR="${DONT_LEAK_INSTALL_DIR:-/opt/dont-leak}"
CONFIG_DIR="${DONT_LEAK_CONFIG_DIR:-/etc/dont-leak}"
DATA_DIR="${DONT_LEAK_DATA_DIR:-/var/lib/dont-leak}"

SERVICE_NODE="$INSTALL_DIR/bin/node"
if [[ ! -x "$SERVICE_NODE" ]]; then
  SERVICE_NODE="$(command -v node)"
fi
if [[ -f "$INSTALL_DIR/apps/mcp-server/dist/server.js" ]]; then
  CONFIG_DIR="$CONFIG_DIR" DATA_DIR="$DATA_DIR" DATABASE_PATH="$DATA_DIR/privacy.db" \
    su -s /bin/sh "$APP_USER" -c "'$SERVICE_NODE' '$INSTALL_DIR/apps/mcp-server/dist/server.js' backup pre-update"
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
"$SCRIPT_DIR/install.sh" "$@"
