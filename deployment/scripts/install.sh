#!/usr/bin/env bash
set -euo pipefail

APP_USER="${DONT_LEAK_USER:-dont-leak}"
INSTALL_DIR="${DONT_LEAK_INSTALL_DIR:-/opt/dont-leak}"
CONFIG_DIR="${DONT_LEAK_CONFIG_DIR:-/etc/dont-leak}"
DATA_DIR="${DONT_LEAK_DATA_DIR:-/var/lib/dont-leak}"
PORT="${DASHBOARD_PORT:-3000}"
SOURCE_DIR=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --from-dir)
      SOURCE_DIR="$2"
      shift 2
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "FAIL: systemd installer requires Linux." >&2
  exit 1
fi

ARCH="$(uname -m)"
if [[ "$ARCH" != "x86_64" && "$ARCH" != "aarch64" ]]; then
  echo "FAIL: unsupported architecture: $ARCH" >&2
  exit 1
fi

if ! command -v node >/dev/null 2>&1; then
  echo "FAIL: Node.js >= 22 is required on PATH." >&2
  exit 1
fi
NODE_BIN="$(command -v node)"

NODE_MAJOR="$(node -p 'process.versions.node.split(".")[0]')"
if [[ "$NODE_MAJOR" -lt 22 ]]; then
  echo "FAIL: Node.js >= 22 required (found $(node -v))." >&2
  exit 1
fi

if ! id -u "$APP_USER" >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin "$APP_USER"
fi

install -d -m 0750 -o "$APP_USER" -g "$APP_USER" "$CONFIG_DIR" "$DATA_DIR" "$DATA_DIR/backups"
install -d -m 0755 "$INSTALL_DIR"

if [[ "$INSTALL_DIR" == /tmp/* || "$CONFIG_DIR" == /tmp/* || "$DATA_DIR" == /tmp/* ]]; then
  echo "FAIL: install/config/data directories must not be under /tmp when PrivateTmp=true." >&2
  exit 1
fi

if [[ -n "$SOURCE_DIR" ]]; then
  if [[ ! -f "$SOURCE_DIR/apps/dashboard/dist/main.js" || ! -f "$SOURCE_DIR/apps/mcp-server/dist/server.js" ]]; then
    echo "FAIL: built artifacts missing in $SOURCE_DIR. Run 'pnpm -r build' first." >&2
    exit 1
  fi
  cp -a "$SOURCE_DIR/package.json" "$INSTALL_DIR/"
  rm -rf "$INSTALL_DIR/apps" "$INSTALL_DIR/node_modules"
  mkdir -p "$INSTALL_DIR/apps"
  cp -a "$SOURCE_DIR/node_modules" "$INSTALL_DIR/node_modules"
  cp -a "$SOURCE_DIR/apps/dashboard" "$INSTALL_DIR/apps/dashboard"
  cp -a "$SOURCE_DIR/apps/mcp-server" "$INSTALL_DIR/apps/mcp-server"
elif [[ -n "${DONT_LEAK_TARBALL_URL:-}" ]]; then
  if [[ -z "${DONT_LEAK_SHA256:-}" ]]; then
    echo "FAIL: DONT_LEAK_SHA256 must be set to verify release archive integrity." >&2
    exit 1
  fi
  TMP_TAR="$(mktemp)"
  trap 'rm -f "$TMP_TAR"' EXIT
  curl -fsSL "$DONT_LEAK_TARBALL_URL" -o "$TMP_TAR"
  echo "${DONT_LEAK_SHA256}  ${TMP_TAR}" | sha256sum -c -
  tar -xzf "$TMP_TAR" -C "$INSTALL_DIR" --strip-components=1
else
  SCRIPT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
  if [[ -f "$SCRIPT_ROOT/apps/dashboard/dist/main.js" ]]; then
    exec "$0" --from-dir "$SCRIPT_ROOT"
  fi
  echo "FAIL: specify --from-dir <built-repo> or DONT_LEAK_TARBALL_URL + DONT_LEAK_SHA256." >&2
  exit 1
fi

chown -R "$APP_USER:$APP_USER" "$CONFIG_DIR" "$DATA_DIR"

SERVICE_NODE="$NODE_BIN"
if [[ "$NODE_BIN" == /root/* || "$NODE_BIN" == /home/* ]]; then
  install -d -m 0755 "$INSTALL_DIR/bin"
  install -m 0755 "$NODE_BIN" "$INSTALL_DIR/bin/node"
  SERVICE_NODE="$INSTALL_DIR/bin/node"
fi

CONFIG_DIR="$CONFIG_DIR" DATA_DIR="$DATA_DIR" DATABASE_PATH="$DATA_DIR/privacy.db" \
  su -s /bin/sh "$APP_USER" -c "'$SERVICE_NODE' '$INSTALL_DIR/apps/mcp-server/dist/server.js' setup --yes"

cat > /etc/systemd/system/dont-leak.service <<EOF
[Unit]
Description=Don't Leak Local Sanitization Dashboard and API
After=network.target

[Service]
Type=simple
User=${APP_USER}
Group=${APP_USER}
WorkingDirectory=${INSTALL_DIR}
ExecStart=${SERVICE_NODE} ${INSTALL_DIR}/apps/dashboard/dist/main.js
Restart=always
RestartSec=5

Environment=NODE_ENV=production
Environment=CONFIG_DIR=${CONFIG_DIR}
Environment=DATA_DIR=${DATA_DIR}
Environment=DATABASE_PATH=${DATA_DIR}/privacy.db
Environment=DASHBOARD_HOST=127.0.0.1
Environment=DASHBOARD_PORT=${PORT}

NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=${DATA_DIR} ${CONFIG_DIR}

[Install]
WantedBy=multi-user.target
EOF

if [[ -d /run/systemd/system ]]; then
  systemctl daemon-reload
  systemctl enable --now dont-leak.service
  for _ in {1..15}; do
    if curl -fsS -H "Host: 127.0.0.1:${PORT}" "http://127.0.0.1:${PORT}/api/health" >/dev/null 2>&1; then
      echo "ok: dont-leak.service is active and healthy on http://127.0.0.1:${PORT}"
      exit 0
    fi
    sleep 1
  done
  echo "FAIL: health check timed out on port ${PORT}." >&2
  exit 1
else
  echo "ok: files installed to $INSTALL_DIR (systemd is not PID 1 in this environment)."
fi
