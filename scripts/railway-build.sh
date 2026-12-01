#!/usr/bin/env bash
# SB Cloud — Railway build script. No paid service involved.
# Railway's Nixpacks image ships Node 18, but SB Cloud needs Node >= 20
# (node:sqlite requires Node >= 22). Install the official Node 22.12.0 binary
# into /opt/node22 and use it for the build. The start script reuses it.
set -euo pipefail

if [ -x /opt/node22/bin/node ]; then
  export PATH="/opt/node22/bin:$PATH"
elif ! node -e "process.exit(parseInt(process.versions.node.split('.')[0], 10) >= 22 ? 0 : 1)" 2>/dev/null; then
  echo "[railway-build] Installing Node.js 22.12.0 (system node is $(node -v 2>/dev/null || echo none)) ..."
  mkdir -p /opt/node22
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL https://nodejs.org/dist/v22.12.0/node-v22.12.0-linux-x64.tar.gz -o /tmp/node22.tar.gz
  elif command -v wget >/dev/null 2>&1; then
    wget -qO /tmp/node22.tar.gz https://nodejs.org/dist/v22.12.0/node-v22.12.0-linux-x64.tar.gz
  else
    echo "[railway-build] ERROR: neither curl nor wget is available" >&2
    exit 1
  fi
  tar -xzf /tmp/node22.tar.gz -C /opt/node22 --strip-components=1
  rm -f /tmp/node22.tar.gz
  export PATH="/opt/node22/bin:$PATH"
fi
echo "[railway-build] node $(node -v) npm $(npm -v)"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/backend"
# No runtime dependencies: pure Node (node:sqlite, node:vm). Install is a no-op
# kept for forward compatibility if a small dependency is added later.
npm install --omit=dev || npm install
echo "[railway-build] OK"
