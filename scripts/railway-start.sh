#!/usr/bin/env bash
# SB Cloud — Railway start script.
set -euo pipefail

# Use the Node 22 installed by railway-build.sh into /opt/node22 when present
# (Railway's Nixpacks image only ships Node 18, too old for this backend).
if [ -x /opt/node22/bin/node ]; then
  export PATH="/opt/node22/bin:$PATH"
fi
echo "[railway-start] node $(node -v)"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/backend"
# Persistent data lives in backend/data/ — on Railway this is ephemeral unless a
# volume is attached to the service at /app/backend/data (see README).
mkdir -p data/cache data/pages data/objects data/d1 data/do
exec node src/index.js
