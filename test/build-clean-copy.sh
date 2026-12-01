#!/usr/bin/env bash
# Build an isolated copy of sb-cloud for a clean E2E run while other agents
# run test/e2e.sh concurrently: unique ports, unique /tmp prefix, absolute
# backend paths (so pkill patterns of other runs cannot match this copy).
#
# Port plan for THIS copy (checked free before the run; other agents' copies
# currently hold 18082/18083/18090/18091, 19092/19093, 5353/5354, 12535/12536):
#   backend 3140, origin 18096, slow-origin 18097, echo target 19096,
#   spectrum listen 19097, fake SMTP 12550, inbound SMTP 12551,
#   nomail backend 3141, dashboard-check 3142, DNS UDP/TCP 5355,
#   Pebble 14102/15102, Pebble HTTP-01 5011, challtestsrv DNS 8057.
set -e
SRC="$HOME/workspace/sb-cloud"
DST=/tmp/sbcloud-clean
rm -rf "$DST"
cp -r "$SRC" "$DST"
rm -rf "$DST/backend/data"
cd "$DST"

# ---- test/e2e.sh ----
sed -i \
 -e 's|/tmp/sbcloud-|/tmp/sbclean-|g' \
 -e 's|/tmp/sbcloud\.log|/tmp/sbclean.log|g' \
 -e 's|/tmp/sbcloud\.pid|/tmp/sbclean.pid|g' \
 -e 's|node backend/src/index.js|node $ROOT/backend/src/index.js|g' \
 -e 's|node backend/src/dns-server.js|node $ROOT/backend/src/dns-server.js|g' \
 -e 's|18081|18097|g' \
 -e 's|19090|19096|g' \
 -e 's|19091|19097|g' \
 -e 's|3101|3141|g' \
 -e 's|DASH_PORT=3123|DASH_PORT=3142|g' \
 -e 's|5353|5355|g' \
 -e 's|"inbound_smtp_port":12526|"inbound_smtp_port":|' \
 -e 's|127.0.0.1 12526|127.0.0.1 $INBOUND_PORT_TEST|g' \
 -e 's|"httpPort": 5008|"httpPort": 5011|' \
 -e 's|127.0.0.1:8053|127.0.0.1:8057|g' \
 -e 's|127.0.0.1:14000|127.0.0.1:14102|g' \
 -e 's|0.0.0.0:14000|0.0.0.0:14102|g' \
 -e 's|0.0.0.0:15000|0.0.0.0:15102|g' \
 -e 's|pebble-challtestsrv" >|pebble-challtestsrv" -dnsserver :8057 -http01 :5006 -https01 :5007 -management :8058 -tlsalpn01 :5012 -doh "" >|' \
 -e 's|node test/pebble-forwarder.js "\$PORT"|PEBBLE_HTTP_PORT=5011 node test/pebble-forwarder.js "$PORT"|' \
 -e 's|pkill -f "test/fake-smtp.js"|pkill -f "test/fake-smtp.js $SMTP_PORT_TEST"|' \
 -e 's|pkill -f "pebble-challtestsrv"|pkill -f "sbclean-pebble"|' \
 -e 's|pkill -f "pebble-linux"|pkill -f "sbclean-pebble"|' \
 -e 's|pkill -f "test/pebble-forwarder.js"|pkill -f "pebble-forwarder.js $PORT"|' \
 -e 's|pkill -f "sbcloud-slow-origin.js"|pkill -f "sbclean-slow-origin.js"|' \
 -e 's|pkill -f "sbcloud-echo.js"|pkill -f "sbclean-echo.js"|' \
 test/e2e.sh

# Failover zone + smart-routing expectation hardcode :18080 (the default
# origin port); this isolated run uses $ORIGIN_PORT instead. Done in
# python so the quoting stays exact.
python3 - test/e2e.sh <<'PYEOF'
import sys
p = sys.argv[1]
lines = open(p).read().split('\n')
for i, l in enumerate(lines):
    if '"origin_port":18080' in l:
        lines[i] = l.replace('"origin_port":18080', '"origin_port":\'$ORIGIN_PORT\'')
    if 'smart-routing picks a selected origin' in l:
        lines[i] = 'need "smart-routing picks a selected origin" "$SR" "\\"selected_origin\\":\\"127.0.0.1:$ORIGIN_PORT\\""'
open(p, 'w').write('\n'.join(lines))
PYEOF

# ---- test/pebble-forwarder.js: HTTP-01 port via env ----
sed -i "s|make(5008);|make(parseInt(process.env.PEBBLE_HTTP_PORT \|\| '5008', 10));|" test/pebble-forwarder.js

# ---- test/security-e2e.sh + test/dashboard-check.js: own origin port + own /tmp ----
sed -i -e 's|/tmp/sbcloud-|/tmp/sbclean-|g' -e 's|/tmp/sbcloud\.log|/tmp/sbclean.log|g' -e 's|18080|18096|g' test/security-e2e.sh
sed -i -e 's|18080|18096|g' test/dashboard-check.js
sed -i 's|/tmp/sbcloud-dns-unit.db|/tmp/sbclean-dns-unit.db|' test/dns-unit.js

bash -n test/e2e.sh && echo "copy patch ok"
grep -n "sbclean-pebble\|14102\|5011\|3140\|3141\|3142\|5355" test/e2e.sh | head -12
