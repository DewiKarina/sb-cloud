#!/usr/bin/env bash
# SB Cloud — security E2E tests (brute force, ownership, secret leaks,
# security headers/CORS, D1 guard, worker sandbox, zip slip, WS auth,
# presign/clearance forgery, validation).
# Runs against a LIVE backend started by test/e2e.sh (same DB, same origin
# on :18080). Do NOT run standalone unless a backend + fake origin are up:
#   BASE=http://127.0.0.1:3100 JWT_SECRET="<same as backend>" bash test/security-e2e.sh
# Counts are written to ${SEC_COUNTS:-/tmp/sbcloud-sec-counts} so e2e.sh can
# fold them into its own totals. Exits non-zero when any check fails.
set -u
BASE="${BASE:-http://127.0.0.1:3100}"
ORIGIN_PORT="${ORIGIN_PORT:-18080}"
# Unique tag for everything this run creates (users, zones, workers,
# buckets, D1, KV, queues, pages, DO rooms). Without it a second run
# against the same backend/DB fails on duplicates (email_exists etc.).
SEC_TAG="${SEC_TAG:-$(date +%s)}"
SB_LOG="${SB_LOG:-/tmp/sbcloud.log}"
SEC_COUNTS="${SEC_COUNTS:-/tmp/sbcloud-sec-counts}"
PASS=0; FAIL=0
report() { if [ "$2" = "0" ]; then echo "PASS (sec): $1"; PASS=$((PASS+1)); else echo "FAIL (sec): $1"; FAIL=$((FAIL+1)); fi; }
need() { # need <label> <haystack> <needle>
  case "$2" in *"$3"*) report "$1" 0;; *) echo "  expected '$3' in: $2" | head -c 500; echo; report "$1" 1;; esac
}
need_not() { # need_not <label> <haystack> <needle-that-must-be-absent>
  case "$2" in *"$3"*) echo "  forbidden '$3' found in: $2" | head -c 500; echo; report "$1" 1;; *) report "$1" 0;; esac
}
jget() { # jget <json> <python-expr-on-d> — prints value or empty
  echo "$1" | python3 -c "import sys,json; d=json.load(sys.stdin); print($2)" 2>/dev/null || echo ""
}
CODE() { # CODE <curl-args...> — prints HTTP status only
  curl -s -o /tmp/sbcloud-sec-body -w "%{http_code}" "$@"
}

# ---- own users (independent of the main e2e flow) ----
SIGNUP_A=$(curl -s -X POST "$BASE/api/auth/signup" -H 'Content-Type: application/json' -d '{"email":"seca-'"$SEC_TAG"'@test.local","password":"SecAPass123!"}')
TOKEN_A=$(jget "$SIGNUP_A" "d['data']['token']")
need "sec users: A signup returns token" "$SIGNUP_A" '"ok":true'
SIGNUP_B=$(curl -s -X POST "$BASE/api/auth/signup" -H 'Content-Type: application/json' -d '{"email":"secb-'"$SEC_TAG"'@test.local","password":"SecBPass123!"}')
TOKEN_B=$(jget "$SIGNUP_B" "d['data']['token']")
need "sec users: B signup returns token" "$SIGNUP_B" '"ok":true'
AUTH_A="Authorization: Bearer $TOKEN_A"
AUTH_B="Authorization: Bearer $TOKEN_B"
ADMIN_LOGIN=$(curl -s -X POST "$BASE/api/auth/login" -H 'Content-Type: application/json' -d '{"email":"admin@test.local","password":"AdminPass123!"}')
TOKEN_ADMIN=$(jget "$ADMIN_LOGIN" "d['data']['token']")
AUTH_ADMIN="Authorization: Bearer $TOKEN_ADMIN"
need "sec users: admin login works" "$ADMIN_LOGIN" '"ok":true'

# S1. Brute force login: lockout is PER-EMAIL (5 failures lock the account
#     from ANY IP; a separate per-IP counter at 20 exists too). Distinct XFF
#     IPs keep this isolated from the main e2e flow (same physical localhost).
#     Lockout lasts LOGIN_LOCKOUT_SECONDS (5s in e2e env), so this block must
#     run in a few seconds.
BF_IP="X-Forwarded-For: 203.0.113.10"
BF_OTHER="X-Forwarded-For: 203.0.113.11"
for i in 1 2 3 4 5; do
  curl -s -o /dev/null -X POST "$BASE/api/auth/login" -H "$BF_IP" -H 'Content-Type: application/json' -d '{"email":"seca-'"$SEC_TAG"'@test.local","password":"WrongPass000!"}'
done
BF6=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$BASE/api/auth/login" -H "$BF_IP" -H 'Content-Type: application/json' -d '{"email":"seca-'"$SEC_TAG"'@test.local","password":"WrongPass000!"}')
[ "$BF6" = "429" ] && report "brute force: 6th wrong login from one IP -> 429" 0 || report "brute force: 6th wrong login -> 429 (got $BF6)" 1
BF_LOCKED=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$BASE/api/auth/login" -H "$BF_IP" -H 'Content-Type: application/json' -d '{"email":"seca-'"$SEC_TAG"'@test.local","password":"SecAPass123!"}')
[ "$BF_LOCKED" = "429" ] && report "brute force: correct login from locked IP still 429" 0 || report "brute force: locked IP correct login (got $BF_LOCKED)" 1
BF_LOCKED_OTHER=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$BASE/api/auth/login" -H "$BF_OTHER" -H 'Content-Type: application/json' -d '{"email":"seca-'"$SEC_TAG"'@test.local","password":"SecAPass123!"}')
[ "$BF_LOCKED_OTHER" = "429" ] && report "brute force: same account locked from another IP too (per-email lockout) -> 429" 0 || report "brute force: same account from other IP (got $BF_LOCKED_OTHER)" 1
BF_OTHER_OK=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$BASE/api/auth/login" -H "$BF_OTHER" -H 'Content-Type: application/json' -d '{"email":"secb-'"$SEC_TAG"'@test.local","password":"SecBPass123!"}')
[ "$BF_OTHER_OK" = "200" ] && report "brute force: a different account from another IP still logs in (200)" 0 || report "brute force: other account login (got $BF_OTHER_OK)" 1
BF_HDR=$(curl -s -D - -o /dev/null -X POST "$BASE/api/auth/login" -H "$BF_IP" -H 'Content-Type: application/json' -d '{"email":"seca-'"$SEC_TAG"'@test.local","password":"WrongPass000!"}' | grep -i 'retry-after' || true)
[ -n "$BF_HDR" ] && report "brute force: 429 carries Retry-After" 0 || report "brute force: 429 carries Retry-After" 1

# S2. Brute force change-password: lockout is PER-USER (5 wrong current
#     passwords lock the account from ANY IP; a separate per-IP counter at
#     20 exists too). A fresh user proves a correct change still works.
CP_IP="X-Forwarded-For: 203.0.113.12"
CP_OTHER="X-Forwarded-For: 203.0.113.13"
for i in 1 2 3 4 5; do
  curl -s -o /dev/null -X POST "$BASE/api/auth/change-password" -H "$CP_IP" -H "$AUTH_B" -H 'Content-Type: application/json' -d '{"current_password":"WrongPass000!","new_password":"SecBPass999!"}'
done
CP6=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$BASE/api/auth/change-password" -H "$CP_IP" -H "$AUTH_B" -H 'Content-Type: application/json' -d '{"current_password":"WrongPass000!","new_password":"SecBPass999!"}')
[ "$CP6" = "429" ] && report "brute force: 6th wrong change-password -> 429" 0 || report "brute force: 6th wrong change-password (got $CP6)" 1
CP_LOCKED_OTHER=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$BASE/api/auth/change-password" -H "$CP_OTHER" -H "$AUTH_B" -H 'Content-Type: application/json' -d '{"current_password":"SecBPass123!","new_password":"SecBPass456!"}')
[ "$CP_LOCKED_OTHER" = "429" ] && report "brute force: correct change-password for locked user from another IP still 429" 0 || report "brute force: locked user change from other IP (got $CP_LOCKED_OTHER)" 1
SIGNUP_D=$(curl -s -X POST "$BASE/api/auth/signup" -H 'Content-Type: application/json' -d '{"email":"secd-'"$SEC_TAG"'@test.local","password":"SecDPass123!"}')
TOKEN_D=$(jget "$SIGNUP_D" "d['data']['token']")
need "brute force: fresh user D signup returns token" "$SIGNUP_D" '"ok":true'
CP_OK=$(curl -s -X POST "$BASE/api/auth/change-password" -H "$CP_OTHER" -H "Authorization: Bearer $TOKEN_D" -H 'Content-Type: application/json' -d '{"current_password":"SecDPass123!","new_password":"SecDPass456!"}')
need "brute force: correct change-password for a different user still works" "$CP_OK" '"changed":true'
LOGIN_D2=$(curl -s -X POST "$BASE/api/auth/login" -H 'Content-Type: application/json' -d '{"email":"secd-'"$SEC_TAG"'@test.local","password":"SecDPass456!"}')
need "brute force: login with new password works" "$LOGIN_D2" '"ok":true'

# S3. Private endpoints without any token -> 401 (zones, DNS, workers,
#     buckets, logs, KV, D1, queues, pages, settings).
ZONE_A=$(curl -s -X POST "$BASE/api/zones" -H "$AUTH_A" -H 'Content-Type: application/json' -d "{\"domain\":\"seczone-a-$SEC_TAG.local\",\"origin_host\":\"127.0.0.1\",\"origin_port\":$ORIGIN_PORT,\"origin_protocol\":\"http\",\"ssl_mode\":\"Flexible\"}")
ZID_A=$(jget "$ZONE_A" "d['data']['zone']['id']")
need "sec setup: A zone created" "$ZONE_A" 'seczone-a-'"$SEC_TAG"'.local'
for P in "/api/zones" "/api/zones/$ZID_A" "/api/zones/$ZID_A/dns" "/api/zones/$ZID_A/logs" "/api/workers" "/api/buckets" "/api/kv-namespaces" "/api/d1" "/api/queues" "/api/pages" "/api/settings"; do
  C=$(curl -s -o /dev/null -w "%{http_code}" "$BASE$P")
  [ "$C" = "401" ] && report "no token: GET $P -> 401" 0 || report "no token: GET $P -> 401 (got $C)" 1
done

# S4. Cross-user zone isolation: B cannot see/touch A's zone at all (404,
#     not 403 — existence is not leaked); A keeps working.
B_GET_ZONE=$(CODE "$BASE/api/zones/$ZID_A" -H "$AUTH_B")
[ "$B_GET_ZONE" = "404" ] && report "cross-user: B GET A zone -> 404" 0 || report "cross-user: B GET A zone (got $B_GET_ZONE)" 1
B_GET_DNS=$(CODE "$BASE/api/zones/$ZID_A/dns" -H "$AUTH_B")
[ "$B_GET_DNS" = "404" ] && report "cross-user: B GET A zone DNS -> 404" 0 || report "cross-user: B GET A zone DNS (got $B_GET_DNS)" 1
B_GET_LOGS=$(CODE "$BASE/api/zones/$ZID_A/logs" -H "$AUTH_B")
[ "$B_GET_LOGS" = "404" ] && report "cross-user: B GET A zone logs -> 404" 0 || report "cross-user: B GET A zone logs (got $B_GET_LOGS)" 1
B_POST_DNS=$(CODE -X POST "$BASE/api/zones/$ZID_A/dns" -H "$AUTH_B" -H 'Content-Type: application/json' -d '{"type":"A","name":"x","content":"1.2.3.4"}')
[ "$B_POST_DNS" = "404" ] && report "cross-user: B POST DNS into A zone -> 404" 0 || report "cross-user: B POST DNS into A zone (got $B_POST_DNS)" 1
B_DEL_ZONE=$(CODE -X DELETE "$BASE/api/zones/$ZID_A" -H "$AUTH_B")
[ "$B_DEL_ZONE" = "404" ] && report "cross-user: B DELETE A zone -> 404" 0 || report "cross-user: B DELETE A zone (got $B_DEL_ZONE)" 1
B_LIST=$(curl -s "$BASE/api/zones" -H "$AUTH_B")
need_not "cross-user: B zone list does not contain A zone" "$B_LIST" 'seczone-a-'"$SEC_TAG"'.local'
A_GET_ZONE=$(curl -s "$BASE/api/zones/$ZID_A" -H "$AUTH_A")
need "cross-user: A zone still exists for A" "$A_GET_ZONE" 'seczone-a-'"$SEC_TAG"'.local'
ZONE_B=$(curl -s -X POST "$BASE/api/zones" -H "$AUTH_B" -H 'Content-Type: application/json' -d "{\"domain\":\"seczone-b-$SEC_TAG.local\",\"origin_host\":\"127.0.0.1\",\"origin_port\":$ORIGIN_PORT,\"origin_protocol\":\"http\",\"ssl_mode\":\"Flexible\"}")
ZID_B=$(jget "$ZONE_B" "d['data']['zone']['id']")
need "sec setup: B zone created" "$ZONE_B" 'seczone-b-'"$SEC_TAG"'.local'
A_GET_BZONE=$(CODE "$BASE/api/zones/$ZID_B" -H "$AUTH_A")
[ "$A_GET_BZONE" = "404" ] && report "cross-user: A GET B zone -> 404" 0 || report "cross-user: A GET B zone (got $A_GET_BZONE)" 1
ADMIN_GET_AZONE=$(CODE "$BASE/api/zones/$ZID_A" -H "$AUTH_ADMIN")
[ "$ADMIN_GET_AZONE" = "200" ] && report "admin can still read any zone (200)" 0 || report "admin can still read any zone (got $ADMIN_GET_AZONE)" 1

# S5. Cross-user isolation for workers / buckets / D1 / KV / queues / pages.
W_A=$(curl -s -X POST "$BASE/api/workers" -H "$AUTH_A" -H 'Content-Type: application/json' --data "{\"name\":\"sec-worker-a-$SEC_TAG\",\"script\":\"async function fetch(req, env) { return new Response('a-worker'); }\",\"routes\":[]}")
WID_A=$(jget "$W_A" "d['data']['worker']['id']")
need "sec setup: A worker created" "$W_A" '"ok":true'
B_GET_W=$(CODE "$BASE/api/workers/$WID_A" -H "$AUTH_B")
[ "$B_GET_W" = "404" ] && report "cross-user: B GET A worker -> 404" 0 || report "cross-user: B GET A worker (got $B_GET_W)" 1
B_GET_WLOG=$(CODE "$BASE/api/workers/$WID_A/logs" -H "$AUTH_B")
[ "$B_GET_WLOG" = "404" ] && report "cross-user: B GET A worker logs -> 404" 0 || report "cross-user: B GET A worker logs (got $B_GET_WLOG)" 1
B_LIST_W=$(curl -s "$BASE/api/workers" -H "$AUTH_B")
need_not "cross-user: B worker list does not contain A worker" "$B_LIST_W" 'sec-worker-a-'"$SEC_TAG"''
BUK_A=$(curl -s -X POST "$BASE/api/buckets" -H "$AUTH_A" -H 'Content-Type: application/json' -d '{"name":"sec-bucket-a-'"$SEC_TAG"'"}')
need "sec setup: A bucket created" "$BUK_A" 'sec-bucket-a-'"$SEC_TAG"''
B_GET_BUK=$(CODE "$BASE/api/buckets/sec-bucket-a-$SEC_TAG/objects" -H "$AUTH_B")
[ "$B_GET_BUK" = "404" ] && report "cross-user: B list A bucket objects -> 404" 0 || report "cross-user: B list A bucket objects (got $B_GET_BUK)" 1
OBJ_A=$(curl -s -X POST "$BASE/api/buckets/sec-bucket-a-$SEC_TAG/objects" -H "$AUTH_A" -H 'Content-Type: application/json' -d '{"key":"hello.txt","content":"sec storage"}')
need "sec setup: A object uploaded" "$OBJ_A" 'hello.txt'
B_PUT_OBJ=$(CODE -X POST "$BASE/api/buckets/sec-bucket-a-$SEC_TAG/objects" -H "$AUTH_B" -H 'Content-Type: application/json' -d '{"key":"evil.txt","content":"nope"}')
[ "$B_PUT_OBJ" = "404" ] && report "cross-user: B upload into A bucket -> 404" 0 || report "cross-user: B upload into A bucket (got $B_PUT_OBJ)" 1
D1_A=$(curl -s -X POST "$BASE/api/d1" -H "$AUTH_A" -H 'Content-Type: application/json' -d '{"name":"secdb-a-'"$SEC_TAG"'"}')
D1ID_A=$(jget "$D1_A" "d['data']['database']['id']")
need "sec setup: A D1 created" "$D1_A" 'secdb-a-'"$SEC_TAG"''
B_Q_D1=$(CODE -X POST "$BASE/api/d1/$D1ID_A/query" -H "$AUTH_B" -H 'Content-Type: application/json' -d '{"sql":"SELECT 1"}')
[ "$B_Q_D1" = "404" ] && report "cross-user: B query A D1 -> 404" 0 || report "cross-user: B query A D1 (got $B_Q_D1)" 1
NS_A=$(curl -s -X POST "$BASE/api/kv-namespaces" -H "$AUTH_A" -H 'Content-Type: application/json' -d '{"name":"sec-ns-a-'"$SEC_TAG"'"}')
need "sec setup: A KV namespace created" "$NS_A" 'sec-ns-a-'"$SEC_TAG"''
B_PUT_KV=$(CODE -X PUT "$BASE/api/kv/sec-ns-a-$SEC_TAG/k" -H "$AUTH_B" -H 'Content-Type: application/json' -d '{"value":"nope"}')
[ "$B_PUT_KV" = "404" ] && report "cross-user: B PUT into A KV namespace -> 404" 0 || report "cross-user: B PUT into A KV (got $B_PUT_KV)" 1
Q_A=$(curl -s -X POST "$BASE/api/queues" -H "$AUTH_A" -H 'Content-Type: application/json' -d '{"name":"sec-q-a-'"$SEC_TAG"'"}')
QID_A=$(jget "$Q_A" "d['data']['queue']['id']")
need "sec setup: A queue created" "$Q_A" 'sec-q-a-'"$SEC_TAG"''
B_SEND_Q=$(CODE -X POST "$BASE/api/queues/$QID_A/send" -H "$AUTH_B" -H 'Content-Type: application/json' -d '{"message":"nope"}')
[ "$B_SEND_Q" = "404" ] && report "cross-user: B send into A queue -> 404" 0 || report "cross-user: B send into A queue (got $B_SEND_Q)" 1
PG_A=$(curl -s -X POST "$BASE/api/pages" -H "$AUTH_A" -H 'Content-Type: application/json' -d '{"name":"sec-page-a-'"$SEC_TAG"'","files":[{"path":"index.html","content":"<h1>sec page a</h1>"}]}')
need "sec setup: A page created" "$PG_A" 'sec-page-a-'"$SEC_TAG"''
B_GET_PG=$(CODE "$BASE/api/pages/sec-page-a-$SEC_TAG/deployments" -H "$AUTH_B")
[ "$B_GET_PG" = "404" ] && report "cross-user: B list A page deployments -> 404" 0 || report "cross-user: B list A page deployments (got $B_GET_PG)" 1

# S6. Signup can never create an admin (even with role=admin in the body).
SIGNUP_C=$(curl -s -X POST "$BASE/api/auth/signup" -H 'Content-Type: application/json' -d '{"email":"secc-'"$SEC_TAG"'@test.local","password":"SecCPass123!","role":"admin"}')
TOKEN_C=$(jget "$SIGNUP_C" "d['data']['token']")
need "signup with role=admin in body still creates account" "$SIGNUP_C" '"ok":true'
ME_C=$(curl -s "$BASE/api/auth/me" -H "Authorization: Bearer $TOKEN_C")
need "signup role is user, not admin" "$ME_C" '"role":"user"'
need_not "signup response does not claim admin" "$SIGNUP_C" '"role":"admin"'

# S7. Secrets never appear in the server log.
if [ -n "${JWT_SECRET:-}" ]; then
  if [ -f "$SB_LOG" ] && grep -qF "$JWT_SECRET" "$SB_LOG"; then report "secret leak: JWT_SECRET value absent from server log" 1; else report "secret leak: JWT_SECRET value absent from server log" 0; fi
else
  echo "  (JWT_SECRET env not set — log grep skipped)"; report "secret leak: JWT_SECRET value absent from server log (skipped, env unset)" 0
fi
if [ -f "$SB_LOG" ] && grep -qF "AdminPass123!" "$SB_LOG"; then report "secret leak: admin password absent from server log" 1; else report "secret leak: admin password absent from server log" 0; fi

# S8. Registrar API key: admin-only to save, never returned by /api/settings.
REGKEY=$(curl -s -X POST "$BASE/api/domains/registrar-key" -H "$AUTH_ADMIN" -H 'Content-Type: application/json' -d '{"provider":"sec-test","api_key":"sec-test-registrar-key-XYZ-123"}')
need "admin can save registrar key" "$REGKEY" '"saved":true'
SET_A=$(curl -s "$BASE/api/settings" -H "$AUTH_A")
need_not "settings as user does not leak registrar API key" "$SET_A" 'sec-test-registrar-key-XYZ-123'
SET_ADMIN=$(curl -s "$BASE/api/settings" -H "$AUTH_ADMIN")
need_not "settings as admin does not leak registrar API key either" "$SET_ADMIN" 'sec-test-registrar-key-XYZ-123'
REGKEY_USER=$(CODE -X POST "$BASE/api/domains/registrar-key" -H "$AUTH_A" -H 'Content-Type: application/json' -d '{"provider":"x","api_key":"user-key"}')
[ "$REGKEY_USER" = "403" ] && report "registrar-key save as non-admin -> 403" 0 || report "registrar-key save as non-admin (got $REGKEY_USER)" 1
REG_USER=$(CODE -X POST "$BASE/api/domains/register" -H "$AUTH_A" -H 'Content-Type: application/json' -d '{"name":"sec-test-register.com"}')
[ "$REG_USER" = "403" ] && report "domain register as non-admin -> 403" 0 || report "domain register as non-admin (got $REG_USER)" 1
REG_ADMIN=$(curl -s -X POST "$BASE/api/domains/register" -H "$AUTH_ADMIN" -H 'Content-Type: application/json' -d '{"name":"sec-test-register.com"}')
need "domain register as admin without registrar URL -> registrar_not_configured" "$REG_ADMIN" 'registrar_not_configured'

# S9. Security headers on all responses + strict CORS.
HDR_ROOT=$(curl -s -I "$BASE/")
for H in 'Content-Security-Policy' 'Strict-Transport-Security' 'X-Content-Type-Options: nosniff' 'X-Frame-Options: DENY' 'Referrer-Policy'; do
  echo "$HDR_ROOT" | grep -qi "$H" && report "headers: / has $H" 0 || report "headers: / has $H" 1
done
HDR_API=$(curl -s -I "$BASE/api/health")
for H in 'Content-Security-Policy' 'Strict-Transport-Security' 'X-Content-Type-Options: nosniff' 'X-Frame-Options: DENY'; do
  echo "$HDR_API" | grep -qi "$H" && report "headers: /api/health has $H" 0 || report "headers: /api/health has $H" 1
done
echo "$HDR_ROOT" | grep -qi "script-src 'self'" && report "headers: dashboard CSP is strict (script-src 'self')" 0 || report "headers: dashboard CSP is strict (script-src 'self')" 1
echo "$HDR_ROOT" | grep -qi "unsafe-inline" && report "headers: dashboard CSP has no unsafe-inline" 1 || report "headers: dashboard CSP has no unsafe-inline" 0
HDR_SITE=$(curl -s -I "$BASE/sites/sec-page-a-$SEC_TAG/")
echo "$HDR_SITE" | grep -qi "script-src 'self' 'unsafe-inline'" && report "headers: /sites/ user content CSP allows publisher inline scripts" 0 || report "headers: /sites/ CSP (got: $(echo "$HDR_SITE" | grep -i 'content-security-policy' | head -c 200))" 1
echo "$HDR_SITE" | grep -qi "frame-ancestors 'none'" && report "headers: /sites/ CSP still forbids framing" 0 || report "headers: /sites/ CSP frame-ancestors" 1
CORS_EVIL=$(curl -s -D - -o /dev/null "$BASE/api/health" -H 'Origin: https://evil.example')
echo "$CORS_EVIL" | grep -qi 'access-control-allow-origin' && report "CORS: evil origin gets no ACAO header" 1 || report "CORS: evil origin gets no ACAO header" 0

# S10. D1 console guard: destructive / multi-statement SQL blocked, legit SQL works.
D1_G=$(curl -s -X POST "$BASE/api/d1" -H "$AUTH_A" -H 'Content-Type: application/json' -d '{"name":"secguard-'"$SEC_TAG"'"}')
D1GID=$(jget "$D1_G" "d['data']['database']['id']")
need "sec setup: guard D1 created" "$D1_G" 'secguard-'"$SEC_TAG"''
d1q() { curl -s -X POST "$BASE/api/d1/$D1GID/query" -H "$AUTH_A" -H 'Content-Type: application/json' -d "{\"sql\":$(printf '%s' "$1" | python3 -c "import sys,json;print(json.dumps(sys.stdin.read()))")}"; }
need "D1 guard: DROP TABLE blocked" "$(d1q 'DROP TABLE t')" 'sql_blocked'
need "D1 guard: DROP DATABASE blocked" "$(d1q 'DROP DATABASE x')" 'sql_blocked'
need "D1 guard: DELETE without WHERE blocked" "$(d1q 'DELETE FROM t')" 'sql_blocked'
need "D1 guard: multi-statement blocked" "$(d1q 'SELECT 1; SELECT 2')" 'sql_blocked'
need "D1 guard: sqlite_master blocked" "$(d1q 'SELECT * FROM sqlite_master')" 'sql_blocked'
need "D1 guard: PRAGMA blocked" "$(d1q 'PRAGMA table_info(t)')" 'sql_blocked'
need "D1 guard: ALTER TABLE blocked" "$(d1q 'ALTER TABLE t ADD COLUMN x TEXT')" 'sql_blocked'
need "D1 guard: TRUNCATE blocked" "$(d1q 'TRUNCATE TABLE t')" 'sql_blocked'
need "D1 guard: DELETE with WHERE allowed to run (table missing -> sql_error, not blocked)" "$(d1q 'DELETE FROM t WHERE id=1')" 'sql_error'
need "D1 guard: legit CREATE works" "$(d1q 'CREATE TABLE gt (id INTEGER, name TEXT)')" '"ok":true'
need "D1 guard: legit INSERT works" "$(d1q "INSERT INTO gt VALUES (1, 'a')")" '"changes":1'
need "D1 guard: legit SELECT works" "$(d1q 'SELECT * FROM gt')" '"name":"a"'
IMP_BAD=$(curl -s -X POST "$BASE/api/d1/$D1GID/import" -H "$AUTH_A" -H 'Content-Type: application/json' -d '{"sql":"DROP TABLE gt"}')
need "D1 guard: import with DROP TABLE blocked" "$IMP_BAD" 'sql_blocked'
DNS_INJ=$(curl -s -X POST "$BASE/api/zones/$ZID_A/dns" -H "$AUTH_A" -H 'Content-Type: application/json' -d '{"type":"A","name":"x","content":"127.0.0.1'"'"'; DROP TABLE dns_records; --"}')
need "injection: DNS content with SQLi payload rejected" "$DNS_INJ" '"ok":false'
DNS_LIST=$(curl -s "$BASE/api/zones/$ZID_A/dns" -H "$AUTH_A")
need "injection: DNS table intact after payload" "$DNS_LIST" '"ok":true'

# S11. Worker sandbox: require/process rejected at deploy, infinite loop
#      times out, private-IP fetch blocked, server stays alive.
W_REQ=$(curl -s -X POST "$BASE/api/workers" -H "$AUTH_A" -H 'Content-Type: application/json' --data '{"name":"sec-w-req-'"$SEC_TAG"'","script":"async function fetch(req, env) { const fs = require('"'"'fs'"'"'); return new Response('"'"'x'"'"'); }","routes":[]}')
need "sandbox: worker with require('fs') rejected at deploy" "$W_REQ" 'invalid_script'
W_PROC=$(curl -s -X POST "$BASE/api/workers" -H "$AUTH_A" -H 'Content-Type: application/json' --data '{"name":"sec-w-proc-'"$SEC_TAG"'","script":"async function fetch(req, env) { return new Response(process.env.JWT_SECRET); }","routes":[]}')
need "sandbox: worker reading process.env rejected at deploy" "$W_PROC" 'invalid_script'
W_LOOP=$(curl -s -X POST "$BASE/api/workers" -H "$AUTH_A" -H 'Content-Type: application/json' --data '{"name":"sec-w-loop-'"$SEC_TAG"'","script":"async function fetch(req, env) { while(true){} return new Response('"'"'x'"'"'); }","routes":[]}')
WLOOP_ID=$(jget "$W_LOOP" "d['data']['worker']['id']")
need "sec setup: loop worker created" "$W_LOOP" '"ok":true'
T0=$(date +%s)
LOOP_TEST=$(curl -s --max-time 20 -X POST "$BASE/api/workers/$WLOOP_ID/test" -H "$AUTH_A" -H 'Content-Type: application/json' -d '{}')
T1=$(date +%s)
need "sandbox: while(true) worker fails (timeout), not hangs server" "$LOOP_TEST" 'worker_error'
[ $((T1 - T0)) -lt 10 ] && report "sandbox: loop worker test returned in under 10s" 0 || report "sandbox: loop worker test took $((T1-T0))s" 1
HEALTH_AFTER=$(curl -s --max-time 5 "$BASE/health")
need "sandbox: server alive after loop worker" "$HEALTH_AFTER" '"ok":true'
W_SSRF=$(curl -s -X POST "$BASE/api/workers" -H "$AUTH_A" -H 'Content-Type: application/json' --data '{"name":"sec-w-ssrf-'"$SEC_TAG"'","script":"async function fetch(req, env) { const r = await fetch('"'"'http://127.0.0.1:'"${ORIGIN_PORT}"'/'"'"'); return new Response(await r.text()); }","routes":[]}')
WSSRF_ID=$(jget "$W_SSRF" "d['data']['worker']['id']")
need "sec setup: SSRF worker created" "$W_SSRF" '"ok":true'
SSRF_TEST=$(curl -s --max-time 20 -X POST "$BASE/api/workers/$WSSRF_ID/test" -H "$AUTH_A" -H 'Content-Type: application/json' -d '{}')
need "sandbox: worker fetch to 127.0.0.1 blocked" "$SSRF_TEST" 'blocked'
W_META=$(curl -s -X POST "$BASE/api/workers" -H "$AUTH_A" -H 'Content-Type: application/json' --data '{"name":"sec-w-meta-'"$SEC_TAG"'","script":"async function fetch(req, env) { const r = await fetch('"'"'http://169.254.169.254/latest/meta-data/'"'"'); return new Response(await r.text()); }","routes":[]}')
WMETA_ID=$(jget "$W_META" "d['data']['worker']['id']")
META_TEST=$(curl -s --max-time 20 -X POST "$BASE/api/workers/$WMETA_ID/test" -H "$AUTH_A" -H 'Content-Type: application/json' -d '{}')
need "sandbox: worker fetch to 169.254.169.254 blocked" "$META_TEST" 'blocked'
W_OK=$(curl -s -X POST "$BASE/api/workers" -H "$AUTH_A" -H 'Content-Type: application/json' --data '{"name":"sec-w-ok-'"$SEC_TAG"'","script":"async function fetch(req, env) { return new Response('"'"'legit-worker-ok'"'"'); }","routes":[]}')
WOK_ID=$(jget "$W_OK" "d['data']['worker']['id']")
OK_TEST=$(curl -s --max-time 20 -X POST "$BASE/api/workers/$WOK_ID/test" -H "$AUTH_A" -H 'Content-Type: application/json' -d '{}')
need "sandbox: legit worker still runs" "$OK_TEST" 'legit-worker-ok'

# S12. Pages zip slip: ../ entry rejected, symlink entry skipped.
python3 - <<PYEOF
import zipfile
z = zipfile.ZipFile('/tmp/sbcloud-sec-slip-$SEC_TAG.zip', 'w')
z.writestr('../evil.txt', 'pwned')
z.writestr('index.html', '<h1>slip</h1>')
z.close()
z = zipfile.ZipFile('/tmp/sbcloud-sec-sym-$SEC_TAG.zip', 'w')
zi = zipfile.ZipInfo('link.html')
zi.create_system = 3
zi.external_attr = 0o120777 << 16  # symlink
z.writestr(zi, 'index.html')
z.writestr('index.html', '<h1>sym page</h1>')
z.close()
PYEOF
SLIP_CODE=$(curl -s -o /tmp/sbcloud-sec-slip-$SEC_TAG.out -w "%{http_code}" -X POST "$BASE/api/pages" -H "$AUTH_A" -F "name=sec-slip-$SEC_TAG" -F "file=@/tmp/sbcloud-sec-slip-$SEC_TAG.zip;filename=up.zip")
[ "$SLIP_CODE" = "400" ] && report "zip slip: ../ entry rejected (400)" 0 || report "zip slip: ../ entry rejected (got $SLIP_CODE: $(cat /tmp/sbcloud-sec-slip-$SEC_TAG.out | head -c 300))" 1
[ -e backend/data/evil.txt ] && report "zip slip: no file escaped the upload dir" 1 || report "zip slip: no file escaped the upload dir" 0
SYM_OUT=$(curl -s -X POST "$BASE/api/pages" -H "$AUTH_A" -F "name=sec-sym-$SEC_TAG" -F "file=@/tmp/sbcloud-sec-sym-$SEC_TAG.zip;filename=up.zip")
need "zip slip: page with symlink entry still created" "$SYM_OUT" '"ok":true'
need_not "zip slip: symlinked file not deployed" "$SYM_OUT" 'link.html'

# S13. Input validation: weak/long/bad inputs rejected, unknown ids 404.
# Each validation signup uses its own XFF IP: the signup limiter counts
# failures per IP, and these three intentional failures must not accumulate
# on the real client IP across repeated runs (3/run -> lockout at 5).
VP_SHORT=$(curl -s -X POST "$BASE/api/auth/signup" -H 'X-Forwarded-For: 203.0.113.91' -H 'Content-Type: application/json' -d '{"email":"v@test.local","password":"short"}')
need "validation: signup password < 8 rejected" "$VP_SHORT" 'weak_password'
VP_EMAIL=$(curl -s -X POST "$BASE/api/auth/signup" -H 'X-Forwarded-For: 203.0.113.92' -H 'Content-Type: application/json' -d '{"email":"not-an-email","password":"ValidPass123!"}')
need "validation: signup bad email rejected" "$VP_EMAIL" 'invalid_email'
VP_LONG=$(curl -s -X POST "$BASE/api/auth/signup" -H 'X-Forwarded-For: 203.0.113.93' -H 'Content-Type: application/json' -d '{"email":"v2@test.local","password":"'$(python3 -c "print('A'*200)")'"}')
need "validation: signup password > 128 rejected" "$VP_LONG" '"ok":false'
VP_ZONE=$(curl -s -X POST "$BASE/api/zones" -H "$AUTH_A" -H 'Content-Type: application/json' -d '{"domain":"not a domain","origin_host":"127.0.0.1"}')
need "validation: zone bad domain rejected" "$VP_ZONE" 'invalid_domain'
VP_BUCKET=$(curl -s -X POST "$BASE/api/buckets" -H "$AUTH_A" -H 'Content-Type: application/json' -d '{"name":"Bad_Name!"}')
need "validation: bucket bad name rejected" "$VP_BUCKET" 'invalid_name'
VP_404=$(CODE "$BASE/api/zones/does-not-exist-123" -H "$AUTH_A")
[ "$VP_404" = "404" ] && report "validation: unknown zone id -> 404" 0 || report "validation: unknown zone id (got $VP_404)" 1

# S14. Durable Objects: WS room requires auth + owner; REST state is per-owner.
DO_PUT=$(curl -s -X POST "$BASE/api/do/secroom-$SEC_TAG/obj1" -H "$AUTH_A" -H 'Content-Type: application/json' -d '{"key":"count","value":42}')
need "sec setup: A DO state written" "$DO_PUT" '"value":42'
DO_B_GET=$(CODE "$BASE/api/do/secroom-$SEC_TAG/obj1?key=count" -H "$AUTH_B")
[ "$DO_B_GET" = "404" ] && report "cross-user: B GET A DO object -> 404" 0 || report "cross-user: B GET A DO object (got $DO_B_GET)" 1
cat > /tmp/sbcloud-sec-ws.js <<EOF
const base = process.argv[2]; // ws://127.0.0.1:3100
const tokenA = process.argv[3], tokenB = process.argv[4];
function attempt(name, url) {
  return new Promise((resolve) => {
    let got = false;
    const ws = new WebSocket(url);
    ws.onmessage = (ev) => { if (String(ev.data).includes('connected')) got = true; };
    ws.onerror = () => { setTimeout(() => resolve(got), 300); };
    ws.onclose = () => { setTimeout(() => resolve(got), 300); };
    setTimeout(() => { try { ws.close(); } catch {} resolve(got); }, 2500);
  });
}
(async () => {
  const noAuth = await attempt('noAuth', base + '/ws/do/secroom-$SEC_TAG/obj1');
  console.log('WS_NOAUTH_CONNECTED=' + noAuth);
  const owner = await attempt('owner', base + '/ws/do/secroom-$SEC_TAG/obj1?token=' + encodeURIComponent(tokenA));
  console.log('WS_OWNER_CONNECTED=' + owner);
  const other = await attempt('other', base + '/ws/do/secroom-$SEC_TAG/obj1?token=' + encodeURIComponent(tokenB));
  console.log('WS_OTHER_CONNECTED=' + other);
  process.exit(0);
})();
EOF
WS_PORT=$(echo "$BASE" | sed 's/.*://')
WS_SEC=$(node /tmp/sbcloud-sec-ws.js "ws://127.0.0.1:$WS_PORT" "$TOKEN_A" "$TOKEN_B")
echo "$WS_SEC" | grep -q 'WS_NOAUTH_CONNECTED=false' && report "WS DO: no token -> not connected" 0 || report "WS DO: no token -> not connected ($WS_SEC)" 1
echo "$WS_SEC" | grep -q 'WS_OWNER_CONNECTED=true' && report "WS DO: owner token -> connected" 0 || report "WS DO: owner token -> connected ($WS_SEC)" 1
echo "$WS_SEC" | grep -q 'WS_OTHER_CONNECTED=false' && report "WS DO: other user token -> not connected to A room" 0 || report "WS DO: other user token -> not connected ($WS_SEC)" 1

# S15. Presigned URL forgery with the old fallback secret must fail.
cat > /tmp/sbcloud-sec-presign.js <<EOF
const crypto = require('node:crypto');
(async () => {
  const base = process.argv[2], token = process.argv[3];
  const buckets = await (await fetch(base + '/api/buckets', { headers: { Authorization: 'Bearer ' + token } })).json();
  const b = buckets.data.buckets.find((x) => x.name === 'sec-bucket-a-$SEC_TAG');
  const expiresAt = Date.now() + 3600000;
  const payload = b.id + ':hello.txt:' + expiresAt;
  const sig = crypto.createHmac('sha256', 'sbcloud-presign').update(payload).digest('hex');
  const forged = Buffer.from(payload + ':' + sig).toString('base64url');
  const r = await fetch(base + '/o/sec-bucket-a-$SEC_TAG/hello.txt?token=' + forged);
  console.log('FORGED_STATUS=' + r.status);
  const pre = await (await fetch(base + '/api/buckets/sec-bucket-a-$SEC_TAG/objects/hello.txt/presign', { headers: { Authorization: 'Bearer ' + token } })).json();
  const r2 = await fetch(base + pre.data.url);
  console.log('REAL_STATUS=' + r2.status + ' BODY=' + (await r2.text()));
})();
EOF
PRESIGN_SEC=$(node /tmp/sbcloud-sec-presign.js "$BASE" "$TOKEN_A")
echo "$PRESIGN_SEC" | grep -q 'FORGED_STATUS=403' && report "presign: token forged with old fallback secret -> 403" 0 || report "presign: forged token ($PRESIGN_SEC)" 1
echo "$PRESIGN_SEC" | grep -q 'REAL_STATUS=200 BODY=sec storage' && report "presign: real presigned URL still works" 0 || report "presign: real URL ($PRESIGN_SEC)" 1

# S16. Clearance cookie forgery with the old fallback secret must fail;
#      a real solved challenge still passes.
curl -s -X PUT "$BASE/api/zones/$ZID_A" -H "$AUTH_A" -H 'Content-Type: application/json' -d '{"under_attack":true}' >/dev/null
cat > /tmp/sbcloud-sec-clear.js <<EOF
const crypto = require('node:crypto');
(async () => {
  const base = process.argv[2];
  const ts = String(Date.now());
  const sig = crypto.createHash('sha256').update(ts + ':sbcloud-clearance').digest('hex').slice(0, 32);
  const forged = encodeURIComponent(ts + '.' + sig);
  const r1 = await fetch(base + '/p/seczone-a-$SEC_TAG-local/', { headers: { Cookie: 'sbcloud_clearance=' + forged } });
  console.log('FORGED_CLEAR=' + r1.status);
  const r2 = await fetch(base + '/p/seczone-a-$SEC_TAG-local/', { headers: { 'X-SB-Challenge': 'solved' } });
  console.log('SOLVED_STATUS=' + r2.status + ' SETCOOKIE=' + (r2.headers.get('set-cookie') || ''));
  const ck = (r2.headers.get('set-cookie') || '').split(';')[0];
  const r3 = await fetch(base + '/p/seczone-a-$SEC_TAG-local/', { headers: { Cookie: ck } });
  console.log('REAL_CLEAR=' + r3.status);
})();
EOF
CLEAR_SEC=$(node /tmp/sbcloud-sec-clear.js "$BASE")
echo "$CLEAR_SEC" | grep -q 'FORGED_CLEAR=403' && report "clearance: cookie forged with old fallback secret -> 403" 0 || report "clearance: forged cookie ($CLEAR_SEC)" 1
echo "$CLEAR_SEC" | grep -q 'SOLVED_STATUS=200' && report "clearance: solved challenge passes (200)" 0 || report "clearance: solved challenge ($CLEAR_SEC)" 1
echo "$CLEAR_SEC" | grep -q 'REAL_CLEAR=200' && report "clearance: real clearance cookie passes (200)" 0 || report "clearance: real cookie ($CLEAR_SEC)" 1
curl -s -X PUT "$BASE/api/zones/$ZID_A" -H "$AUTH_A" -H 'Content-Type: application/json' -d '{"under_attack":false}' >/dev/null

# S17. Error responses carry no stack trace and no secret.
ERR404=$(curl -s "$BASE/api/does-not-exist" -H "$AUTH_A")
need_not "errors: 404 body has no stack trace" "$ERR404" 'stack'
if [ -n "${JWT_SECRET:-}" ]; then need_not "errors: 404 body has no JWT secret" "$ERR404" "$JWT_SECRET"; fi
ERRBAD=$(curl -s -X POST "$BASE/api/auth/login" -H 'Content-Type: application/json' -d '{bad json')
need_not "errors: bad-JSON 400 body has no stack trace" "$ERRBAD" 'stack'

# S18. Email header injection: CRLF in to/subject rejected.
MAIL_INJ=$(curl -s -X POST "$BASE/api/email/send" -H "$AUTH_A" -H 'Content-Type: application/json' -d '{"to":"a@b.c\r\nBcc: victim@x.y","subject":"hi","text":"x"}')
need "email: CRLF in recipient rejected" "$MAIL_INJ" '"ok":false'

# S19. Proxy worker isolation: B's worker must not run on A's zone.
W_B_ROUTE=$(curl -s -X POST "$BASE/api/workers" -H "$AUTH_B" -H 'Content-Type: application/json' --data '{"name":"sec-worker-b-route-'"$SEC_TAG"'","script":"async function fetch(req, env) { return new Response('"'"'from-B-worker'"'"'); }","routes":["/sec-hello"]}')
need "sec setup: B worker with /sec-hello route created" "$W_B_ROUTE" '"ok":true'
PROXY_B_ON_A=$(curl -s "$BASE/p/seczone-a-$SEC_TAG-local/sec-hello")
need_not "proxy isolation: B worker does not answer on A zone" "$PROXY_B_ON_A" 'from-B-worker'
W_A_ROUTE=$(curl -s -X POST "$BASE/api/workers" -H "$AUTH_A" -H 'Content-Type: application/json' --data '{"name":"sec-worker-a-'"$SEC_TAG"'-route","script":"async function fetch(req, env) { return new Response('"'"'from-A-worker'"'"'); }","routes":["/sec-hello-a"]}')
need "sec setup: A worker with /sec-hello-a route created" "$W_A_ROUTE" '"ok":true'
PROXY_A_ON_A=$(curl -s "$BASE/p/seczone-a-$SEC_TAG-local/sec-hello-a")
need "proxy isolation: A worker still answers on A zone" "$PROXY_A_ON_A" 'from-A-worker'

echo "----"
echo "SECURITY E2E: $PASS passed, $FAIL failed"
echo "$PASS $FAIL" > "$SEC_COUNTS"
[ "$FAIL" = "0" ]
