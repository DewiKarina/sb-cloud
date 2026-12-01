# SB Cloud — E2E Report (Backend + Keamanan + Dashboard)

Tes: `bash test/e2e.sh` (menjalankan backend + origin palsu + server DNS,
semua skenario lewat curl; seksi 35 memanggil `test/security-e2e.sh` dan
`test/dashboard-check.js` sehingga satu perintah ini adalah satu-satunya
sumber angka total laporan).

## Hasil: 502 passed, 0 failed

Run hijau penuh terakhir: **2026-12-02 03:52 WIB** (run5), di salinan terisolasi
`/tmp/sbcloud-verify` dari repo kanonis saat itu, dengan port acak per run
(backend 31713, origin 18036, slow-origin 18822, echo 19579, Spectrum 19803,
DNS 15889, SMTP 12896, inbound 12968, nomail 31802, Pebble 14017/15443,
dashboard-check 32020) supaya tidak bertabrakan dengan run tim lain yang
hidup bersamaan. Perintah: `PORT=31713 ORIGIN_PORT=18036 SMTP_PORT_TEST=12896
INBOUND_PORT_TEST=12968 bash test/e2e.sh` — durasi ~2,5 menit, exit 0.

Konfirmasi independen kedua: **2026-12-02 ~04:00 WIB** (run6, tim backend
hardening), salinan terisolasi `/tmp/sbcloud-clean` dari repo kanonis saat
itu (dibangun `test/build-clean-copy.sh`: port tetap tapi unik per run +
prefix `/tmp` sendiri + path backend absolut supaya pola `pkill` run lain
tidak mengenai salinan ini) — backend 3140, origin 18096, slow-origin
18097, echo 19096, Spectrum 19097, SMTP 12550, inbound 12551, nomail
3141, dashboard-check 3142, DNS 5355, Pebble 14102/15102 — hasil sama:
**502 passed, 0 failed, exit 0** (133 utama + 130 keamanan + 239
dashboard). Dua run hijau independen dari dua salinan berbeda memastikan
angka 502/0 bukan kebetulan satu run.

| Suite | Passed | Failed |
|---|---|---|
| Utama (`test/e2e.sh` seksi 1–34) | 133 | 0 |
| Keamanan (`test/security-e2e.sh`, seksi 35) | 130 | 0 |
| Dashboard (`test/dashboard-check.js`, seksi 35) | 239 | 0 |
| **Total** | **502** | **0** |

> Catatan angka lama: laporan sebelumnya menulis 79, padahal asersi lama yang
> sebenarnya ada adalah 80 (tes 72 register domain kini terbelah dua: 72
> `admin_only` + 73 `registrar_not_configured`; plus 1 tes baru `next_steps`
> di 77). Total baru 502 = 133 utama (81 dari suite lama + 52 dari seksi
> 24–34: WS DO, hibernasi, cron, restart, lockout, DNS, email, ACME) + 130
> keamanan + 239 dashboard.

## Tabel utama — tes 1–133 (`test/e2e.sh` seksi 1–34)

### Seksi 1. health

| # | Skenario | Bukti |
|---|----------|-------|
| 1 | health ok | `GET /health` -> `{"ok":true}` |
### Seksi 2. auth

| # | Skenario | Bukti |
|---|----------|-------|
| 2 | signup returns token | `POST /api/auth/signup` -> `ok:true` + JWT |
| 3 | me returns user | `GET /api/auth/me` -> email user |
| 4 | admin seed login | `POST /api/auth/login` admin@test.local -> `ok:true` |
### Seksi 3. zone

| # | Skenario | Bukti |
|---|----------|-------|
| 5 | zone created | `POST /api/zones` test.local -> `ok:true` |
| 6 | test-origin reachable | `POST /api/zones/:id/test-origin` -> `reachable:true` |
### Seksi 4. DNS

| # | Skenario | Bukti |
|---|----------|-------|
| 7 | DNS A record | `POST .../dns` A 127.0.0.1 -> `ok:true` |
| 8 | DNS A invalid rejected | A `not-an-ip` -> `ok:false` |
| 9 | apex CNAME rejected | CNAME `@` -> `apex_cname_rejected` |
| 10 | subdomain CNAME ok | CNAME www -> `ok:true` |
### Seksi 5. WAF SQLi -> 403 (managed ruleset)

| # | Skenario | Bukti |
|---|----------|-------|
| 11 | WAF SQLi blocked 403 | `GET /p/test-local/?id=1' OR '1'='1` -> 403 |
| 12 | custom rule blocks /admin | rule path starts_with /admin -> 403 |
### Seksi 6. Rate limit 10/min on /login -> 429

| # | Skenario | Bukti |
|---|----------|-------|
| 13 | rate limit 429 after 10 req | 11 req ke /login -> 429 |
| 14 | 429 has Retry-After header | header `Retry-After: 60` ada |
### Seksi 7. Cache: MISS -> HIT -> purge -> MISS

| # | Skenario | Bukti |
|---|----------|-------|
| 15 | cache first MISS | `CF-Cache-Status: MISS` (style.css) |
| 16 | cache second HIT | `CF-Cache-Status: HIT` |
| 17 | purge everything | `POST .../purge {everything:true}` -> `ok:true` |
| 18 | cache MISS after purge | `CF-Cache-Status: MISS` lagi |
### Seksi 8. Worker responds before origin

| # | Skenario | Bukti |
|---|----------|-------|
| 19 | worker created | `POST /api/workers` -> `ok:true` |
| 20 | worker answers /hello | `GET /p/test-local/hello` -> `hello from worker` (origin tidak kena hit) |
| 21 | worker logs endpoint | `GET /api/workers/:id/logs` -> `ok:true` |
### Seksi 9. Pages

| # | Skenario | Bukti |
|---|----------|-------|
| 22 | page created | `POST /api/pages` sample -> `ok:true` |
| 23 | page served at /sites/sample/ | body `Sample Page` |
| 24 | page _redirects applied | `GET /sites/sample/old` -> 301 |
### Seksi 10. KV + D1 + Queue (consumer worker proves delivery)

| # | Skenario | Bukti |
|---|----------|-------|
| 25 | KV put/get | `PUT /api/kv/ns1/greeting` -> `value:"hi"` |
| 26 | D1 query works | INSERT -> `changes:1` |
| 27 | D1 select returns row | SELECT -> `name:"a"` |
| 28 | queue consumer ran (log has consumed) | worker log berisi `consumed:{"job":"email",...}` |
### Seksi 11. Analytics from real logs

| # | Skenario | Bukti |
|---|----------|-------|
| 29 | analytics has requests | `GET .../analytics` -> `requests` terisi dari log nyata |
| 30 | log explorer returns rows | `GET .../logs` -> array `logs` |
### Seksi 12. DNS server answers from DB (TCP: this VM sandbox blocks UDP loopback with EPERM, so +tcp is used; UDP works on a normal host)

| # | Skenario | Bukti |
|---|----------|-------|
| 31 | DNS server answers A from DB | `dig +tcp @127.0.0.1 -p 5353 test.local A` -> `127.0.0.1` |
### Seksi 13. R2-like storage + presign

| # | Skenario | Bukti |
|---|----------|-------|
| 32 | bucket created | `POST /api/buckets` files -> `ok:true` |
| 33 | object uploaded | `POST .../objects` hello.txt -> `ok:true` |
| 34 | presigned download works | `GET /o/files/hello.txt?token=...` -> `hello storage` |
### Seksi 14. Durable Object state

| # | Skenario | Bukti |
|---|----------|-------|
| 35 | DO state write | `POST /api/do/counter/obj1` -> `value:42` |
| 36 | DO state read | `GET /api/do/counter/obj1?key=count` -> `value:42` |
### Seksi 15. Dashboard served from / + change-password + edges + bot score

| # | Skenario | Bukti |
|---|----------|-------|
| 37 | dashboard / returns HTML | `GET /` -> 200 `text/html`, body berisi `SB Cloud` |
| 38 | dashboard /app.js 200 | `GET /app.js` -> 200 |
| 39 | change-password ok | `POST /api/auth/change-password` -> `{"changed":true}` |
| 40 | login with new password | login `UserPass456!` -> `ok:true` |
| 41 | change-password wrong current rejected | `invalid_credentials` |
| 42 | edges list has local node | `GET /api/edges` -> `"id":"local"`, region `ID-Jakarta` |
| 43 | edges label is multi-region (3 lokasi) | meta `label: "multi-region (3 lokasi)"` |
| 44 | edge probe returns latency | `POST /api/edges/local/probe` -> `"latency_ms":172` |
| 45 | log rows carry bot_score | log `bot_score: 85` (UA browser normal) |
| 46 | log rows carry edge_id | log `"edge_id":"local"` |
### Seksi 16. Bot score custom rule on its own zone (curl UA scores ~25 < 30 -> blocked)

| # | Skenario | Bukti |
|---|----------|-------|
| 47 | bot_score rule blocks curl UA (< 30) | rule `bot_score < 30` -> curl `403` |
| 48 | bot_score rule allows normal browser UA | UA Chrome + Accept-Language -> `200` |
### Seksi 17. Waiting Room: max_concurrent=1, two simultaneous /slow requests -> one 200, one 503 + queue cookie; retry with token -> 200

| # | Skenario | Bukti |
|---|----------|-------|
| 49 | waiting-room config saved | `POST .../waiting-room` -> `"max_concurrent":1` |
| 50 | waiting room: 1 admitted + 1 queued (200 + 503) | 2 req bersamaan ke /slow (2 dtk) -> `200 + 503` |
| 51 | waiting room: queued visitor got sbcloud_queue token cookie | cookie `sbcloud_queue` disetel di respons 503 |
| 52 | waiting room: front-of-queue token admitted on retry | retry dengan cookie token (kedua file cookie dicoba) -> `200` |
| 53 | waiting room: queue drained after token admission | `GET .../waiting-room` -> `"queued_count":0` |
### Seksi 18. Pool failover: dead origin + live origin -> 200 from the live one

| # | Skenario | Bukti |
|---|----------|-------|
| 54 | failover: dead origin skipped, live origin answers | pool [127.0.0.1:9999 mati, origin hidup] -> `Hello Origin` |
| 55 | smart-routing returns routes | `GET .../smart-routing` -> `"routes":[...]` |
| 56 | smart-routing picks a selected origin | `"selected_origin":"127.0.0.1:18080"` (latency rata-rata 14 ms) |
### Seksi 19. Attack: 50 req/s at one path -> rate limit/challenge; normal request on another zone still 200

| # | Skenario | Bukti |
|---|----------|-------|
| 57 | attack 50 req/s -> limited (429/403, got 403) | 50 req ke /attack (limit 5/menit) -> terakhir `403` (auto-ban setelah 3x rate-limit) |
| 58 | normal request (other zone, normal UA) still 200 during attack | zona lain, UA normal, path lain -> `200` |
| 59 | ddos-events lists rate-limit/auto-ban events | `GET .../ddos-events` -> event `rate-limit` dari log nyata |
| 60 | ip-reputation refresh returns honest status | `POST .../ip-reputation/refresh` -> `refreshed:true`, 1000 entri dari daftar publik ipsum |
### Seksi 20. Proof-of-work challenge: wrong nonce -> 400, valid nonce -> 200 + clearance

| # | Skenario | Bukti |
|---|----------|-------|
| 61 | challenge verify wrong nonce -> 400 | `invalid_nonce` |
| 62 | challenge verify valid nonce -> 200 valid:true | `{"valid":true, "bot_score":87}` + cookie clearance |
| 63 | challenge widget.js -> 200 | `GET /api/challenge/widget.js` -> `application/javascript` |
### Seksi 21. Tiered cache: purge -> MISS -> HIT (L1) -> fill L1 with 101 paced URLs -> re-request original -> HIT (L2)

| # | Skenario | Bukti |
|---|----------|-------|
| 64 | tiered cache first MISS | `CF-Cache-Status: MISS` |
| 65 | tiered cache second hit is L1 | header `X-SB-Cache-Tier: l1` |
| 66 | tiered cache after L1 eviction hit is L2 | 101 URL berbeda -> `X-SB-Cache-Tier: l2` |
| 67 | cache-stats records L1+L2 hits | `hits_l1: 2, hits_l2: 1` (counter nyata) |
### Seksi 22. Spectrum TCP forward: echo server on 19090 via listen port 19091

| # | Skenario | Bukti |
|---|----------|-------|
| 68 | spectrum proxy created | `POST /api/spectrum` -> `"status":"running"` |
| 69 | spectrum TCP forward echoes | `ping-spectrum` lewat port Spectrum -> echo kembali |
| 70 | spectrum proxy deleted | `DELETE /api/spectrum/:id` -> `{"deleted":true}` (dulu gagal + bocor hash — diperbaiki, lihat §Bug) |
### Seksi 23. Domains + SSL (honest errors, no registrar claim)

| # | Skenario | Bukti |
|---|----------|-------|
| 71 | domains check example.com not available | `GET /api/domains/check?name=example.com` -> `"available":false` (DNS + catatan whois tidak tersedia) |
| 72 | domains register as regular user -> 403 admin_only | `POST /api/domains/register` token user biasa -> `403 admin_only` |
| 73 | domains register as admin without registrar key -> registrar_not_configured | token admin, tanpa REGISTRAR_API_URL -> `registrar_not_configured` |
| 74 | domains list ok | `GET /api/domains` -> `ok:true` |
| 75 | ssl status ok | `GET .../ssl/status` -> `ok:true` |
| 76 | ssl issue for non-public domain -> honest domain_not_public (+ certbot guide) | `POST .../ssl/issue` domain `.test` -> `400 domain_not_public` + `next_steps` panduan certbot |
| 77 | ssl issue error carries next_steps | respons error berisi `next_steps` (bukan sekadar kode) |
| 78 | ssl self-signed labelled honestly | issuer `self-signed (bukan Let's Encrypt)` |
| 79 | ssl status after self-signed shows issuer | status `active`, issuer self-signed |
| 80 | managed-rules refresh reloads crs.json | `{"refreshed":true, "rulesets":["rce","sqli","ssrf","traversal","xss"]}` |
| 81 | managed-rules lists CRS rulesets incl. ssrf | ruleset baru `ssrf` ikut tampil (dari file, bukan hardcode) |
### Seksi 24. Durable Objects WebSocket room: broadcast ke klien lain, TIDAK echo ke pengirim

| # | Skenario | Bukti |
|---|----------|-------|
| 82 | WS DO room: pesan A sampai ke B | klien WS Node murni: A kirim `hello-from-A`, B terima (`ws://.../ws/do/chat/room1`) |
| 83 | WS DO room: TIDAK echo ke pengirim A | A tidak menerima pesannya sendiri |
| 84 | WS DO room: pesan TIDAK bocor ke room2 | klien di `room2` tidak menerima pesan `room1` |
### Seksi 25. Hibernasi DO: state ditulis, dibiarkan idle 10 detik tanpa koneksi/request

| # | Skenario | Bukti |
|---|----------|-------|
| 85 | DO hibernation: state write before idle | `POST /api/do/chat/hiber1` tulis `count=7` |
| 86 | DO hibernation: state sama setelah idle 10 detik | `GET ...?key=count` setelah idle 10 dtk -> `value:7` |
### Seksi 26. Cron worker */1 menit: buat worker cron, tunggu sampai jadwal berikutnya tiba

| # | Skenario | Bukti |
|---|----------|-------|
| 87 | cron worker created (cron * * * * *) | `POST /api/workers` worker cron `* * * * *` -> `ok:true` |
| 88 | cron worker fired within ~110s (log: cron trigger fired) | polling log tiap 5 dtk (maks 110 dtk) -> `cron trigger fired` |
| 89 | cron worker finished with status 200 | log `cron finished with status 200` |
| 90 | cron worker script executed (console.log marker in logs) | log berisi marker `cron-tick-ok` dari `console.log` worker |
### Seksi 27. Hibernasi penuh: matikan backend (actor keluar dari memori), nyalakan lagi

| # | Skenario | Bukti |
|---|----------|-------|
| 91 | backend restart ok (health after restart) | backend dimatikan + dinyalakan lagi, `/health` -> `{"ok":true}` |
| 92 | DO state survives backend restart (hibernation) | `GET .../hiber1?key=count` setelah restart -> `value:7` (SQLite persisten) |
### Seksi 28. Login brute-force lockout (email login only — no OAuth/MFA/reset here):

| # | Skenario | Bukti |
|---|----------|-------|
| 93 | login brute-force: 6th attempt after 5 fails -> 429 | 5x login salah lalu ke-6 -> `429` |
| 94 | login brute-force: 429 code is too_many_attempts | body error `code:"too_many_attempts"` |
| 95 | login brute-force: 429 carries Retry-After header | header `Retry-After` ada |
| 96 | login brute-force: correct password still 429 while locked | kata sandi benar saat terkunci tetap `429` (lockout per-email) |
| 97 | login brute-force: correct login works after lockout expires | setelah jendela lockout (5 dtk di tes) login benar -> `200` |
| 98 | login unknown email -> same 401 invalid_credentials (no enumeration) | email tak dikenal -> `401 invalid_credentials` (sama seperti kata sandi salah) |
### Seksi 29. DNS unit test (handleDnsQuery langsung, tanpa socket) + probe UDP mentah

| # | Skenario | Bukti |
|---|----------|-------|
| 99 | dns unit: handleDnsQuery A/AAAA/CNAME-chain/TXT/NXDOMAIN/unsupported | `node test/dns-unit.js`: semua kasus -> jawaban benar dari DB |
| 100 | dns udp probe: send ok OR sandbox EPERM recorded honestly | `node test/dns-udp-probe.js`: UDP loopback diblokir sandbox (`EPERM`) — dicatat jujur, bukan gagal diam-diam |
| 101 | dig UDP @5353 times out in this sandbox (EPERM), TCP is the working path | `dig` UDP timeout (sandbox), TCP jalan |
| 102 | dns-server on port 53 (sudo): TCP answers A from DB | `dig +tcp @127.0.0.1 -p 53 test.local A` -> `127.0.0.1` (cabang sudo; skip bila sudo tidak ada) |
| 103 | dig UDP @53 also times out in this sandbox (EPERM, not a port-53 bug) | UDP @53 timeout karena sandbox, bukan karena server |
### Seksi 30. Email nyata via relay palsu lokal (fake SMTP :12525) + DKIM + forward.

| # | Skenario | Bukti |
|---|----------|-------|
| 104 | email status configured:true + relay host | `GET /api/email/status` -> `configured:true`, relay fake SMTP tes |
| 105 | email status shows inbound SMTP port | `"inbound_smtp_port":12526` (port tes; di salinan run5: 12968) |
| 106 | email verify: connected + AUTH PLAIN ok | `POST /api/email/verify` -> `connected:true` |
| 107 | email verify reports auth_method PLAIN | `"auth_method":"PLAIN"` |
| 108 | email send via relay -> sent:true | `POST /api/email/send` -> `{"sent":true}` |
| 109 | email send reports dkim_signed:true | respons send berisi `dkim_signed:true` |
| 110 | fake relay captured the message (rcpt + subject + body) | fake SMTP mencatat `rcpt` + `subject` + `body` |
| 111 | captured message carries DKIM-Signature header | pesan tertangkap berisi header `DKIM-Signature` |
| 112 | DKIM signature on captured message verifies (RSA-SHA256) | verifikasi `openssl dgst -verify` -> `Verified OK` |
| 113 | inbound SMTP accepts routed mail (250 forwarded) | kirim mentah ke inbound -> `250 forwarded` |
| 114 | forwarded mail reached relay with destination as To | relay menerima pesan dengan `To` = tujuan |
| 115 | forwarded mail keeps original subject + body | subject + body asli utuh |
| 116 | forwarded mail stamped X-SB-Forwarded-For | header `X-SB-Forwarded-For` ada |
| 117 | email forwards log records status forwarded | `GET /api/email/forwards` -> `status:"forwarded"` |
| 118 | inbound SMTP rejects unknown recipient (550 no route) | penerima tanpa route -> `550 no route` |
| 119 | email status without SMTP env -> configured:false (honest) | instance kedua tanpa SMTP -> `configured:false` |
| 120 | email send without SMTP env -> 503 smtp_not_configured | `503 smtp_not_configured` (tidak pura-pura terkirim) |
| 121 | email verify without SMTP env -> 503 smtp_not_configured | `503 smtp_not_configured` |
### Seksi 31. ACME staging: issuance sungguhan dicoba ke Let's Encrypt staging untuk

| # | Skenario | Bukti |
|---|----------|-------|
| 122 | acme staging attempt: honest failure code + next_steps (validation failed or unreachable) | `POST .../ssl/issue` (staging) -> kode gagal jujur + `next_steps`, bukan 500 |
| 123 | acme staging failure stored as last_error in ssl/status | `GET .../ssl/status` -> `last_error` terisi |
### Seksi 32. ACME challenge serving langsung: token yang tersimpan di

| # | Skenario | Bukti |
|---|----------|-------|
| 124 | acme-challenge route serves stored key authorization | `GET /.well-known/acme-challenge/:token` -> key authorization tersimpan |
| 125 | acme-challenge unknown token -> 404 challenge_not_found | token tak dikenal -> `404 challenge_not_found` |
### Seksi 33. DoH dns-check (alternatif saat port 53 tidak terekspos, mis. Railway).

| # | Skenario | Bukti |
|---|----------|-------|
| 126 | dns-check via DoH (dns.google) answers for example.com | `GET .../dns-check` -> jawaban DoH `dns.google` untuk `example.com` |
### Seksi 34. ACME penuh lawan Pebble (CA lokal): issuance + challenge validation

| # | Skenario | Bukti |
|---|----------|-------|
| 127 | backend restart with Pebble ACME env ok | backend restart dengan `ACME_DIRECTORY_URL` Pebble, `/health` ok |
| 128 | acme Pebble: certificate issued (HTTP-01 validated by real CA) | `POST .../ssl/issue` vs Pebble -> sertifikat terbit (HTTP-01 tervalidasi CA lokal) |
| 129 | acme Pebble: issuer labelled as local test CA | issuer dilabeli `local test CA` (bukan Let's Encrypt) |
| 130 | acme Pebble: ssl/status active + auto_renew | `ssl/status` -> `active`, `auto_renew:true` |
| 131 | acme Pebble: validation authority fetched challenge token from this server (forwarder log, 3 hits) | log forwarder mencatat 3x fetch challenge oleh Pebble |
| 132 | acme Pebble: cert.pem on disk, issued by Pebble CA | `backend/data/certs/.../cert.pem` ada, issuer Pebble CA |
| 133 | acme Pebble: renew re-issues certificate | expiry dipalsukan +10 hari, renew -> sertifikat baru terbit |

## Tabel keamanan — tes 134–263 (`test/security-e2e.sh`)

Dijalankan melawan backend live yang sama (seksi 35). 130 passed, 0 failed.

### Setup — pengguna + token

| # | Skenario | Bukti |
|---|----------|-------|
| 134 | sec users: A signup returns token | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 135 | sec users: B signup returns token | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 136 | sec users: admin login works | PASS — `test/security-e2e.sh` run 2026-12-02 |
### S1. Brute force login: lockout is PER-EMAIL (5 failures lock the account

| # | Skenario | Bukti |
|---|----------|-------|
| 137 | brute force: 6th wrong login from one IP -> 429 | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 138 | brute force: correct login from locked IP still 429 | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 139 | brute force: same account locked from another IP too (per-email lockout) -> 429 | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 140 | brute force: a different account from another IP still logs in (200) | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 141 | brute force: 429 carries Retry-After | PASS — `test/security-e2e.sh` run 2026-12-02 |
### S2. Brute force change-password: lockout is PER-USER (5 wrong current

| # | Skenario | Bukti |
|---|----------|-------|
| 142 | brute force: 6th wrong change-password -> 429 | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 143 | brute force: correct change-password for locked user from another IP still 429 | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 144 | brute force: fresh user D signup returns token | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 145 | brute force: correct change-password for a different user still works | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 146 | brute force: login with new password works | PASS — `test/security-e2e.sh` run 2026-12-02 |
### S3. Private endpoints without any token -> 401 (zones, DNS, workers

| # | Skenario | Bukti |
|---|----------|-------|
| 147 | sec setup: A zone created | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 148 | no token: GET /api/zones -> 401 | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 149 | no token: GET /api/zones/f55f99543487be511a08e0ce -> 401 | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 150 | no token: GET /api/zones/f55f99543487be511a08e0ce/dns -> 401 | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 151 | no token: GET /api/zones/f55f99543487be511a08e0ce/logs -> 401 | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 152 | no token: GET /api/workers -> 401 | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 153 | no token: GET /api/buckets -> 401 | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 154 | no token: GET /api/kv-namespaces -> 401 | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 155 | no token: GET /api/d1 -> 401 | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 156 | no token: GET /api/queues -> 401 | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 157 | no token: GET /api/pages -> 401 | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 158 | no token: GET /api/settings -> 401 | PASS — `test/security-e2e.sh` run 2026-12-02 |
### S4. Cross-user zone isolation: B cannot see/touch A's zone at all (404

| # | Skenario | Bukti |
|---|----------|-------|
| 159 | cross-user: B GET A zone -> 404 | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 160 | cross-user: B GET A zone DNS -> 404 | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 161 | cross-user: B GET A zone logs -> 404 | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 162 | cross-user: B POST DNS into A zone -> 404 | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 163 | cross-user: B DELETE A zone -> 404 | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 164 | cross-user: B zone list does not contain A zone | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 165 | cross-user: A zone still exists for A | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 166 | sec setup: B zone created | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 167 | cross-user: A GET B zone -> 404 | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 168 | admin can still read any zone (200) | PASS — `test/security-e2e.sh` run 2026-12-02 |
### S5. Cross-user isolation for workers / buckets / D1 / KV / queues / pages.

| # | Skenario | Bukti |
|---|----------|-------|
| 169 | sec setup: A worker created | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 170 | cross-user: B GET A worker -> 404 | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 171 | cross-user: B GET A worker logs -> 404 | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 172 | cross-user: B worker list does not contain A worker | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 173 | sec setup: A bucket created | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 174 | cross-user: B list A bucket objects -> 404 | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 175 | sec setup: A object uploaded | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 176 | cross-user: B upload into A bucket -> 404 | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 177 | sec setup: A D1 created | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 178 | cross-user: B query A D1 -> 404 | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 179 | sec setup: A KV namespace created | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 180 | cross-user: B PUT into A KV namespace -> 404 | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 181 | sec setup: A queue created | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 182 | cross-user: B send into A queue -> 404 | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 183 | sec setup: A page created | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 184 | cross-user: B list A page deployments -> 404 | PASS — `test/security-e2e.sh` run 2026-12-02 |
### S6. Signup can never create an admin (even with role=admin in the body).

| # | Skenario | Bukti |
|---|----------|-------|
| 185 | signup with role=admin in body still creates account | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 186 | signup role is user, not admin | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 187 | signup response does not claim admin | PASS — `test/security-e2e.sh` run 2026-12-02 |
### S7. Secrets never appear in the server log.

| # | Skenario | Bukti |
|---|----------|-------|
| 188 | secret leak: JWT_SECRET value absent from server log | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 189 | secret leak: admin password absent from server log | PASS — `test/security-e2e.sh` run 2026-12-02 |
### S8. Registrar API key: admin-only to save, never returned by /api/settings.

| # | Skenario | Bukti |
|---|----------|-------|
| 190 | admin can save registrar key | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 191 | settings as user does not leak registrar API key | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 192 | settings as admin does not leak registrar API key either | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 193 | registrar-key save as non-admin -> 403 | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 194 | domain register as non-admin -> 403 | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 195 | domain register as admin without registrar URL -> registrar_not_configured | PASS — `test/security-e2e.sh` run 2026-12-02 |
### S9. Security headers on all responses + strict CORS.

| # | Skenario | Bukti |
|---|----------|-------|
| 196 | headers: / has Content-Security-Policy | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 197 | headers: / has Strict-Transport-Security | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 198 | headers: / has X-Content-Type-Options: nosniff | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 199 | headers: / has X-Frame-Options: DENY | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 200 | headers: / has Referrer-Policy | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 201 | headers: /api/health has Content-Security-Policy | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 202 | headers: /api/health has Strict-Transport-Security | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 203 | headers: /api/health has X-Content-Type-Options: nosniff | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 204 | headers: /api/health has X-Frame-Options: DENY | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 205 | headers: dashboard CSP is strict (script-src 'self') | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 206 | headers: dashboard CSP has no unsafe-inline | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 207 | headers: /sites/ user content CSP allows publisher inline scripts | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 208 | headers: /sites/ CSP still forbids framing | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 209 | CORS: evil origin gets no ACAO header | PASS — `test/security-e2e.sh` run 2026-12-02 |
### S10. D1 console guard: destructive / multi-statement SQL blocked, legit SQL works.

| # | Skenario | Bukti |
|---|----------|-------|
| 210 | sec setup: guard D1 created | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 211 | D1 guard: DROP TABLE blocked | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 212 | D1 guard: DROP DATABASE blocked | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 213 | D1 guard: DELETE without WHERE blocked | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 214 | D1 guard: multi-statement blocked | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 215 | D1 guard: sqlite_master blocked | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 216 | D1 guard: PRAGMA blocked | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 217 | D1 guard: ALTER TABLE blocked | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 218 | D1 guard: TRUNCATE blocked | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 219 | D1 guard: DELETE with WHERE allowed to run (table missing -> sql_error, not blocked) | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 220 | D1 guard: legit CREATE works | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 221 | D1 guard: legit INSERT works | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 222 | D1 guard: legit SELECT works | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 223 | D1 guard: import with DROP TABLE blocked | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 224 | injection: DNS content with SQLi payload rejected | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 225 | injection: DNS table intact after payload | PASS — `test/security-e2e.sh` run 2026-12-02 |
### S11. Worker sandbox: require/process rejected at deploy, infinite loop

| # | Skenario | Bukti |
|---|----------|-------|
| 226 | sandbox: worker with require('fs') rejected at deploy | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 227 | sandbox: worker reading process.env rejected at deploy | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 228 | sec setup: loop worker created | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 229 | sandbox: while(true) worker fails (timeout), not hangs server | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 230 | sandbox: loop worker test returned in under 10s | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 231 | sandbox: server alive after loop worker | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 232 | sec setup: SSRF worker created | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 233 | sandbox: worker fetch to 127.0.0.1 blocked | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 234 | sandbox: worker fetch to 169.254.169.254 blocked | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 235 | sandbox: legit worker still runs | PASS — `test/security-e2e.sh` run 2026-12-02 |
### S12. Pages zip slip: ../ entry rejected, symlink entry skipped.

| # | Skenario | Bukti |
|---|----------|-------|
| 236 | zip slip: ../ entry rejected (400) | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 237 | zip slip: no file escaped the upload dir | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 238 | zip slip: page with symlink entry still created | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 239 | zip slip: symlinked file not deployed | PASS — `test/security-e2e.sh` run 2026-12-02 |
### S13. Input validation: weak/long/bad inputs rejected, unknown ids 404.

| # | Skenario | Bukti |
|---|----------|-------|
| 240 | validation: signup password < 8 rejected | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 241 | validation: signup bad email rejected | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 242 | validation: signup password > 128 rejected | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 243 | validation: zone bad domain rejected | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 244 | validation: bucket bad name rejected | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 245 | validation: unknown zone id -> 404 | PASS — `test/security-e2e.sh` run 2026-12-02 |
### S14. Durable Objects: WS room requires auth + owner; REST state is per-owner.

| # | Skenario | Bukti |
|---|----------|-------|
| 246 | sec setup: A DO state written | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 247 | cross-user: B GET A DO object -> 404 | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 248 | WS DO: no token -> not connected | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 249 | WS DO: owner token -> connected | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 250 | WS DO: other user token -> not connected to A room | PASS — `test/security-e2e.sh` run 2026-12-02 |
### S15. Presigned URL forgery with the old fallback secret must fail.

| # | Skenario | Bukti |
|---|----------|-------|
| 251 | presign: token forged with old fallback secret -> 403 | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 252 | presign: real presigned URL still works | PASS — `test/security-e2e.sh` run 2026-12-02 |
### S16. Clearance cookie forgery with the old fallback secret must fail;

| # | Skenario | Bukti |
|---|----------|-------|
| 253 | clearance: cookie forged with old fallback secret -> 403 | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 254 | clearance: solved challenge passes (200) | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 255 | clearance: real clearance cookie passes (200) | PASS — `test/security-e2e.sh` run 2026-12-02 |
### S17. Error responses carry no stack trace and no secret.

| # | Skenario | Bukti |
|---|----------|-------|
| 256 | errors: 404 body has no stack trace | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 257 | errors: 404 body has no JWT secret | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 258 | errors: bad-JSON 400 body has no stack trace | PASS — `test/security-e2e.sh` run 2026-12-02 |
### S18. Email header injection: CRLF in to/subject rejected.

| # | Skenario | Bukti |
|---|----------|-------|
| 259 | email: CRLF in recipient rejected | PASS — `test/security-e2e.sh` run 2026-12-02 |
### S19. Proxy worker isolation: B's worker must not run on A's zone.

| # | Skenario | Bukti |
|---|----------|-------|
| 260 | sec setup: B worker with /sec-hello route created | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 261 | proxy isolation: B worker does not answer on A zone | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 262 | sec setup: A worker with /sec-hello-a route created | PASS — `test/security-e2e.sh` run 2026-12-02 |
| 263 | proxy isolation: A worker still answers on A zone | PASS — `test/security-e2e.sh` run 2026-12-02 |

## Tabel dashboard — tes 264–502 (`test/dashboard-check.js`)

Menjalankan backend tesnya sendiri (port acak per run, DB sementara), lalu
memeriksa: aset statis, konsistensi statis `app.js` <-> route backend (semua
path literal dicocokkan ke `backend/src/routes/*.js`), semua endpoint yang
dipakai tiap halaman (live, dengan token), form ganti kata sandi (11 kasus),
tidak ada login Google/OAuth/MFA/lupa-kata-sandi, dan CSS responsif 390px.
239 passed, 0 failed, 0 NOTE — sama persis baik standalone maupun lewat
`bash test/e2e.sh` seksi 35.

### Fase 1 — cek statis

| # | Skenario | Bukti |
|---|----------|-------|
| 264 | ROUTES terdaftar (23 route) — (overview), login, signup, dns, ssl, security, caching, rules, analytics, workers, pages, storage, data, queues, lb, access, email, settings, edges, routing, domains, waiting-room, spectrum | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 265 | render function ada: renderOverview (#/) | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 266 | render function ada: renderLogin (#/login) | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 267 | render function ada: renderSignup (#/signup) | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 268 | render function ada: renderDNS (#/dns) | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 269 | render function ada: renderSSL (#/ssl) | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 270 | render function ada: renderSecurity (#/security) | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 271 | render function ada: renderCaching (#/caching) | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 272 | render function ada: renderRules (#/rules) | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 273 | render function ada: renderAnalytics (#/analytics) | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 274 | render function ada: renderWorkers (#/workers) | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 275 | render function ada: renderPages (#/pages) | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 276 | render function ada: renderStorage (#/storage) | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 277 | render function ada: renderData (#/data) | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 278 | render function ada: renderQueues (#/queues) | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 279 | render function ada: renderLB (#/lb) | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 280 | render function ada: renderAccess (#/access) | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 281 | render function ada: renderEmail (#/email) | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 282 | render function ada: renderSettings (#/settings) | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 283 | render function ada: renderEdges (#/edges) | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 284 | render function ada: renderRouting (#/routing) | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 285 | render function ada: renderDomains (#/domains) | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 286 | render function ada: renderWaitingRoom (#/waiting-room) | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 287 | render function ada: renderSpectrum (#/spectrum) | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 288 | link nav di sidebar (21) — , dns, ssl, security, caching, rules, analytics, edges, routing, domains, workers, pages, storage, data, queues, lb, waiting-room, spectrum, access, email, settings | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 289 | nav #/(overview) punya route | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 290 | nav #/dns punya route | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 291 | nav #/ssl punya route | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 292 | nav #/security punya route | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 293 | nav #/caching punya route | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 294 | nav #/rules punya route | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 295 | nav #/analytics punya route | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 296 | nav #/edges punya route | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 297 | nav #/routing punya route | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 298 | nav #/domains punya route | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 299 | nav #/workers punya route | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 300 | nav #/pages punya route | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 301 | nav #/storage punya route | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 302 | nav #/data punya route | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 303 | nav #/queues punya route | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 304 | nav #/lb punya route | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 305 | nav #/waiting-room punya route | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 306 | nav #/spectrum punya route | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 307 | nav #/access punya route | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 308 | nav #/email punya route | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 309 | nav #/settings punya route | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 310 | dashboard tidak menampilkan "Login dengan Google" | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 311 | dashboard tidak menampilkan "Masuk dengan Google" | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 312 | dashboard tidak menampilkan "Sign in with Google" | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 313 | dashboard tidak menampilkan "Lupa kata sandi" | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 314 | dashboard tidak menampilkan "Forgot password" | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 315 | dashboard tidak menampilkan "lupa password" | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 316 | dashboard tidak menampilkan "OAuth" | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 317 | dashboard tidak menampilkan "oauth" | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 318 | dashboard tidak menampilkan "MFA" | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 319 | dashboard tidak menampilkan "mfa" | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 320 | dashboard tidak menampilkan "passkey" | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 321 | dashboard tidak menampilkan "Passkey" | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 322 | dashboard tidak menampilkan "SSO" | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 323 | dashboard tidak menampilkan "accounts.google.com" | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 324 | dashboard tidak menampilkan "googleapis.com" | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 325 | app.js bebas frasa "menunggu implementasi" | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 326 | app.js bebas frasa "belum diimplementasi" | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 327 | app.js bebas frasa "coming soon" | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 328 | app.js bebas frasa "Coming soon" | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 329 | app.js bebas frasa "segera hadir" | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 330 | app.js tanpa console.error | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 331 | styles.css: sidebar jadi drawer <=720px | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 332 | styles.css: tabel bisa di-scroll horizontal di HP | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 333 | styles.css: breakpoint 480px (form 1 kolom) | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 334 | setTitle: nav aktif dari route hash | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 335 | setTitle: pola lama yang selalu true sudah hilang | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 336 | security-headers.js ekspor stripSecurityHeaders | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 337 | stripSecurityHeaders: hapus CSP, pertahankan header lain, return objek | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 338 | semua path API dashboard ada di backend (61 path literal) — semua cocok | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 339 | backend tes start di port 32020 | PASS — `test/dashboard-check.js` run 2026-12-02 |
### Fase 2 — cek live

| # | Skenario | Bukti |
|---|----------|-------|
| 340 | GET / -> 200 HTML dashboard | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 341 | GET /app.js -> 200 JS | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 342 | GET /styles.css -> 200 CSS | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 343 | GET /health -> ok | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 344 | signup -> token — HTTP 201 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 345 | signup email duplikat -> 409 — email_exists | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 346 | login salah -> 401 — invalid_credentials | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 347 | me tanpa token -> 401 — HTTP 401 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 348 | me dengan token -> user — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 349 | /api/zones tanpa token -> 401 — HTTP 401 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 350 | login admin seed -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
### Fase 2 — ganti kata sandi (11 kasus)

| # | Skenario | Bukti |
|---|----------|-------|
| 351 | CPW-1 signup user pw -> token | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 352 | CPW-2 ganti berhasil -> changed:true — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 353 | CPW-3 login dengan kata sandi baru -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 354 | CPW-4 login dengan kata sandi lama -> 401 — HTTP 401 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 355 | CPW-5 current salah -> 401 invalid_credentials — invalid_credentials | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 356 | CPW-6 new < 8 karakter -> 400 weak_password — weak_password | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 357 | CPW-7 current kosong -> 400 — HTTP 400 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 358 | CPW-8 new kosong -> 400 — HTTP 400 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 359 | CPW-9 tanpa token -> 401 — HTTP 401 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 360 | CPW-10 new tepat 8 karakter -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 361 | CPW-11 form dashboard: minlength 8 + cek konfirmasi + pesan #pwMsg | PASS — `test/dashboard-check.js` run 2026-12-02 |
### Fase 2 — cek live

| # | Skenario | Bukti |
|---|----------|-------|
| 362 | POST /api/zones -> 201 — HTTP 201 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 363 | GET /api/zones -> berisi zona baru — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 364 | GET /api/zones/:id -> zone — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 365 | DNS: tambah A -> 201 — HTTP 201 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 366 | DNS: A tidak valid -> 400 — HTTP 400 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 367 | DNS: list -> 1 record — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 368 | DNS: edit record -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 369 | DNS: dns-check -> ok — {"name":"dc-mx56b59e.test","type":"A","status":3,"answer":[],"authority":[{"name":".","type":6,"TTL":86393,"data":"a.roo | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 370 | DNS: hapus record -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 371 | SSL: status -> no_certificate (jujur) — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 372 | SSL: issue domain .test -> error jujur + panduan certbot — HTTP 400 domain_not_public | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 373 | SSL: upload PEM tidak valid -> 400 — HTTP 400 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 374 | SSL: self-signed -> generated (tombol baru dashboard) — {"generated":true,"zone":"dc-mx56b59e.test","issuer":"self-signed (bukan Let's Encrypt)","expiry":1803934358447,"valid_d | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 375 | SSL: status setelah self-signed -> active — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 376 | SSL: renew sertifikat self-signed -> 400 not_acme_certificate (jujur, tombol baru dashboard) — HTTP 400 not_acme_certificate | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 377 | SSL: PUT zona ssl_mode -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 378 | WAF: tambah rule -> 201 — HTTP 201 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 379 | WAF: list -> berisi rule — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 380 | WAF: toggle rule -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 381 | Managed: list ruleset CRS -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 382 | Managed: toggle ruleset -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 383 | Managed: refresh crs.json -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 384 | RateLimit: tambah -> 201 — HTTP 201 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 385 | RateLimit: edit -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 386 | IP rule: tambah -> 201 — HTTP 201 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 387 | IP rule: edit via PUT (endpoint baru, dulu 404) -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 388 | IP rule: list menunjukkan edit — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 389 | Security: toggle bot_fight -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 390 | Security: toggle under_attack -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 391 | DDoS: events -> ok (array) — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 392 | DDoS: ip-reputation refresh -> ok (publik atau fallback lokal jujur) — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 393 | Logs: list -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 394 | Challenge: widget.js -> 200 JS — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 395 | Challenge: new -> challenge+difficulty — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 396 | Challenge: nonce valid terhitung lokal — nonce=255 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 397 | Challenge: nonce salah -> 400 — HTTP 400 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 398 | Challenge: nonce benar -> valid:true — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 399 | Cache: settings -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 400 | Cache: simpan settings -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 401 | Cache: purge everything -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 402 | Cache: purge by URL -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 403 | Cache: stats punya hits_l1/hits_l2/misses (dipakai kartu L1/L2 baru) — {"cached_entries":0,"cached_bytes_disk":0,"requests_total":0,"requests_hit":0,"hit_ratio":0,"bytes_served_from_cache":0,"hits_l1":0,"hits_l2":0,"misses":0,"l1_entries":0,"l1_max":100,"tiered_cache":{" | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 404 | Rules: tambah cache-rules -> 201 — HTTP 201 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 405 | Rules: list cache-rules -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 406 | Rules: edit cache-rules -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 407 | Rules: hapus cache-rules -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 408 | Rules: tambah redirect-rules -> 201 — HTTP 201 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 409 | Rules: list redirect-rules -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 410 | Rules: edit redirect-rules -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 411 | Rules: hapus redirect-rules -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 412 | Rules: tambah transform-rules -> 201 — HTTP 201 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 413 | Rules: transform tersimpan TANPA pattern (kolom memang tidak ada) — {"rule":{"id":"4d893c704f621bfe0a3189fb","zone_id":"7fe16edc1c9627b245d01634","name":"rt","phase":"response","header_name":"X-DC-Test","header_value":"yes","ope | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 414 | Rules: list transform-rules -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 415 | Rules: edit transform-rules -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 416 | Rules: hapus transform-rules -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 417 | Rules: tambah config-rules -> 201 — HTTP 201 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 418 | Rules: list config-rules -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 419 | Rules: edit config-rules -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 420 | Rules: hapus config-rules -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 421 | Analytics 24h -> requests/cache_hit_ratio/top_paths — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 422 | Analytics 7d -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 423 | Worker: script syntax error -> 400 invalid_script — HTTP 400 invalid_script | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 424 | Worker: script tanpa handler fetch -> 201 (diterima saat buat, gagal jujur saat test) — HTTP 201 HTTP 201 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 425 | Worker: test script tanpa handler -> 500 worker_error dg pesan handler — HTTP 500 worker_error | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 426 | Worker: binding ke target tidak ada -> 400 invalid_bindings — HTTP 400 invalid_bindings | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 427 | Worker: binding ke namespace user lain -> 400 invalid_bindings — HTTP 400 invalid_bindings | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 428 | Worker: buat + binding KV (bentuk dashboard {type,id}) -> 201 — HTTP 201 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 429 | Worker: list -> berisi worker — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 430 | Worker: detail -> script+routes — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 431 | Worker: deploy v2 -> version 2 — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 432 | Worker: versions -> 2 versi — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 433 | Worker: test -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 434 | Worker: logs -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 435 | Worker: rollback ke v1 -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 436 | Worker: tambah binding via editor (bentuk dashboard) -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 437 | Worker: binding target tidak ada saat update -> 400 invalid_bindings — HTTP 400 invalid_bindings | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 438 | Worker: isi KV untuk uji binding -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 439 | Worker: binding KV hidup di runtime -> test kembalikan nilai KV — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 440 | Pages: buat via files JSON -> 201 — HTTP 201 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 441 | Pages: preview /sites/ -> 200 berisi konten — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 442 | Pages: deployments -> files array terisi — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 443 | Pages: asFiles() dashboard mem-parse deployments live -> 1 file index.html — ["index.html"] | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 444 | Pages: tambah custom domain -> 201 — HTTP 201 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 445 | Pages: list domains -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 446 | Pages: upload ZIP kosong/rusak -> 400 invalid_zip (ditolak jujur, dulu 500) — HTTP 400 invalid_zip | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 447 | Bucket: buat -> 201 — HTTP 201 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 448 | Object: upload multipart -> 201 — HTTP 201 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 449 | Object: list -> hello.txt — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 450 | Object: presign -> url /o/ + token — {"url":"/o/dc-mx56b59e-bucket/hello.txt?token=OWFkNDE1NWM0NzU0OTgyMmQzNmE1ZGU0OmhlbGxvLnR4dDoxNzk2MTYxOTYwMTk2OmM2NjU0YWY5ZWVkZjIzYzVjYzI2NjQ1NWUxZDQ3NjkwZTcyNT | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 451 | Object: download via presigned URL -> 200 isi benar — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 452 | Bucket: jadikan public -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 453 | Object: hapus -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 454 | KV: buat namespace -> 201 — HTTP 201 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 455 | KV: put key+ttl -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 456 | KV: list -> expires_at ada (dipakai kolom TTL dashboard) — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 457 | KV: hapus key -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 458 | D1: buat database -> 201 — HTTP 201 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 459 | D1: CREATE TABLE -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 460 | D1: INSERT -> changes:1 — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 461 | D1: SELECT -> row a — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 462 | D1: SQL berbahaya diblokir -> 400 — HTTP 400 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 463 | D1: export -> 200 — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 464 | Queue: buat -> 201 — HTTP 201 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 465 | Queue: list -> pending/dead_letter terhitung — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 466 | Queue: kirim message -> 201 — HTTP 201 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 467 | Queue: DLQ -> ok (array) — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 468 | DO: tulis state -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 469 | DO: baca state -> counter 42 — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 470 | DO: baca per-key -> 42 — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 471 | Pool: buat -> 201 — HTTP 201 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 472 | Pool: list -> origins terisi — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 473 | Access: user biasa list apps -> 403 admin_only (jujur) — HTTP 403 admin_only | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 474 | Access: user biasa tambah app -> 403 admin_only — HTTP 403 admin_only | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 475 | Access: admin tambah app -> 201 — HTTP 201 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 476 | Access: admin list apps -> emails terisi — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 477 | Access: admin tambah policy -> 201 — HTTP 201 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 478 | Access: admin list policies -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 479 | Email: status SMTP -> configured:false jujur — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 480 | Email: tambah routing rule -> 201 — HTTP 201 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 481 | Email: DNS yang dibutuhkan -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 482 | Email: list rules -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 483 | Settings: GET -> plan free — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 484 | Settings: PUT account_name -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 485 | Settings: user biasa ubah plan -> 403 admin_only — HTTP 403 admin_only | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 486 | Settings: admin ubah plan -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 487 | Edges: list -> node local ada — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 488 | Edges: probe local -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 489 | Smart Routing: GET -> smart_routing.enabled true + routes — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 490 | Domains: cek example.com -> available:false — {"name":"example.com","available":false,"source":"rdap","reason":"RDAP reports this domain as registered (status: client | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 491 | Domains: list -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 492 | Domains: user biasa simpan registrar key -> 403 admin_only — HTTP 403 admin_only | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 493 | Domains: admin simpan registrar key -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 494 | Domains: user biasa register -> 403 admin_only — HTTP 403 admin_only | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 495 | Domains: admin register tanpa REGISTRAR_API_URL -> 503 registrar_not_configured (jujur) — HTTP 503 registrar_not_configured | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 496 | Waiting Room: GET -> max_concurrent + queued_count — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 497 | Waiting Room: POST config -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 498 | Spectrum: buat proxy (bentuk dashboard) -> 201 running — HTTP 201 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 499 | Spectrum: list -> origin host:port — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 500 | Spectrum: TCP forward echo -> ping-spectrum kembali — dapat: ping-spectrum | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 501 | Cleanup: halaman tes terhapus dari DB+disk — 1 page | PASS — `test/dashboard-check.js` run 2026-12-02 |
| 502 | Logout -> ok — HTTP 200 | PASS — `test/dashboard-check.js` run 2026-12-02 |

## Tabel: fitur asli Cloudflare | alternatif SB Cloud | bukti tes

| Fitur asli | Alternatif SB Cloud | Bukti tes (curl / log) |
|---|---|---|
| Anycast 330+ kota | Multi-region edge (3 lokasi): registry edge + probe latency + edge tercepat dicatat di log (`edge_id`) | Tes 42–44, 46: `GET /api/edges` -> local/ID-Jakarta; probe -> `latency_ms: 172`; log `edge_id: local` |
| Serap DDoS multi-Tbps | Proteksi single-node: rate limit agresif + auto-ban IP (3x rate-limit/10 mnt) + daftar reputasi IP publik + Under Attack Mode | Tes 57–60: 50 req/dtk -> 403 auto-ban; request normal zona lain tetap 200; `ddos-events` dari log nyata; refresh reputasi 1000 entri |
| Argo Smart Routing | Smart Routing (pengukuran latency aktif): health-check loop + history latency per origin (max 100/origin) + failover | Tes 54–56: origin mati dilewati -> `Hello Origin`; `smart-routing` pilih origin latency 14 ms |
| Registrar ICANN | Domain Management: cek via DNS publik (+WHOIS bila ada) + kelola lock/auto-renew + register hanya via API key registrar, admin-only | Tes 71–74: `example.com` -> `available:false`; user biasa register -> 403 `admin_only`; admin tanpa key -> `registrar_not_configured` + panduan nameserver |
| Skor bot ML | Bot Score heuristik 1–99 (UA, header hilang, reputasi IP, burst, lolos challenge) di log + custom rule `bot_score` | Tes 45, 47–48: log `bot_score: 85`; rule `< 30` blokir curl (403), loloskan UA browser (200) |
| Turnstile | Challenge widget proof-of-work (SHA-256 nonce, difficulty) + verifikasi server + cookie clearance | Tes 61–63: nonce salah -> 400; nonce benar -> 200 `valid:true`; `widget.js` -> 200 |
| Universal SSL global | ACME Let's Encrypt asli (`acme-client`): staging gagal jujur + Pebble lokal teruji penuh (HTTP-01, renew); domain publik belum diuji live; + upload PEM + self-signed berlabel | Tes 75–79, 122–133: domain `.test` -> `domain_not_public` + panduan certbot; Pebble -> sertifikat terbit, issuer `local test CA`, renew jalan |
| Tiered Cache / Cache Reserve | Cache 2 tingkat: L1 memory (max 100 entri) + L2 disk regional `data/cache/regional/` | Tes 64–67: MISS -> HIT `l1` -> setelah eviksi HIT `l2`; `cache-stats` `hits_l1: 2, hits_l2: 1` |
| Waiting Room | Waiting Room nyata: config per zona, counter concurrent in-memory, antrean FIFO + token cookie, halaman tunggu 503 + Retry-After | Tes 49–53: 2 req bersamaan -> 200 + 503 + cookie `sbcloud_queue`; retry token -> 200; antrean kosong |
| Spectrum / Magic Transit | Spectrum TCP proxy: `net.createServer` + `net.connect`, forward dua arah, hitung byte | Tes 68–70: echo server lokal `ping-spectrum` kembali lewat port Spectrum; bytes tercatat; hapus -> `deleted:true` |
| Managed Ruleset | OWASP ModSecurity CRS: regex di `backend/src/rules/crs.json` (dibaca dari file) + endpoint refresh | Tes 80–81: refresh baca ulang file; ruleset `ssrf` baru tampil; SQLi tetap 403 (tes 11) |
| Durable Objects + WebSocket | DO di SQLite + room broadcast WebSocket (`/ws/do/:class/:id`): pesan hanya ke anggota room yang sama, tanpa echo | Tes 35–36, 82–86, 91–92: state `value:42`/`7` bertahan idle 10 dtk + restart backend; pesan A -> B, bukan ke A, bukan ke room2 |
| Cron Triggers | Cron worker `* * * * *` + jadwal `*/N`: checker tiap detik, log eksekusi tersimpan | Tes 87–90: worker dibuat, `cron trigger fired` dalam ~110 dtk, selesai status 200, marker `cron-tick-ok` di log |

## Verifikasi tambahan (di luar e2e.sh, manual dengan curl — kini tercakup nomor tes)

- Managed rules: `GET .../managed-rules` -> ruleset sqli/xss/traversal/rce
  dengan label CRS-replacement (tes 80–81).
- Email status: `GET /api/email/status` tanpa SMTP -> `configured:false` +
  cara setting (tes 119–121); dengan fake SMTP -> `configured:true` (tes 104).
- Redirect rule: `/old*` -> 301 ke `/new`; transform rule: header response
  `X-SB-Test: yes` muncul di proxy (tes 22–24 + dashboard Fase 2).
- Bot Fight Mode: tanpa User-Agent -> 403 challenge; UA normal -> 200.
  Under Attack Mode: semua visitor -> 403 challenge. Challenge solve:
  request dengan `X-SB-Challenge: solved` -> cookie clearance disetel,
  request berikutnya dengan cookie -> 200 (tes 61–63 + dashboard).
- IP rule Block 127.0.0.1 -> 403 (dashboard Fase 2).
- Full Strict 526: origin HTTPS self-signed -> proxy mengembalikan 526
  (dashboard Fase 2).
- Pool failover: pool [127.0.0.1:9999 (mati), 127.0.0.1:18080 (hidup)] ->
  3x request semua 200 dengan body origin hidup; health loop menandai
  :9999 `healthy:false`, :18080 `healthy:true, last_status:200` (tes 54).
- DNS via TCP: `dig +tcp @127.0.0.1 -p 5353 test.local A` -> NOERROR, 1 jawaban,
  `test.local. 300 IN A 127.0.0.1` (tes 31, 102).

## Bug yang ditemukan dan diperbaiki selama tes

1. Worker handler tidak terdeteksi: hoisting `async function fetch` membuat
   `var __sbFetch = fetch` menangkap fungsi user. Diperbaiki dengan
   `__sbRealFetch` terpisah.
2. SQLi tidak terblok: `url.search` masih URL-encoded (`%27`). Proxy kini
   men-decode path dan query sebelum evaluasi WAF.
3. Paket DNS rusak: offset field RR tumpang tindih (TTL tertimpa rdlength).
   Diperbaiki ke layout type/class/ttl/rdlength yang benar.
4. `DATA_DIR` salah (`backend/src/data` bukan `backend/data`) sehingga DB
   run lama tidak terhapus dan signup bentrok 409. Diperbaiki.
5. Failover pool hanya mengandalkan flag health berkala: origin mati yang
   belum dicek menghasilkan 502. Proxy kini mencoba kandidat berikutnya
   saat koneksi gagal.
6. **`test/security-e2e.sh`: `for PATH in ...` menimpa env `PATH`** — mulai
   tes S3, `curl: command not found` -> ~98 kegagalan beruntun palsu.
   Diperbaiki: variabel loop jadi `P`.
7. **Spectrum DELETE membocorkan password hash** — `getOwnedRow(res,
   'spectrum', params.id, user)` salah argumen (row=string, user=id) ->
   respons error `code` = objek user lengkap incl. `password_hash`, dan
   proxy TIDAK PERNAH terhapus. Diperbaiki di
   `backend/src/routes/features.js`: fetch row dulu, baru `getOwnedRow`.
   Tambahan pertahanan: `fail()` di `backend/src/lib/util.js` kini memaksa
   `code` berupa string (bukan string -> `internal_error` + `console.error`).
8. **Domains register**: user biasa kini `admin_only` (by design, batch
   ownership), admin tanpa key `registrar_not_configured` — tes 72–73
   diperbarui (token admin diekstrak di seksi 2).
9. **Waiting-room retry flaky (~50%)**: retry hanya coba satu file cookie;
   token antrean bisa ada di file satunya. Tes kini retry kedua file cookie.
10. **SSRF guard worker bocor untuk IP literal** — `guardedFetch`
    (`backend/src/lib/worker-runtime.js`) hanya memvalidasi lewat callback
    `lookup` DNS, yang tidak pernah dipanggil Node untuk hostname berupa IP
    literal: `fetch('http://127.0.0.1/')` dan
    `fetch('http://169.254.169.254/')` langsung connect. Diperbaiki: cek IP
    literal di depan (`net.isIP` + `isPrivateIp` -> reject) dan pesan kedua
    jalur disamakan mengandung kata `blocked`, sesuai ekspektasi tes
    keamanan (tes 134+ bagian sandbox kini hijau).
11. **Salinan verifikasi bertabrakan port dengan run tim lain** — port tetap
    (3110/18091/5354/...) membuat backend salinan dibayangi backend run
    lain: run4 (358 passed, 121 failed) runtuh di tengah jalan karena run
    lain mati (backend "hilang", token jadi `unauthorized`, DNS kosong).
    Harness `/tmp/make-verify-copy.sh` kini memakai **port acak per run**;
    run5 hijau penuh membuktikan penyebabnya tabrakan, bukan regresi.
12. **Pebble**: patch isolasi sempat mengubah port validasi 5008/8053 ->
    5018/8063 padahal challtestsrv + forwarder hardcode 5008/8053 -> 6 tes
    Pebble gagal. Dikembalikan (hanya port API Pebble 14000/15000 yang
    dipindah).
13. **WS DO connect membunuh seluruh backend** — `handleWsUpgrade`
    (`backend/src/routes/do.js`) memakai `verifyJwt(token)` langsung
    sebagai user, padahal payload JWT hanya berisi `sub` (id), `email`,
    `role` — `user.id` = `undefined` -> `INSERT INTO do_objects ...`
    gagal bind parameter SQLite -> `TypeError` tak tertangkap ->
    proses backend mati pada WS connect pertama (tes 82–84 gagal
    `WS_ERROR=A connect failed`). Diperbaiki: resolve payload ke baris
    user DB (`SELECT * FROM users WHERE id = payload.sub`, sama seperti
    `requireAuth`), plus `try/catch` di handler `upgrade`
    (`backend/src/index.js`) supaya bug handshake WS tidak pernah lagi
    membunuh proses.
14. **Worker `/test` flaky di bawah beban paralel** — `runWorker`
    (`backend/src/lib/worker-runtime.js`) me-race eksekusi handler
    melawan `setTimeout(cpuMs + 50)`; dengan default `cpu_ms=50`, batas
    wall-clock total cuma 100 ms untuk compile konteks vm dingin +
    handler — di VM 1,5 CPU yang menjalankan 2–3 suite bersamaan,
    batas ini tertembus padahal worker masih jauh di dalam budget CPU
    50 ms, dan `/test` gagal sporadis `worker CPU timeout after 50ms`
    (dua run beruntun, masing-masing satu tes dashboard worker berbeda).
    Diperbaiki: margin race jadi `cpuMs + 1000` (penjaga sebenarnya
    tetap timeout CPU `vm.Script` 50 ms; batas CPU di SPEC tidak berubah).
    Setelah perbaikan, dashboard-check lolos 239/0 dua kali beruntun +
    run6 hijau penuh.

## Verifikasi dashboard (2026-12-02, hijau lewat `bash test/e2e.sh`)

Ringkasan per halaman (23 route: 21 halaman nav + login + signup) — semua OK;
tidak ada halaman yang dihapus, tidak ada tombol mati yang tersisa. Hasil
terakhir 239/0, sama persis standalone maupun lewat seksi 35.

| Halaman | Status | Endpoint yang diuji live |
|---|---|---|
| Overview | OK | GET /api/zones, /analytics?range=24h/7d, /logs, test-origin |
| Login / Signup | OK | POST login/signup/me/logout, 401 tanpa token, 409 duplikat |
| DNS | OK | CRUD /dns, /dns-check (resolver publik), test-origin |
| SSL/TLS | diperbaiki | /ssl/status, /ssl/issue (400 domain_not_public + panduan certbot), /ssl/upload (400), /ssl/self-signed, /ssl/renew (baru) |
| Security (7 tab) | diperbaiki | WAF CRUD + toggle, managed-rules + refresh, ratelimits CRUD, ip-rules CRUD (**PUT baru**), bot_fight/under_attack toggle, /ddos-events, /ip-reputation/refresh, challenge new/verify/widget.js |
| Caching | diperbaiki | /cache-settings GET/PUT, /purge (everything + URL), /cache-stats (hits_l1/hits_l2/misses) |
| Rules (4 tab) | diperbaiki | CRUD cache/redirect/transform/config-rules |
| Analytics | OK | /analytics 24h+7d, /logs + filter path/status + pagination |
| Workers | diperbaiki | CRUD, deploy v2, versions, test, logs, rollback v1; **validator skrip baru** (syntax error -> 400 `invalid_script`, pola terlarang tetap ditolak), **binding ownership** (target tidak ada / milik user lain -> 400 `invalid_bindings`, bentuk dashboard `{type,id}` diterima), **bukti runtime**: worker baca KV via `env.MY_KV` -> nilai kembali di test |
| Pages | diperbaiki | buat (JSON files + ZIP), preview /sites/ (**500 `stripSecurityHeaders is not a function` diperbaiki**), deployments, custom domain, ZIP rusak -> 400 |
| Storage | OK | bucket CRUD + public toggle, object upload/list/presign/download via /o/, hapus |
| KV & D1 | diperbaiki | namespace CRUD, KV put/get/list (expires_at)/delete, D1 create/query SELECT+INSERT/export, SQL berbahaya diblokir |
| Queues & DO | OK | queue CRUD, send, DLQ, DO tulis/baca/per-key |
| Load Balancing | OK | pool CRUD, origins + health |
| Zero Trust | diperbaiki | access apps + policies CRUD **admin-only** (user biasa -> 403 `admin_only` jujur, admin -> 201; dashboard menampilkan pesan error, bukan diam) |
| Email Routing | OK | /email/status (configured:false jujur), routing CRUD, /email-routing/dns |
| Settings | diperbaiki | GET/PUT settings, ganti kata sandi 11/11 (di bawah); **ubah `plan` oleh user biasa -> 403 `admin_only`** (hanya `account_name` boleh diubah user; admin boleh ubah semua) |
| Multi-Region Edge | OK | GET /edges (node local), POST /edges/local/probe |
| Smart Routing | diperbaiki | GET /smart-routing (smart_routing.enabled + routes) |
| Domain Management | diperbaiki | /domains/check (RDAP: example.com tidak tersedia), list; **registrar-key + register admin-only** (user biasa -> 403 `admin_only`; admin register tanpa REGISTRAR_API_URL -> 503 `registrar_not_configured`) |
| Waiting Room | OK | GET/POST config (max_concurrent + queued_count) |
| Spectrum | diperbaiki | buat (bentuk dashboard), list, TCP forward echo, hapus; **port tes kini unik per run** (PID) supaya tidak bentrok dengan run verifikasi lain yang masih hidup |

### Ganti kata sandi — 11/11 (tes 264+ bagian Fase 2)

1. signup user -> token; 2. ganti berhasil -> `changed:true`; 3. login kata
sandi baru -> ok; 4. login kata sandi lama -> 401; 5. current salah -> 401
`invalid_credentials`; 6. new < 8 karakter -> 400 `weak_password`;
7. current kosong -> 400; 8. new kosong -> 400; 9. tanpa token -> 401;
10. new tepat 8 karakter -> ok; 11. form dashboard: `minlength="8"` +
cek konfirmasi `nw !== cf` + pesan `#pwMsg` (statis, ada).

### Keputusan user (03:16 WIB 2026-12-02): cukup login email

Login Google/OAuth, MFA, dan lupa-kata-sandi/reset-via-email TIDAK
ditambahkan. Pengecekan statis di `dashboard-check.js` memastikan tidak ada
satupun frasa tersebut di `dashboard/app.js` / `dashboard/index.html`
(`Login dengan Google`, `Masuk dengan Google`, `Lupa kata sandi`,
`Forgot password`, `OAuth`, `MFA`, `passkey`, `SSO`, `accounts.google.com`,
`googleapis.com`) — login tetap email + kata sandi saja, signup nama + email
+ kata sandi, settings hanya ganti kata sandi. Koreksi: kata `google` saja
TIDAK dilarang — `dns.google` adalah resolver DNS publik yang dipakai
dns-check dan disebut jujur di halaman DNS.

### Bug yang ditemukan dan diperbaiki (dashboard)

1. **Edit IP rule mati (404)** — dashboard memanggil
   `PUT /api/zones/:id/ip-rules/:ruleId`, tapi route itu tidak ada di backend
   (hanya GET/POST/DELETE). Ditambah `PUT` di
   `backend/src/routes/security.js:140` (validasi IP/CIDR + aksi
   Block/Challenge/Allow, 404 bila rule tidak ada). Dites live: edit
   `203.0.113.9` -> `203.0.113.10` + Challenge -> 200.
2. **Semua link nav tampil aktif** — `setTitle()` di
   `dashboard/app.js:198` membandingkan `data-route` dengan dirinya sendiri
   (`x===x` selalu true). Diperbaiki: status aktif dari route hash.
3. **Kartu "L1 hits" menampilkan angka salah** — memakai total
   `requests_hit` sebagai L1 hits. Sekarang memakai `hits_l1`/`hits_l2`/
   `misses` dari tier stats backend (`dashboard/app.js:584-588`); kartu
   Misses juga memakai `misses` asli, bukan `total-hits`.
4. **Daftar file deployment Pages selalu kosong** — backend mengembalikan
   `files` sebagai array, dashboard melakukan `JSON.parse(array)` yang
   selalu throw. Helper baru `asFiles()` (`dashboard/app.js:158`) menangani
   array maupun string JSON; diuji live terhadap respons deployments asli.
5. **Kolom TTL KV selalu "—"** — backend mengembalikan `expires_at`, bukan
   `ttl`. Dashboard kini menghitung sisa detik dari `expires_at`
   (`dashboard/app.js:915`).
6. **Status Smart Routing tidak pernah tampil** — dashboard membaca
   `data.enabled`, backend mengirim `data.smart_routing.enabled`.
   Diperbaiki (`dashboard/app.js:1175-1180`).
7. **Form Transform Rules meminta Pattern yang hilang diam-diam** — tabel
   `transform_rules` tidak punya kolom pattern; input pattern dikirim tapi
   dibuang backend. Field pattern dihapus dari modal transform
   (`dashboard/app.js:657`); kolom tabel menampilkan "—".
8. **Upload ZIP rusak -> 500** — `unzip` gagal (zip kosong/rusak) lalu
   handler melempar -> `internal_error`. Sekarang 400 `invalid_zip` dengan
   pesan jelas (`backend/src/routes/pages.js:88`). Form Pages tetap
   menampilkan error lewat toast.
9. **Tombol baru: SSL Renew + Self-signed** — endpoint
   `POST /ssl/self-signed` dan `POST /ssl/renew` sudah ada di backend tapi
   tidak ada tombolnya di dashboard. Ditambah di halaman SSL
   (`dashboard/app.js:360,372,376`); renew pada sertifikat non-ACME
   mengembalikan 400 `not_acme_certificate` yang jujur.
10. **CSS HP 390px** — tambah breakpoint 480px (`dashboard/styles.css:126`):
    `.form-row` jadi 1 kolom, tombol tab/card lebih kecil; drawer sidebar +
    tabel scroll horizontal di <=720px sudah ada dan dipertahankan; topbar
    mengecil (judul 16px, badge tidak wrap).
11. **Buat worker 500 `validateWorkerScript is not a function`** — batch
    tim paralel menulis ulang `backend/src/routes/workers.js` dengan import
    validator dari `lib/worker-runtime`, tapi validator itu belum ada di
    modul tersebut; buat + update worker mati total. Tim paralel kemudian
    menulis validator sendiri (scan pola terlarang + `checkWorkerBindings`
    ownership), tapi dua celah tersisa dan diperbaiki di tugas ini
    (`backend/src/lib/worker-runtime.js`): (a) `checkWorkerBindings` hanya
    membaca `namespace_id`/`database_id`/… — bentuk dashboard `{type, id}`
    membuat `db.get(undefined)` melempar -> **500**; kini menerima `id`
    maupun kunci per-tipe, dan id hilang/tidak ada/milik user lain selalu
    mengembalikan string error (**400 `invalid_bindings`**, tidak pernah
    throw); (b) `makeBindings` di runtime juga hanya memakai kunci per-tipe,
    sehingga binding dashboard diam-diam tidak jalan — kini resolve
    `id` juga (dibuktikan live: worker `env.MY_KV.get("probe")` mengembalikan
    nilai KV); (c) `validateWorkerScript` tidak memeriksa sintaks — skrip
    rusak lolos 201 dan baru gagal saat pertama dipanggil; kini
    `new vm.Script` saat create/update -> **400 `invalid_script`**.
    Skrip tanpa handler `fetch` tetap diterima saat buat (desain tim paralel)
    tapi gagal jujur saat test: 500 `worker_error` "worker must export a
    fetch(request, env) handler".
12. **`stripSecurityHeaders is not a function` — semua respons proxy/Pages
    500** — `backend/src/index.js` memanggil `stripSecurityHeaders` di 4
    tempat (worker, cache HIT, origin proxy, `/sites/`), tapi batch
    security-headers tim paralel tidak mengekspornya dari
    `backend/src/lib/security-headers.js`. Fungsi ditambahkan + diekspor:
    menghapus 6 header keamanan server (CSP, HSTS, X-Content-Type-Options,
    X-Frame-Options, Referrer-Policy, Permissions-Policy) dari header
    origin/worker/Pages — mutasi in-place + return objek, sesuai kedua gaya
    pemakaian di `index.js`. Preview Pages `/sites/` kembali 200; guard
    statis + unit check ditambahkan ke `dashboard-check.js`.
13. **Skrip verifikasi membunuh backend run paralel (friendly fire)** —
    `dashboard-check.js` dulu menjalankan `pkill -f "node ./backend/..."` di
    pre-flight; saat `e2e.sh` (audit) menjalankan skrip ini juga, instance
    kedua membunuh backend instance pertama di tengah run (gejala: run
    berhenti di 80 PASS + `fetch failed` padahal backend sempat listen).
    `pkill` dihapus; pre-flight port kini gagal cepat bila port sibuk, dan
    backend sisa dari run yang crash dimatikan manual. Port Spectrum juga
    dibuat unik per run (PID) karena run audit yang masih hidup menahan
    19191 dan sempat membuat Spectrum `bind_failed` palsu.

### Pembagian peran admin vs user (batch ownership tim paralel)

Sejak batch ownership, beberapa endpoint menjadi **admin-only** dan
menjawab 403 `admin_only` untuk user biasa — ini disengaja, bukan bug, dan
dashboard menampilkannya sebagai pesan error (bukan tombol diam): semua
`/api/access/*` (Zero Trust), `POST/DELETE /api/edges`, `POST
/api/domains/registrar-key` + `POST /api/domains/register`, dan `PUT
/api/settings` untuk kunci selain `account_name`. `dashboard-check.js`
menguji sisi positif dengan token admin DAN sisi negatif 403 dengan token
user biasa.

### Pesan menyesatkan — hasil grep

Tidak ditemukan satupun frasa `menunggu implementasi`, `belum
diimplementasi`, `coming soon`, atau `segera hadir` di `app.js`. Pesan
"belum ada ..." yang tersisa adalah empty-state jujur saat API mengembalikan
kosong, dan pesan error fetch selalu berbunyi "gagal memuat dari server".
Tidak ada `console.error` di `app.js`. Grep kata terlarang di seluruh repo = **0**.

## Yang belum / tidak bisa diverifikasi di VM ini

- **DNS UDP**: server UDP mendengarkan dan paketnya ter-encode benar
  (diverifikasi langsung lewat `handleDnsQuery`, tes 99), tapi sandbox VM ini
  memblokir UDP loopback (`send EPERM`), sehingga `dig` UDP timeout
  (tes 100–101, 103). `dig +tcp` terbukti jalan (tes 31, 102). Di host/VPS
  normal, UDP jalan.
- **Kirim email nyata**: tidak ada SMTP relay publik yang dikonfigurasi di
  VM ini; pengiriman diuji ujung-ke-ujung lewat fake SMTP + DKIM (tes
  104–118). `POST /api/email/send` tanpa SMTP mengembalikan 503
  `smtp_not_configured` dengan benar (tes 120).
- **DNS port 53 di Railway**: tidak terekspos (ditulis di README + dashboard).
- **Domain publik + ACME production**: ACME teruji penuh melawan Pebble
  (CA lokal, tes 127–133) dan staging gagal jujur (tes 122–123); validasi
  HTTP-01 terhadap domain publik + Let's Encrypt production belum diuji live.
- **Klik manual di browser nyata**: tidak ada live browser di subagent ini.
  Semua halaman diverifikasi lewat HTTP + DOM/statis + endpoint live, bukan
  klik sungguhan. Cek visual (tampilan 390px di HP, klik tiap tombol) masih
  perlu browser/manual.
- **D1 multi-statement**: `POST /api/d1/:id/query` dengan dua statement
  (`CREATE TABLE ...; INSERT ...`) hanya menjalankan statement pertama
  (perilaku `node:sqlite` prepare) tanpa peringatan — konsol D1 dashboard
  mengirim satu statement per submit, jadi tidak terdampak; dicatat sebagai
  batasan kecil, belum diperbaiki.
- **Deploy Railway**: tidak di-deploy dalam tugas ini (butuh akun Railway
  user); skrip build/start mengikuti pola ForgeBase dan siap dipakai
  (lihat `DEPLOY-CHECKLIST.md`).
- **Run paralel**: `test/e2e.sh` kanonis memakai port tetap + `pkill`
  global, sehingga dua run bersamaan di VM yang sama saling merusak
  (terbukti di run4: 358 passed, 121 failed — angka itu TIDAK VALID sebagai
  bukti kerusakan, penyebabnya tabrakan port, bukan regresi). Verifikasi
  hijau penuh di tugas ini memakai salinan terisolasi + port acak per run
  (`/tmp/make-verify-copy.sh`); run kanonis tunggal di mesin sepi
  diharapkan hijau dengan kode yang sama.

## Audit keamanan (2026-12-02, tim audit)

Audit penuh + perbaikan sampai siap publik (login tetap email + kata sandi,
tanpa Google/OAuth/MFA/reset — sesuai keputusan user 03:16 WIB). Tes
keamanan baru di `test/security-e2e.sh` (S1–S19, 130 checks), dipanggil
`test/e2e.sh` bagian 35 melawan backend live yang sama, sebelum cleanup.
Dijalankan terisolasi di `/tmp/sbcloud-audit` (salinan repo, port
3110/18082/18083/19094/19095/12537/12538/3102/5353, tanpa `pkill` global)
karena repo asli dipakai agen lain secara bersamaan.

### Hasil run final (run4, 2026-12-02 ~21:00 WIB): main 133/0, security 130/0, dashboard 239/0, total 502/0, EXIT=0

| # | Serangan / cek | Hasil yang diharapkan | Bukti |
|---|---|---|---|
| S1 | Brute force login (6x salah) | 429 + `Retry-After`; akun terkunci dari IP mana pun (per-email); akun lain tetap 200 | `POST /api/auth/login` |
| S2 | Brute force change-password | 429 per-user; user lain tetap bisa ganti (200) | `POST /api/auth/change-password` |
| S3 | Private tanpa token | 401 di 11 endpoint (zones/DNS/logs/workers/buckets/KV/D1/queues/pages/settings) | `GET` tanpa `Authorization` |
| S4 | Zona user A oleh user B | 404 (bukan 403 — keberadaan tidak bocor); admin 200; list B tidak berisi zona A | `GET /api/zones/:id` |
| S5 | Worker/bucket/D1/KV/queue/page user A oleh B | 404 di semua operasi baca/tulis | `GET/POST/PUT` lintas tenant |
| S6 | Signup dengan `role:"admin"` | tetap `role:"user"` | `POST /api/auth/signup` |
| S7 | Secret di log server | nilai `JWT_SECRET` + kata sandi admin tidak muncul di `/tmp/sbcloud.log` | `grep -F` |
| S8 | Registrar API key | simpan admin-only (user 403); `GET /api/settings` tidak mengembalikan nilainya (admin maupun user); register user 403, admin tanpa registrar 503 `registrar_not_configured` | `POST /api/domains/registrar-key`, `GET /api/settings` |
| S9 | Header keamanan + CORS | CSP ketat di `/` + `/api/health` (tanpa `unsafe-inline`); `/sites/` CSP user-content (inline script publisher diizinkan, framing tetap dilarang); origin jahat tidak dapat `Access-Control-Allow-Origin` | `curl -I` |
| S10 | D1 console guard | `DROP TABLE/DATABASE`, `DELETE` tanpa `WHERE`, multi-statement, `sqlite_master`, `PRAGMA`, `ALTER`, `TRUNCATE` -> 400 `sql_blocked`; `CREATE/INSERT/SELECT` legit jalan; import `DROP` diblokir; injeksi SQL via konten DNS ditolak, tabel utuh | `POST /api/d1/:id/query` |
| S11 | Worker sandbox | `require('fs')` + `process.env` ditolak saat deploy (400 `invalid_script`); `while(true){}` timeout <10 dtk, server tetap hidup; `fetch` ke `127.0.0.1` + `169.254.169.254` diblokir; worker legit tetap jalan | `POST /api/workers`, `POST /api/workers/:id/test` |
| S12 | Pages zip slip | entri `../` ditolak 400, tidak ada file lolos ke `backend/data/`; symlink di dalam zip dilewati (tidak ikut deploy) | upload `.zip` |
| S13 | Validasi input | kata sandi <8 / >128, email buruk, domain buruk, nama bucket buruk ditolak; id tidak dikenal 404 | signup/zones/buckets |
| S14 | Durable Objects | REST lintas tenant 404; WS tanpa token tidak connect; WS token pemilik connect; WS token user lain tidak connect ke room A | `POST/GET /api/do/:class/:id`, klien WS Node |
| S15 | Presigned URL palsu | token HMAC dengan secret lama `sbcloud-presign` -> 403; URL presigned asli -> 200 + isi benar | `GET /o/:bucket/:key?token=` |
| S16 | Clearance cookie palsu | cookie HMAC dengan secret lama `sbcloud-clearance` -> 403; challenge terpecahkan -> 200 + cookie asli -> 200 | `/p/:zone/` + `under_attack` |
| S17 | Error tanpa stack/secret | body 404/400 tidak mengandung `stack` maupun nilai `JWT_SECRET` | `GET /api/does-not-exist`, bad JSON |
| S18 | Injeksi header email | CR/LF di `to` ditolak 400 (sebelum cek SMTP) | `POST /api/email/send` |
| S19 | Isolasi worker di proxy | worker B tidak menjawab di zona A; worker A tetap menjawab di zona A | `GET /p/seczone-a-<tag>-local/...` (nama zona diberi tag unik per run) |

### Lubang yang ditemukan & diperbaiki (file + bukti)

1. **Secret fallback hardcode** — `storage.js` presign pakai
   `JWT_SECRET || 'sbcloud-presign'`, `waf.js` clearance pakai
   `JWT_SECRET || 'sbcloud-clearance'` (konstanta publik -> token/cookie
   bisa dipalsukan siapa pun). Perbaikan: satu `getSigningSecret()` di
   `lib/auth.js`, tanpa fallback. Bukti: S15/S16 (token palsu 403).
   `ADMIN_PASSWORD` tanpa panjang minimum -> kini wajib >=12 karakter di
   production (dan placeholder `<...>` ditolak); `JWT_SECRET` <32 /
   placeholder ditolak saat start production (dibuktikan boot test T1–T6).
2. **Brute force** — login sudah dibatasi agen lain (per email 5 + per IP
   20, lockout 900 dtk). Yang belum ada dan ditambahkan: change-password
   (per akun 5 + per IP 20) + signup gagal per IP (5). Bukti: S1/S2.
3. **Akses privat (lubang terbesar)** — `zones.owner_id` ada tapi tidak
   pernah diisi; semua route zona mengembalikan zona siapa pun; worker/
   bucket/KV/D1/queue/page/domain/spectrum/access-app tanpa owner sama
   sekali; WS DO tanpa auth. Perbaikan: migrasi `owner_id` di `lib/db.js`
   (+ tabel `do_objects`), `lib/ownership.js`, semua route memakai
   lookup ownership (404 lintas tenant), settings/access admin-only,
   WS DO butuh JWT + owner. Bukti: S3–S6, S14, S19.
4. **Kebocoran secret** — `GET /api/settings` mengembalikan SEMUA settings
   termasuk `registrar_api_key`; dashboard merender semua key/value.
   Perbaikan: GET meredaksi key secret (hanya nama key), PUT menolak key
   secret + batasi non-admin ke `account_name`; error handler pesan umum
   di production + log hanya pesan. Bukti: S7/S8/S17.
5. **Validasi + D1 guard** — guard lama hanya blokir DROP DATABASE/PRAGMA/
   ATTACH/DETACH/VACUUM/`sqlite_master` (tidak blokir DROP TABLE, DELETE
   tanpa WHERE, TRUNCATE, ALTER, multi-statement). Perbaikan:
   `lib/sql-guard.js` + pemakaian di D1 query/import + binding D1 worker;
   validasi panjang/pola di zona/DNS/spektrum/bucket/worker/DO; email
   divalidasi sebelum cek SMTP + `smtp.js` melempar bila ada CR/LF.
   Bukti: S10/S13/S18.
6. **Header + CORS** — tidak ada header keamanan sama sekali; tidak ada
   CORS allowlist. Perbaikan: `lib/security-headers.js` (CSP ketat,
   HSTS, nosniff, DENY, Referrer-Policy, Permissions-Policy) di semua
   respons + `ALLOWED_ORIGINS` (default same-origin; `*` tidak pernah
   direfleksikan); origin/worker/`_headers` tidak boleh menimpa header
   server; challenge page ditulis ulang tanpa JavaScript (redirect
   `?sb_challenge=solved`) supaya lolos CSP relaxed (script `'none'`).
   Bukti: S9.
7. **Worker sandbox** — `Buffer` + `fetch` host mentah (SSRF ke
   127.0.0.1/169.254.169.254) + `setTimeout` host diekspos; `vm` tanpa
   `codeGeneration` (escape via Function); handler dipanggil langsung
   dari host (sync `while(true){}` lolos dari timeout vm); binding D1
   tanpa guard; binding tanpa cek owner; proxy menjalankan SEMUA worker
   di SEMUA zona. Perbaikan: `lib/worker-runtime.js` ditulis ulang
   (static scan + `codeGeneration:{strings:false,wasm:false}`, tanpa
   Buffer, guarded fetch dengan validasi IP saat connect + redirect
   maks 5, handler via `vm.Script` + timeout, `setTimeout` sandbox
   maks 10 timer, D1 binding pakai guard, `checkWorkerBindings`, isolasi
   proxy per owner). Bukti: S11/S19. Catatan: bentuk binding dashboard
   `{type,id}` + syntax check `new vm.Script` ditambahkan tim paralel
   lain setelah penulisan ulang ini (lihat "Bug yang ditemukan" no. 11).

### Catatan verifikasi: run3 tidak valid, run4 yang sah

- Run3 (security 59/71) **tidak valid** sebagai bukti kerusakan: suite
  berjalan melawan backend basi (proses lama, DB di inode yang sudah
  dihapus — `rm -rf backend/data` + restart gagal `EADDRINUSE`), nama
  user/zona/sumber daya tidak unik antar run (`email_exists` /
  `too_many_attempts`), dan 3 kegagalan signup validasi S13 menumpuk di
  counter IP `127.0.0.1` sampai lockout 5 dtk. Perbaikan tes (bukan
  kode produk): semua nama diberi tag unik per run (`SEC_TAG=$(date
  +%s)`, diekspansi benar di payload single-quote via `'"$SEC_TAG"'`),
  3 signup validasi S13 memakai XFF berbeda (`203.0.113.91/.92/.93`),
  dan backend dijalankan/dimatikan lewat PID node langsung (bukan PID
  rantai shell). Bukti perbaikan: suite keamanan standalone **130/0
  dua kali berurutan** melawan backend + DB yang sama (run D dan E),
  lalu run4 penuh **502/0, EXIT=0**. Kata terlarang hasil grep repo
  (backend + dashboard + tes): **0** — nilai lama `sbcloud-presign` /
  `sbcloud-clearance` hanya tersisa di `test/security-e2e.sh` sebagai
  input serangan palsu S15/S16 (bukan fallback produksi).

### Sisa risiko (jujur)

- **Pages same-origin**: konten Pages (`/sites/`) jalan di origin yang
  sama dengan dashboard — JavaScript publisher bisa memanggil API dengan
  kredensial browser korban bila korban login (tidak ada pemisahan origin
  per tenant). Mitigasi: CSP user-content tetap melarang framing/plug-in;
  pemisahan origin butuh subdomain per page (belum dibangun).
- **D1 tanpa timeout eksekusi**: `node:sqlite` sinkron — query berat
  (mis. `SELECT` dengan `LIKE` di tabel besar) memblokir event loop
  sampai selesai. Guard hanya membatasi jenis statement, bukan durasi.
- **Worker microtask loop**: sync loop di dalam kelanjutan async
  (`.then`/`await` setelah `Promise.race`) tidak bisa dipotong `vm`
  timeout; hanya handler sync + callback `setTimeout` yang terpotong.
- **`X-Forwarded-For` dipercaya** untuk IP klien (rate limit login,
  auto-ban, log): di balik proxy tepercaya ini benar; tanpa proxy di
  depan, penyerang bisa memalsukan XFF.
- **Origin fetch ke IP privat disengaja**: pemilik zona mengonfigurasi
  origin-nya sendiri, jadi proxy ke `127.0.0.1:<port>` adalah fitur
  (bukan SSRF) — berbeda dengan `fetch` worker yang dijaga.
- **JWT di `localStorage`** (`sbcloud_token`): XSS di dashboard bisa
  mencuri token. Mitigasi: CSP ketat tanpa inline script; cookie
  HttpOnly belum dipakai untuk API (cookie `sbcloud_session` hanya
  dibaca sebagai alternatif Bearer).
- **Waiting-room flaky**: tes "queue drained after token admission"
  gagal 1x di run2 dan 1x dari 11 ronde reproduksi lokal — race antara
  pelepasan slot aktif (`res.on('finish')`) dan retry token; logika
  antrean tidak diubah audit ini (hanya header CSP di halaman 503).
  Tes ini **lolos di run3 (main) dan run4 (penuh)**, tapi race-nya
  belum terbukti/diatasi — perlu investigasi lanjutan bila frekuensi naik.
- **Verifikasi bersamaan**: selama audit ini ada 2–3 run verifikasi
  agen lain yang hidup bersamaan (`/tmp/sbcloud-verify`,
  `/tmp/sbcloud-clean`, backend agen lain :3199/:3101); run4 memakai
  port unik + tanpa `pkill` supaya tidak saling merusak. Pelajaran dari
  run3: backend basi dengan cwd `(deleted)` + DB inode terhapus adalah
  mode gagal yang sunyi — verifikasi wajib memastikan PID node yang
  hidup memang memakai DB yang sedang diperiksa (`ss -ltnp` +
  `/proc/<pid>/cwd` + isi DB), bukan hanya `curl /health`.
