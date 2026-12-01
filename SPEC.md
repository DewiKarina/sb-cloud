# SB Cloud — SPEC

Spesifikasi perilaku backend. Semua endpoint mengembalikan
`{ok:true, data:...}` atau `{ok:false, error:{code, message}}`.

## 1. Auth — `/api/auth/*`

- `POST /signup` `{email, password>=8}` -> user + JWT + cookie `sbcloud_session`.
  Email duplikat -> 409.
- `POST /login` `{email, password}` -> JWT + cookie. Salah -> 401.
  Menerima juga `application/x-www-form-urlencoded` (form halaman Access).
  Dengan `?next=...`, login berhasil redirect 302 ke `next`.
  Brute-force: 5 gagal per email / 20 per IP dalam 15 menit -> kunci
  15 menit, 429 `too_many_attempts` + header `Retry-After` (atur via
  `LOGIN_MAX_ATTEMPTS`, `LOGIN_MAX_ATTEMPTS_IP`, `LOGIN_LOCKOUT_SECONDS`).
  Respons gagal identik untuk email ada/tidak ada (tidak ada enumerasi
  akun). Login hanya email + kata sandi — Google/OAuth, MFA, dan reset
  via email sengaja TIDAK dibangun (keputusan user 2026-12-02, lihat
  README "Rencana berikutnya").
- `POST /logout` -> hapus cookie. `GET /me` -> user dari token.
- Hash: PBKDF2-HMAC-SHA512, 100.000 iterasi, salt 16 byte. JWT HS256, expiry
  7 hari, secret dari env `JWT_SECRET`.
- Admin pertama dari env `ADMIN_EMAIL` + `ADMIN_PASSWORD` (tanpa default
  lemah di kode; kalau env kosong, backend jalan tanpa admin seed).
- **Rilis ini login email + kata sandi saja** (keputusan user 2026-12-02
  03:16 WIB). Tidak ada login Google/OAuth, MFA, atau lupa/reset kata sandi
  via email — ketiganya fitur nanti, bukan untuk rilis publik ini.

## 2. Zones — `/api/zones`

- CRUD. Field: `domain`, `origin_host`, `origin_port`, `origin_protocol`
  (`http`/`https`), `ssl_mode` (`Off`/`Flexible`/`Full`/`Full Strict`,
  default `Full`), `status` (`Active`/`Pending`), `plan_id`.
- `POST /api/zones/:id/test-origin` -> fetch nyata ke origin:
  `{reachable, status, latency_ms, bytes}` (atau `error`). Full Strict +
  cert invalid -> status 526.
- Plans sebagai feature gate di DB (`plans` free/pro/business). Kuota
  dicek di API: DNS records, WAF rules, pools (dan workers/buckets/dll
  lewat validasi terkait). Kuota habis -> 402 `plan_limit`.

## 3. DNS — `/api/zones/:id/dns`

- CRUD. Tipe: A, AAAA, CNAME, MX, TXT, SRV, CAA. Validasi per tipe:
  IP valid (A/AAAA), MX `<priority> <host>`, SRV
  `<priority> <weight> <port> <target>`, CAA `<flags> <tag> <value>`.
- Proxy toggle hanya A/AAAA/CNAME (yang lain -> 400).
- TTL: `1` = Auto (300 detik saat dijawab DNS).
- **Keputusan apex CNAME: DITOLAK** dengan error `apex_cname_rejected`
  (bukan flattening). Gunakan A/AAAA di apex, atau CNAME di subdomain.
- Server DNS otoritatif: `backend/src/dns-server.js` (UDP/TCP, port 53
  default, env `DNS_PORT`). Menjawab A/AAAA/CNAME/MX/TXT/SRV/CAA dari DB,
  termasuk mengikuti CNAME ke target yang ada di zona. NXDOMAIN kalau
  tidak ada jawaban. Batasan: di Railway port 53 tidak terekspos.
  Batasan sandbox VM: kirim UDP loopback diblokir (`send EPERM`) sehingga
  `dig` UDP timeout di VM ini — kode server tetap benar (diuji langsung
  via `handleDnsQuery` di `test/dns-unit.js`), TCP jalan, dan DoH adalah
  alternatif yang berfungsi.
- `GET /api/zones/:id/dns-check?type=A&name=...` -> jawaban live via
  resolver publik `dns.google` (DoH — alternatif saat port 53 tidak
  terekspos).

## 4. Reverse proxy — `/p/:zoneSlug/*` + host-based

- Forward method/headers/body ke origin. Header yang disetel:
  `CF-Connecting-IP`, `X-Forwarded-For`, `CF-Ray` (unik per request),
  `CF-Cache-Status` (`HIT`/`MISS`/`DYNAMIC`/`BYPASS`).
- `ssl_mode`: `Flexible` -> http ke origin walau visitor https; `Full` ->
  https tanpa validasi ketat; `Full Strict` -> https dengan validasi cert,
  cert invalid -> 526; `Off` -> http.
- Pipeline WAF (urutan wajib): `ddos_l7` -> `custom` -> `ratelimit` ->
  `managed` -> `bot`. IP Access Rules dievaluasi setelah DDoS: `Allow`
  melewati sisa tahap WAF, `Block` -> 403, `Challenge` -> JS challenge.
  Aksi tiap tahap: Block 403 / Managed Challenge / Log / Skip.
- Setelah WAF: cek Zero Trust Access -> redirect rules -> cache rules ->
  transform -> config -> worker routes -> pool/origin -> cache -> log.
- Semua request proxy dicatat ke `request_logs` (append-only).

## 5. Security

- Custom rules `/api/zones/:id/rules`: field `path/method/host/user_agent/
  ip/country/query/header:<nama>/cookie:<nama>`, operator
  `contains/equals/starts_with/regex`, aksi `Block/Managed Challenge/Log/
  Skip`, urutan `position`.
- Managed rules `/api/zones/:id/managed-rules`: ruleset `sqli`, `xss`,
  `traversal`, `rce` — regex ala ModSecurity CRS, **dilabeli jelas sebagai
  pengganti Managed Ruleset, bukan produk Cloudflare**. Toggle per ruleset.
  Contoh: `?id=1' OR '1'='1` -> 403.
- Rate limiting `/api/zones/:id/ratelimits`: sliding window per IP+path,
  mis. 10 req/menit ke `/login*` -> 429 + header `Retry-After`.
- IP Access Rules `/api/zones/:id/ip-rules`: Block/Challenge/Allow per
  IP/CIDR.
- Bot Fight Mode: toggle per zona (`bot_fight`). Skor heuristic 0-100
  (UA kosong +40, UA bot/headless terkenal +50/+20, header accept hilang
  +10): skor >= 40 -> challenge. **Dilabeli heuristic, bukan skor ML.**
  Challenge: halaman interstitial tanpa JavaScript — meta-refresh +
  tautan `?sb_challenge=solved` (header lama `X-SB-Challenge: solved`
  masih diterima) -> set cookie clearance `sbcloud_clearance`
  (HMAC-SHA256 dengan JWT secret, 4 jam) -> lolos. Cookie clearance
  yang dipalsukan dengan secret lama/placeholder tidak berlaku.
- Under Attack Mode: toggle per zona (`under_attack`) -> challenge untuk
  semua visitor.
- DDoS L7 dasar: burst > 100 req/10 detik per IP -> block 60 detik.
  **Dilabeli proteksi dasar single-node, bukan serapan Tbps.**

## 5a. Multi-tenant & hardening (audit keamanan 2026-12-02)

- **Kepemilikan (ownership):** setiap resource tenant (zone, worker,
  bucket, KV namespace, D1, queue, page, domain, spectrum, Durable
  Object) punya `owner_id`. Non-admin hanya melihat/mengubah miliknya
  sendiri; akses ke milik tenant lain dijawab **404** (bukan 403) supaya
  keberadaan resource tidak bocor; admin melihat semua. Baris lama tanpa
  `owner_id` hanya bisa diakses admin (fail closed). Worker hanya jalan
  di zona milik pemilik yang sama (atau di semua zona bila worker milik
  admin). Binding worker (KV/D1/R2/queue) hanya boleh menunjuk resource
  milik pemilik worker. Signup tidak bisa membuat admin (`role` di body
  diabaikan).
- **Brute force auth:** login dibatasi per email (5 gagal) + per IP (20
  gagal) dalam jendela 15 menit, lalu lockout (default 900 dtk;
  `LOGIN_MAX_ATTEMPTS*` / `LOGIN_LOCKOUT_*`). Change-password dibatasi
  per akun (5) + per IP (20); signup gagal dibatasi per IP (5). Yang
  terkunci mendapat `429` + header `Retry-After`.
- **Secret:** backend menolak start di production bila `JWT_SECRET`
  hilang / < 32 karakter / placeholder (`changeme`, `secret123`,
  `<...>` dari `.env.example`). `ADMIN_EMAIL`/`ADMIN_PASSWORD` wajib
  dari env di production, kata sandi min 12 karakter (placeholder
  `<...>` ditolak). Satu secret penanda (`getSigningSecret()`) dipakai
  untuk JWT, presigned URL object, dan clearance cookie — tidak ada
  fallback hardcode. `GET /api/settings` tidak pernah mengembalikan
  nilai secret (`registrar_api_key`, dsb.) — hanya nama key yang
  terkonfigurasi; `PUT /api/settings` menolak key secret dan membatasi
  non-admin ke `account_name`. Error handler mengembalikan pesan umum
  tanpa stack trace di production; log server hanya mencatat pesan error.
- **Header keamanan + CORS:** semua respons membawa `Content-Security-
  Policy` ketat (`default-src 'self'`, tanpa `unsafe-inline` — dashboard
  tidak memakai inline script/style), `Strict-Transport-Security`,
  `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
  `Referrer-Policy`. Halaman interstitial/waiting-room/access-login
  memakai CSP relaxed (inline style saja, script `'none'` — challenge
  page tidak memakai JavaScript). Konten Pages (`/sites/`) memakai CSP
  user-content (inline script+style milik publisher diizinkan — itu
  memang kontennya — tapi tetap `frame-ancestors 'none'` dan
  `object-src 'none'`). Origin/worker/
  `_headers` tidak boleh menimpa header keamanan server. CORS ketat via
  `ALLOWED_ORIGINS` (default same-origin, bukan `*`).
- **D1 console guard** (`backend/src/lib/sql-guard.js`): satu statement
  per query; diblokir: `DROP TABLE`/`DROP DATABASE`, `DELETE` tanpa
  `WHERE`, `TRUNCATE`, `ALTER`, `PRAGMA`, `ATTACH`/`DETACH`, `VACUUM`,
  `REINDEX`, tabel sistem (`sqlite_master`/`sqlite_sequence`). Import
  boleh multi-statement tapi tiap statement dicek. Binding D1 worker
  memakai guard yang sama. Tidak ada timeout eksekusi SQL (node:sqlite
  sinkron) — risiko residual, lihat `E2E-REPORT.md`.
- **Worker sandbox** (`backend/src/lib/worker-runtime.js`): skrip
  divalidasi statis saat create/update (tolak `require(`, `process.`,
  `child_process`, `eval(`, `Function(`, `WebAssembly`, `Buffer`,
  `setInterval`, `__proto__`, `.constructor`; maks 200.000 karakter).
  Konteks `vm` dibuat dengan `codeGeneration: { strings: false,
  wasm: false }`; `Buffer` dan `fetch` host tidak diekspos. `fetch`
  worker dijaga SSRF: hanya http(s), host di-resolve dan IP privat/
  reserved ditolak saat connect (10/8, 172.16/12, 192.168/16, 127/8,
  169.254/16, 0/8, 100.64/10, `::1`, fe80::/10, fc00::/7, `localhost`),
  redirect maks 5 dan tiap hop divalidasi ulang, body maks 10 MB,
  timeout 10 dtk. Handler dipanggil lewat `vm.Script` dengan timeout CPU
  (sync `while(true){}` terpotong) + `Promise.race` untuk async;
  `setTimeout` worker dibatasi (maks 10 timer, delay maks 10 dtk,
  callback lewat `vm.Script` dengan timeout). CPU maks 1000 ms.
- **Durable Objects:** REST + WebSocket room butuh JWT (`?token=` atau
  cookie `sbcloud_session` untuk WS); state/room milik pemilik pertama
  yang menyentuhnya; tenant lain mendapat 404.
- **Pages:** upload zip dicek daftar entrinya dulu (tolak path absolut /
  `..`), symlink di dalam zip dilewati, total deploy maks 50 MB;
  serving dicek containment path + symlink (tidak bisa keluar dari
  direktori deployment).
- **Email:** `POST /api/email/send` memvalidasi semua alamat + subject
  sebelum cek SMTP (tolak CR/LF — header injection); `smtp.js`
  `buildMessage` juga melempar bila ada CR/LF di nilai header.

## 6. Caching

- Cache disk di `data/cache/`, key = method+host+path+query.
- Hanya by extension: `css/js/png/jpg/.../woff2/mp4/pdf/dll`. **`html` dan
  `json` TIDAK di-cache default.**
- Tidak di-cache kalau: `Cache-Control: private/no-store/no-cache/
  max-age=0`, ada `Set-Cookie`, atau method bukan GET.
- Edge TTL default: 200/206/301 = 120 mnt, 302/303 = 20 mnt, 404/410 =
  3 mnt (bisa di-override per zona dan per cache rule).
- `GET/PUT /api/zones/:id/cache-settings` (`edge_ttl`, `browser_ttl`,
  `cache_level`). `GET /api/zones/:id/cache-stats` (entri, byte, hit ratio
  dari log nyata). `POST /api/zones/:id/purge` (`{urls:[...]}` atau
  `{everything:true}`) — benar-benar menghapus file cache.

## 7. Rules (urutan evaluasi: redirect -> cache -> transform -> config)

- Cache Rules `/api/zones/:id/cache-rules`: pattern + `action` (`cache`/
  `bypass`) + `ttl_seconds`.
- Redirect Rules `/api/zones/:id/redirect-rules`: pattern -> target,
  status 301/302.
- Transform Rules `/api/zones/:id/transform-rules`: `phase` request/
  response, `set`/`remove` header.
- Config Rules `/api/zones/:id/config-rules`: pattern -> `ssl_mode`
  override dan/atau `cache_level` per path.

## 8. Analytics & logs

- `GET /api/zones/:id/analytics?range=24h|7d|30d`: requests, bandwidth
  cached vs uncached, cache hit ratio = cached/total, threats by action,
  status codes, origin p50/p95, top paths, top countries — semua dari
  `request_logs` nyata, tanpa data acak.
- `GET /api/zones/:id/logs?path=&status=&ip=&method=&page=&per_page=`:
  Log Explorer dengan filter + paginasi.
- Log mencatat: timestamp, zone_id, host, path, method, status, bytes,
  cache_status, ip_hash (SHA-256 16 hex pertama), user_agent, rule_action,
  latency_ms, country (dari header `CF-IPCountry`, default `XX`).

## 9. Workers — `/api/workers`

- CRUD: `name`, `script` JS, `routes` (pola `host/path` atau `/path`),
  `bindings`, `cpu_ms` (default 50, maks 1000), `cron`.
- Handler: `async function fetch(request, env) { ... }` atau
  `module.exports = { fetch }`. Dijalankan di sandbox Node `vm` dengan
  timeout (isolated-vm tidak dipakai — tanpa dependensi native).
  Mengembalikan `Response` (atau string / `{status, headers, body}`).
- Bindings: KV (`get/put/delete/list`), D1 (`query`), R2 (`get/put`),
  Queue (`send`). Route worker dievaluasi di proxy SEBELUM origin; kalau
  worker menjawab, origin tidak kena hit.
- Cron: checker tiap 30 detik, dukung `* * * * *` dan `*/N * * * *`
  (field menit).
- Versi: tiap deploy (PUT) menyimpan versi baru.
  `GET /api/workers/:id/versions`, `POST /api/workers/:id/rollback/:version`
  (rollback membuat versi baru dari isi versi lama).
- Log eksekusi + error nyata: `GET /api/workers/:id/logs`.
  `POST /api/workers/:id/test` menjalankan worker sekali dengan request
  buatan.

## 10. Pages — `/api/pages`

- `POST /api/pages`: multipart (file-file, atau satu file `.zip` yang
  diekstrak dengan perintah `unzip` sistem) ATAU JSON `{name, files:
  [{path, content, encoding}]}`. Disimpan di `data/pages/:name/:deployment/`.
- `GET /api/pages/:name/deployments` (list + `preview_url`),
  `POST /api/pages/:id/deploy` (deploy dari daftar file).
- `_redirects` (`/lama /baru 301`) dan `_headers` (blok path + header)
  diparse dan diterapkan saat serve.
- Serve di `/sites/:name/*` dan custom domain via
  `POST /api/pages/:id/domains` (host cocok -> serve site itu).

## 11. Storage (R2-like, lokal)

- `/api/buckets` CRUD (+ `is_public` toggle), `/api/buckets/:id/objects`
  (upload multipart atau JSON base64, download, list, delete).
- Metadata: content-type, etag (MD5), size.
- Presigned URL: `GET /api/buckets/:id/objects/:key/presign` -> token HMAC
  dengan expiry; download via `/o/:bucket/:key?token=...`. Bucket publik
  bisa diunduh tanpa token.
- **Dilabeli storage S3-compatible lokal; tidak ada klaim zero egress.**

## 12. KV + D1

- KV namespaces: `/api/kv-namespaces` CRUD. Keys: `/api/kv/:namespace`
  (list dengan `?prefix=`), `PUT /api/kv/:namespace/:key` (`{value, ttl}`
  detik), `GET`, `DELETE`. Key kedaluwarsa tidak dikembalikan.
- D1: `/api/d1` CRUD (satu file SQLite per DB di `data/d1/`),
  `POST /api/d1/:id/query` (SELECT/INSERT/UPDATE/DELETE/DDL; guard menolak
  `DROP DATABASE`, `PRAGMA`, `ATTACH`, `DETACH`, `VACUUM`; hasil SELECT
  dibatasi 1000 baris), import (multipart `.db` atau JSON `{sql}`),
  `GET /api/d1/:id/export` (unduh `.db`).

## 13. Queues — `/api/queues`

- CRUD, `POST /api/queues/:id/send` (`{message}` JSON).
- Consumer = worker yang di-bind ke queue (`consumer_worker_id`).
  Saat message masuk, consumer dijalankan (batch maks 10). Retry maks 3x
  dengan backoff 1 dtk / 2 dtk / 4 dtk, setelah itu masuk dead-letter:
  `GET /api/queues/:id/dlq`.

## 14. Durable Objects — `/api/do/:class/:id`

- Satu actor per (class, id) di memori proses ini; request diserialisasi
  (antrean per actor, satu request jalan dalam satu waktu). State SQLite
  per objek di `data/do/:class-:id.db`.
- REST: `GET` (semua state atau `?key=`), `POST`/`PUT` (`{key, value}`),
  `DELETE` (satu key atau semua).
- WebSocket room: `GET /ws/do/:class/:id` (upgrade WS, broadcast text
  frame ke semua koneksi di room yang sama).

## 15. Load Balancing — `/api/zones/:id/pools`

- Pools CRUD: origins list + weight, steering `round_robin`/`weighted`.
- Health check loop nyata tiap 10 detik (per pool: `check_interval`,
  `check_path`, `check_timeout`, `expected_status`); status terakhir
  disimpan per origin (`healthy`, `last_check`, `last_status`).
- Failover: origin yang koneksinya gagal saat proxy dilewati ke kandidat
  berikutnya; origin yang health-nya gagal tidak dipilih sebagai kandidat
  utama. Proxy memakai pool kalau zona punya pool aktif.

## 16. Zero Trust Access — `/api/access/*`

- Apps CRUD (`hostname`, `path_prefix`, allowlist email) + policies CRUD.
- Proxy cek SEBELUM fetch origin: host/path cocok app yang dilindungi ->
  wajib sesi login (cookie/JWT) dengan email di allowlist; kalau tidak ->
  302 ke `/access/login?next=...` + halaman login sederhana.
- **Tidak ada klaim VPN/WARP.**

## 17. Email Routing — `/api/zones/:id/email-routing`

- CRUD `address -> destination`.
  `GET /api/zones/:id/email-routing/dns` -> MX/TXT (SPF/DMARC) yang
  dibutuhkan.
- `GET /api/email/status` -> `{configured:false}` + cara setting kalau
  SMTP belum dikonfigurasi. `POST /api/email/verify` -> cek koneksi +
  AUTH nyata ke relay (tanpa mengirim). `POST /api/email/send` hanya
  mengirim kalau SMTP ada (klien SMTP penuh: EHLO/STARTTLS/AUTH
  PLAIN/LOGIN + DKIM RSA-SHA256 bila `SMTP_DKIM_PRIVATE_KEY` +
  `SMTP_DKIM_DOMAIN` diisi; tanpa dependensi); kalau belum ada ->
  503 dan **tidak pura-pura terkirim**.
- Forward nyata: bila `EMAIL_INBOUND_PORT` diisi, backend menjalankan
  listener SMTP masuk; mail ke alamat yang punya aturan diteruskan
  verbatim lewat relay ke `destination` (stempel `X-SB-Forwarded-For`,
  log di `GET /api/email/forwards`); alamat tanpa aturan ditolak 550,
  tanpa relay ditolak 451.

## 18. Settings & health

- `GET/PUT /api/settings` (nama akun, plan, dsb).
- `GET /api/health` -> `{ok:true}` (tanpa auth).
- `POST /api/auth/change-password` `{current_password, new_password>=8}` ->
  verifikasi PBKDF2 lama, simpan hash baru.

## 19. Alternatif fungsional (lihat CORRECTION-ALTERNATIVES.md)

- **Multi-region edge**: `GET/POST /api/edges`, `POST /api/edges/:id/probe`
  (ukur latency ke URL edge), `DELETE /api/edges/:id`. Seed node `local` /
  `ID-Jakarta`. Edge tercepat (latency terkecil) dicatat sebagai `edge_id`
  di `request_logs`. Label: "multi-region (3 lokasi)".
- **DDoS**: `GET /api/zones/:id/ddos-events` (agregasi log nyata: IP kena
  ban/rate-limit/block + daftar `ip_bans`), `POST .../ip-reputation/refresh`
  (daftar publik ipsum; offline -> daftar lokal + status jujur). Auto-ban:
  IP kena rate-limit 3x dalam 10 menit diblokir sementara 10 menit.
- **Smart Routing**: `GET /api/zones/:id/smart-routing` — rute aktif +
  latency rata-rata per origin dari `route_latency` (max 100 baris/origin,
  diisi health-check loop + request proxy nyata) + jalur terpilih + alasan.
- **Domain Management**: `GET /api/domains/check?name=...` (rantai
  RDAP -> WHOIS TCP 43 -> DNS publik; jawaban selalu menyebut
  `source: rdap|whois|dns` + `reason`; semua sumber gagal ->
  `available: null`),
  `GET/POST /api/domains` (registrar_lock, auto_renew, renew_reminder_days),
  `POST /api/domains/register` (hanya bila env registrar ada; tanpa itu
  `registrar_not_configured` + panduan nameserver). SB Cloud bukan registrar.
- **Bot Score 1–99** (heuristik): UA, header hilang, reputasi IP, burst,
  lolos challenge/proof-of-work. Kolom `bot_score` di `request_logs`;
  custom rule menerima field `bot_score` dengan operator `<`, `>`, `=`.
- **Challenge proof-of-work**: `GET /api/challenge/new`,
  `GET /api/challenge/widget.js`, `POST /api/challenge/verify`
  `{challenge, nonce, difficulty}` (atau `{token}`) -> verifikasi SHA-256
  server-side, terbitkan cookie clearance.
- **SSL**: `POST .../ssl/issue` (ACME via `acme-client` + HTTP-01 sudah
  di-wire, tantangan di `/.well-known/acme-challenge/`; default directory =
  Let's Encrypt STAGING — sertifikat staging tidak dipercaya browser,
  set `ACME_DIRECTORY_URL` ke production untuk sertifikat asli; domain
  non-publik -> `domain_not_public` + panduan certbot manual),
  `POST .../ssl/renew` + job auto-renew (sertifikat ACME < 30 hari
  kedaluwarsa diperpanjang otomatis, cek tiap 6 jam),
  `GET .../ssl/status`,
  `POST .../ssl/upload` `{cert,key}` (validasi PEM, simpan `data/certs/`),
  `POST .../ssl/self-signed` (openssl, dilabeli bukan Let's Encrypt).
- **Tiered Cache**: L1 memory (max 100 entri) + L2 disk regional
  (`data/cache/regional/`); `cache-stats` menampilkan `hits_l1`, `hits_l2`,
  `misses`, `hit_ratio`; header `X-SB-Cache-Tier`.
- **Waiting Room**: `GET/POST /api/zones/:id/waiting-room` (enabled,
  max_concurrent, queue_timeout_sec + status active/queued). Proxy: concurrent
  melebihi max -> antrean FIFO, halaman tunggu 503 + `Retry-After` + cookie
  `sbcloud_queue`; token terdepan diizinkan masuk saat slot kosong.
- **Spectrum**: `GET/POST/DELETE /api/spectrum` (TCP forward dua arah,
  hitung byte; di Railway port TCP tidak terekspos — lihat README).
- **Managed Ruleset CRS**: pola di `backend/src/rules/crs.json`, dibaca
  managed-rules dari file; `POST .../managed-rules/refresh` memuat ulang
  file + memeriksa ketersediaan feed CVE publik.
