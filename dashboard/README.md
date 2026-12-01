# SB Cloud — Dashboard

Dashboard web SB Cloud (tiruan Cloudflare yang berfungsi penuh). HTML/JS murni
tanpa build step, hash routing (`#/...`), grafik digambar sendiri dengan SVG
(tanpa library grafik). Responsif: di HP sidebar menjadi drawer.

## Cara buka

**Cara resmi (produksi):** backend menyajikan folder ini dari `/`.

```bash
cd ~/workspace/sb-cloud/backend
PORT=3000 node src/index.js
# buka http://localhost:3000/
```

> Catatan integrasi (2026-12-02): backend sudah menyajikan folder ini dari
> `/` (GET `/` -> `index.html`, `/app.js`, `/styles.css`) dan semua endpoint
> di bawah yang tadinya "menunggu" sudah diimplementasikan (terverifikasi
> via curl di `test/e2e.sh`, 79 tes hijau — lihat `../E2E-REPORT.md`).
> Yang belum: klik manual di browser.

**Cara uji lokal (sementara):** jalankan backend di satu port, lalu proxy
kecil yang menyajikan folder ini dan meneruskan `/api/*` ke backend:

```js
// contoh proxy uji (node, tanpa dependensi): serve file statis dari
// dashboard/, teruskan /api/* ke http://127.0.0.1:3101
```

Token login disimpan di `localStorage` (`sbcloud_token`), zona aktif di
`sbcloud_zone`. Semua request memakai `Authorization: Bearer <jwt>` (cookie
`sbcloud_session` juga diterima backend).

## Struktur

- `index.html` — shell: sidebar, topbar, zona picker, wadah view/modal/toast
- `styles.css` — tema terang ala Cloudflare (aksen oranye), responsif
- `app.js` — seluruh aplikasi: API client, router, semua halaman

## Halaman + endpoint yang dipakai + status

Status diuji langsung terhadap backend yang sedang berjalan (2026-12-02,
DB uji terpisah, origin lokal): signup/login, buat zona, proxy 4 request
nyata, lalu semua endpoint di bawah dipanggil via curl. "Terverifikasi"
berarti respons `{"ok":true,...}` nyata diterima dan bentuk datanya cocok
dengan yang dibaca dashboard. "Menunggu endpoint" berarti backend
mengembalikan 404 `not_found` — halaman sudah jadi dan menampilkan pesan
tersebut dari API, tanpa data karangan.

| Halaman (hash) | Endpoint | Status |
|---|---|---|
| Login/Signup (`#/login`, `#/signup`) | POST `/api/auth/signup`, POST `/api/auth/login`, POST `/api/auth/logout`, GET `/api/auth/me` | Terverifikasi |
| Overview (`#/`) | GET `/api/zones`, GET `/api/zones/:id/analytics?range=24h`, GET `/api/zones/:id/logs?per_page=100` (grafik per jam), POST `/api/zones/:id/test-origin` | Terverifikasi (4 request nyata, analytics requests=4) |
| DNS (`#/dns`) | GET/POST `/api/zones`, GET/POST/PUT/DELETE `/api/zones/:id/dns`, GET `/api/zones/:id/dns-check`, POST `/api/zones/:id/test-origin` | Terverifikasi (dns-check via dns.google) |
| SSL/TLS (`#/ssl`) | PUT `/api/zones/:id` (`ssl_mode`), POST `/api/zones/:id/ssl/issue`, GET `/api/zones/:id/ssl/status`, POST `/api/zones/:id/ssl/upload` | Terverifikasi (issue tanpa acme-client -> `acme_unavailable` jujur; status + self-signed terverifikasi; upload PEM terverifikasi manual) |
| Security (`#/security`) | PUT `/api/zones/:id` (`bot_fight`, `under_attack`), CRUD `/api/zones/:id/rules`, GET + PUT `/api/zones/:id/managed-rules/:ruleset`, CRUD `/api/zones/:id/ratelimits`, CRUD `/api/zones/:id/ip-rules`, GET `/api/zones/:id/logs` (Bot Score), GET `/api/zones/:id/ddos-events`, POST `/api/zones/:id/ip-reputation/refresh`, GET `/api/challenge/widget.js`, POST `/api/challenge/verify` | Terverifikasi (termasuk field `bot_score` di custom rule + `bot_score` tersimpan di log, ddos-events, refresh reputasi, challenge widget/verify) |
| Caching (`#/caching`) | GET/PUT `/api/zones/:id/cache-settings`, POST `/api/zones/:id/purge`, GET `/api/zones/:id/cache-stats` | Terverifikasi; Tiered Cache: L1 hits = `requests_hit`, L2 = entri + byte disk regional (`cached_entries`, `cached_bytes_disk`) |
| Rules (`#/rules`) | CRUD `/api/zones/:id/cache-rules`, `/redirect-rules`, `/transform-rules`, `/config-rules` | Terverifikasi (keempat jenis) |
| Analytics (`#/analytics`) | GET `/api/zones/:id/analytics?range=24h\|7d`, GET `/api/zones/:id/logs?path=&status=&page=` | Terverifikasi (top paths/countries, status codes, origin p50/p95, log + bot score) |
| Workers (`#/workers`) | GET/POST/PUT/DELETE `/api/workers`, GET `/api/workers/:id`, GET `/api/workers/:id/versions`, POST `/api/workers/:id/rollback/:version`, GET `/api/workers/:id/logs`, POST `/api/workers/:id/test` | Terverifikasi. Format script runtime backend adalah CommonJS (`async function fetch(req, env) {...}` atau `module.exports.fetch`) — template editor memakai format itu |
| Pages (`#/pages`) | GET/POST `/api/pages` (multipart zip), GET `/api/pages/:name/deployments`, POST `/api/pages/:id/deploy`, GET/POST `/api/pages/:id/domains`, preview `/sites/:name/` | Terverifikasi (upload zip, preview 200, `_redirects`/`_headers` terdeteksi dari daftar file deployment) |
| Storage (`#/storage`) | CRUD `/api/buckets`, GET/POST/DELETE `/api/buckets/:id/objects`, GET `/api/buckets/:id/objects/:key`, GET `/api/buckets/:id/objects/:key/presign` | Terverifikasi (upload, download, presigned URL `/o/...?token=...`) |
| KV & D1 (`#/data`) | GET/POST/DELETE `/api/kv-namespaces`, GET `/api/kv/:namespace`, PUT/DELETE `/api/kv/:namespace/:key`, GET/POST/DELETE `/api/d1`, POST `/api/d1/:id/query`, GET `/api/d1/:id/export`, POST `/api/d1/:id/import` | Terverifikasi (KV TTL, D1 satu statement per query — backend hanya menjalankan statement pertama) |
| Queues & Durable Objects (`#/queues`) | CRUD `/api/queues`, POST `/api/queues/:id/send`, GET `/api/queues/:id/dlq`, GET/POST `/api/do/:class/:id` (state key/value), WS `/ws/do/:class/:id` | Terverifikasi (termasuk WS: pesan `connected` diterima) |
| Load Balancing (`#/lb`) | CRUD `/api/zones/:id/pools` (health per origin) | Terverifikasi |
| Zero Trust (`#/access`) | GET/POST/DELETE `/api/access/apps`, GET/POST/DELETE `/api/access/policies` | Terverifikasi |
| Email Routing (`#/email`) | GET/POST/DELETE `/api/zones/:id/email-routing`, GET `/api/zones/:id/email-routing/dns`, GET `/api/email/status` | Terverifikasi (SMTP `configured:false` + cara setting tampil jujur) |
| Settings (`#/settings`) | GET/PUT `/api/settings`, POST `/api/auth/change-password` | Terverifikasi (akun, plan, `account_name`; form Ganti Kata Sandi di halaman memanggil endpoint change-password: validasi min 8 karakter + konfirmasi cocok, sukses mengosongkan field) |
| Multi-Region Edge (`#/edges`) | GET `/api/edges`, POST `/api/edges/:id/probe` | Terverifikasi (node local/ID-Jakarta + probe latency) |
| Smart Routing (`#/routing`) | GET `/api/zones/:id/smart-routing` | Terverifikasi (rute + origin terpilih dari latency) |
| Domain Management (`#/domains`) | GET `/api/domains/check?name=...`, POST `/api/domains/register`, POST `/api/domains/registrar-key`, GET `/api/domains` | Terverifikasi (cek DNS; register tanpa key -> `registrar_not_configured`) |
| Waiting Room (`#/waiting-room`) | GET/POST `/api/zones/:id/waiting-room` | Terverifikasi (config + antrean FIFO + token cookie, 1 masuk + 1 antre saat max_concurrent=1) |
| Spectrum / TCP Proxy (`#/spectrum`) | GET/POST/DELETE `/api/spectrum` | Terverifikasi (echo TCP lokal lewat port listen) |

## Yang menunggu endpoint (backend)

Semua endpoint yang tadinya menunggu di daftar ini sudah diimplementasikan
di backend (ronde lanjutan 2026-12-02, `test/e2e.sh` 79 tes hijau):

1. `GET /api/edges`, `POST /api/edges/:id/probe` — hidup
2. `GET /api/zones/:id/ddos-events`, `POST /api/zones/:id/ip-reputation/refresh` — hidup
3. `GET /api/zones/:id/smart-routing` — hidup
4. `GET /api/domains/check?name=...`, `POST /api/domains/register`, `POST /api/domains/registrar-key`, `GET /api/domains` — hidup
5. Field `bot_score` di WAF custom rules — diterima backend (operator `<`, `>`, `=`) dan dievaluasi di proxy; `bot_score` juga tersimpan di log
6. `POST /api/zones/:id/ssl/issue`, `GET /api/zones/:id/ssl/status`,
   `POST /api/zones/:id/ssl/upload` — hidup (issue mengembalikan error jujur `acme_unavailable` karena library acme-client tidak terpasang + panduan manual)
7. `GET/POST /api/zones/:id/waiting-room` — hidup
8. `GET/POST/DELETE /api/spectrum` — hidup
9. `GET /api/challenge/widget.js`, `POST /api/challenge/verify` — hidup
10. Endpoint ganti kata sandi `POST /api/auth/change-password` — hidup (form Ganti Kata Sandi di halaman Settings sudah terhubung: password lama benar -> 200, salah -> error, baru < 8 karakter -> error)
11. Backend menyajikan folder `dashboard/` dari `/` — hidup (`GET /` -> HTML dashboard)

## Label jujur yang dipakai

- "single-region edge" (footer), "multi-region (3 lokasi)" (halaman Edges)
- "Managed Ruleset (ModSecurity CRS)"
- "Bot Score (heuristik SB Cloud, 1–99)"
- "storage S3-compatible lokal"
- "Smart Routing (pengukuran latency aktif)"
- "Turnstile-like challenge (proof-of-work)"
- "proxy TCP, bukan Magic Transit" (Spectrum)
- DDoS: "proteksi single-node + rate limiting agresif"
- Domain: "SB Cloud bukan registrar"

## Verifikasi yang sudah dilakukan (2026-12-02)

- `node --check app.js` lolos; tidak ada kata terlarang di folder dashboard.
- Backend dijalankan lokal di port 3101 dengan DB uji terpisah
  (`DB_PATH=/tmp/sbcloud-test/sbcloud.db`), origin palsu di 18081.
- Alur penuh via curl: signup → login → me → buat zona → test-origin
  (reachable, 200, 16 ms) → 4 request lewat proxy `/p/:zone/` → analytics
  (requests=4, top paths, p50/p95) → logs → DNS tambah → WAF rule tambah
  → managed rules → rate limit → IP rule → 4 jenis rule → purge →
  worker (buat, baca, test, versions, logs) → Pages upload zip + preview
  200 → bucket + object upload/download/presign → KV put/list → D1
  create/insert/select → queue send/dlq → pool → Access app/policy →
  email rule + DNS + status → settings → DO key/value + WS connect.
- Dashboard disajikan lewat proxy uji same-origin di port 3102:
  `index.html` 200, `app.js` 200, `styles.css` 200, login via proxy OK.
- Semua artefak uji dihapus via API; server uji dimatikan.
- Yang belum: klik manual di browser (tidak tersedia untuk subagent ini).
  Verifikasi end-to-end setelah backend menyajikan dashboard dari `/` serta
  setelah endpoint "menunggu" diimplementasikan sudah dilakukan via curl di
  `test/e2e.sh` (79 tes hijau, lihat `../E2E-REPORT.md`).
