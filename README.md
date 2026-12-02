# SB Cloud

SB Cloud adalah platform edge single-region yang bekerja sungguhan: reverse proxy
dengan pipeline WAF, DNS otoritatif, caching, Workers, Pages, storage mirip R2,
KV, D1, Queues, Durable Objects, load balancing, Zero Trust Access, dan email
routing. Backend murni Node.js (tanpa framework berat, tanpa dependensi npm
runtime) dengan SQLite lokal. Tanpa layanan berbayar.

> Kejujuran batasan: ini single-region edge, bukan jaringan Anycast global.
> Tidak ada klaim serapan DDoS multi-Tbps, Argo, atau Registrar ICANN.
> Managed Ruleset digantikan regex ala ModSecurity CRS (dilabeli jelas),
> skor bot adalah heuristic (dilabeli jelas), dan storage adalah storage
> lokal yang kompatibel S3 secara API — bukan R2 dengan zero egress.
> Alternatif fungsionalnya didokumentasikan di `CORRECTION-ALTERNATIVES.md`:
> multi-region edge (3 lokasi), Smart Routing dari pengukuran latency,
> challenge proof-of-work, cache 2 tingkat (L1 memory + L2 disk regional),
> Waiting Room nyata, dan Spectrum TCP proxy.

## Dashboard

Backend menyajikan folder `dashboard/` dari `/`:

```bash
cd backend
PORT=3000 node src/index.js
# buka http://localhost:3000/  -> dashboard (index.html, app.js, styles.css)
```

`/api/*`, `/p/*`, `/sites/*`, `/o/*`, `/ws/*`, dan `/access/login` tetap
ke handler masing-masing.

## Menjalankan lokal

```bash
cd backend
JWT_SECRET="<minimal 32 karakter, rahasia>" \
ADMIN_EMAIL="admin@contoh.id" \
ADMIN_PASSWORD="<kata sandi admin pertama>" \
PORT=3000 node src/index.js
```

- `GET /health` -> `{ok:true}`.
- Tanpa `ADMIN_EMAIL`/`ADMIN_PASSWORD`, backend tetap jalan tapi tanpa admin seed.
- Tanpa `JWT_SECRET` di development, secret acak dibuat per-boot (sesi tidak
  bertahan restart) dengan warning. Di production (`NODE_ENV=production`),
  backend menolak start kalau secret hilang, placeholder, atau < 32 karakter.
- Server DNS otoritatif terpisah (UDP/TCP port 53):
  `node src/dns-server.js [port]`, mis. `node src/dns-server.js 5353` untuk tes
  lokal lalu `dig +tcp @127.0.0.1 -p 5353 example.com A`.

## Login (keputusan rilis ini)

Login HANYA email + kata sandi (`POST /api/auth/signup`, `/login`,
`/logout`, `/change-password`, `GET /api/auth/me`; PBKDF2 100.000 iterasi +
JWT HS256). **Tidak ada** login Google/OAuth, MFA, atau lupa/reset kata
sandi via email di rilis ini — ketiganya dicatat sebagai fitur nanti, bukan
untuk rilis publik ini. Jangan menambahkan endpoint atau tombol untuk
ketiganya tanpa keputusan baru.

## Deploy ke Railway

- `railway.json` memakai healthcheck `/health`.
- `scripts/railway-build.sh` menginstal Node 22.12.0 resmi ke `/opt/node22`
  (image Railway hanya menyediakan Node 18, backend butuh >= 22 untuk
  `node:sqlite`).
- `scripts/railway-start.sh` menjalankan `node src/index.js`.
- Variabel env yang wajib di Railway: `JWT_SECRET`, `ADMIN_EMAIL`,
  `ADMIN_PASSWORD`. Daftar lengkap semua env (wajib/opsional) ada di tabel
  [Variabel environment](#variabel-environment) di bawah — salin dari
  `.env.example` (tanpa nilai asli).
- **Batasan Railway:** port 53 tidak terekspos, jadi server DNS otoritatif
  tidak bisa dipakai dari Railway — gunakan `GET /api/zones/:id/dns-check`
  (resolver publik) untuk memeriksa DNS, atau jalankan `dns-server.js` di VPS.
- **Batasan Railway:** port TCP mentah tidak terekspos, jadi listener
  Spectrum (`POST /api/spectrum`) tidak bisa dijangkau dari internet di
  Railway — kode dan tes lokalnya tetap jalan; di VPS/host yang portnya
  bisa di-bind, Spectrum bekerja normal.
- **Batasan Railway:** `backend/data/` (SQLite, cache, Pages, objek, D1, DO)
  bersifat ephemeral kecuali service dipasangi volume yang di-mount ke
  `/app/backend/data`. Tanpa volume, data hilang saat redeploy.

## Struktur

```
backend/
  package.json            # tanpa dependensi runtime
  src/index.js            # server HTTP: API + proxy + Pages + /o/* + WS upgrade
  src/dns-server.js       # server DNS otoritatif mandiri (UDP/TCP 53)
  src/lib/
    db.js                 # node:sqlite, skema, plans
    auth.js               # PBKDF2 100k iterasi + JWT HS256
    util.js               # response JSON, body, multipart, CIDR, pola
    router.js             # router pola /api/.../:id
    waf.js                # pipeline WAF, CRS regex, rate limit, bot heuristic
    cache.js              # cache disk data/cache/
    origin.js             # fetch origin mentah (dukung ssl_mode + 526)
    worker-runtime.js     # sandbox Node vm + bindings KV/D1/R2/Queue
    queues.js             # consumer queue, retry, dead-letter
    dns.js                # parse/encode paket DNS + lookup dari DB
    acme.js               # ACME RFC 8555 via acme-client, HTTP-01, auto-renew
    whois.js              # RDAP (rdap.org + Verisign) + WHOIS TCP 43 + DNS
    smtp.js               # klien SMTP (EHLO/STARTTLS/AUTH) + DKIM RSA-SHA256
    inbound-smtp.js       # listener SMTP masuk untuk Email Routing forward
  src/routes/
    auth.js zones.js security.js analytics.js workers.js pages.js
    storage.js do.js misc.js features.js   # edges, ddos, smart-routing,
    # domains, challenge, ssl, waiting-room, spectrum, crs refresh
  src/rules/crs.json        # regex OWASP CRS (dibaca managed-rules dari file)
test/e2e.sh              # skenario end-to-end dengan curl
test/dns-unit.js         # tes unit handleDnsQuery (tanpa socket)
test/dns-udp-probe.js    # probe kirim/terima UDP mentah (laporan jujur)
test/fake-smtp.js        # relay SMTP palsu penangkap pesan (untuk E2E)
test/smtp-send-raw.js    # klien SMTP mentah (untuk tes forward inbound)
test/pebble-forwarder.js # forwarder HTTP-01 Pebble -> backend (untuk E2E)
```

## Endpoint tambahan (ronde lanjutan)

- Auth: `POST /api/auth/change-password` `{current_password, new_password>=8}`.
- Multi-region edge: `GET/POST /api/edges`, `POST /api/edges/:id/probe`,
  `DELETE /api/edges/:id` (seed otomatis node `local` / `ID-Jakarta`).
- DDoS: `GET /api/zones/:id/ddos-events` (dari log nyata + auto-ban),
  `POST /api/zones/:id/ip-reputation/refresh` (daftar publik ipsum, fallback
  daftar lokal bila offline). Auto-ban: IP yang kena rate-limit 3x dalam
  10 menit diblokir sementara 10 menit (tabel `ip_bans`).
- Smart Routing: `GET /api/zones/:id/smart-routing` (rute + latency rata-rata
  dari history `route_latency`, max 100 baris/origin + jalur terpilih + alasan).
- Domain: `GET /api/domains/check?name=...` (RDAP dulu, lalu WHOIS TCP 43,
  lalu DNS publik — jawaban selalu menyebut sumbernya),
  `GET/POST /api/domains`, `POST /api/domains/registrar-key`,
  `POST /api/domains/register` (hanya bila `REGISTRAR_API_KEY` +
  `REGISTRAR_API_URL` dikonfigurasi; tanpa itu `registrar_not_configured`).
- Challenge proof-of-work: `GET /api/challenge/new`, `GET /api/challenge/widget.js`,
  `POST /api/challenge/verify` `{challenge, nonce, difficulty}` atau `{token}`.
- SSL: `POST /api/zones/:id/ssl/issue` — ACME via `acme-client` + HTTP-01
  sudah di-wire (tantangan dilayani di `/.well-known/acme-challenge/`);
  default directory = Let's Encrypt **STAGING** (sertifikat staging tidak
  dipercaya browser) — set `ACME_DIRECTORY_URL` ke production untuk
  sertifikat asli. Domain non-publik -> `domain_not_public` + panduan certbot
  manual. `POST .../ssl/renew` + job auto-renew (sertifikat ACME yang
  kedaluwarsa < 30 hari diperpanjang otomatis, cek tiap 6 jam).
  `GET .../ssl/status`, `POST .../ssl/upload` `{cert, key}` (PEM, disimpan
  `data/certs/:zone/`), `POST .../ssl/self-signed` (openssl, dilabeli bukan
  Let's Encrypt).
- Waiting Room: `GET/POST /api/zones/:id/waiting-room` (config + status
  `active_count`/`queued_count`); proxy mengantrekan visitor bila concurrent
  melebihi `max_concurrent` (halaman 503 + `Retry-After` + cookie `sbcloud_queue`).
- Spectrum: `GET/POST/DELETE /api/spectrum` (TCP forward dua arah, hitung byte).
- Managed Ruleset: `POST /api/zones/:id/managed-rules/refresh` (baca ulang
  `src/rules/crs.json`; feed CVE publik dicek ketersediaannya, pola aktif tetap
  dari file lokal).
- Cache 2 tingkat: L1 memory (max 100 entri) + L2 disk regional
  (`data/cache/regional/`); `GET .../cache-stats` menampilkan `hits_l1`,
  `hits_l2`, `misses`, `hit_ratio`; header respons `X-SB-Cache-Tier: l1|l2`.
- Bot Score heuristik 1–99 tersimpan di kolom `bot_score` request log dan
  bisa dipakai custom rule (`field: bot_score`, operator `<`, `>`, `=`).

## Kontrak API

- Semua response JSON: `{ok:true, data:...}` atau
  `{ok:false, error:{code, message}}`.
- Auth: header `Authorization: Bearer <jwt>` ATAU cookie `sbcloud_session`.
- Semua `/api/*` butuh auth, kecuali `/api/auth/*` dan `/api/health`.
- Proxy: `/p/:zoneSlug/*` — `zoneSlug` = domain dengan `.` diganti `-`, atau id
  zona. Host-based juga didukung: request dengan `Host` = domain zona
  langsung di-proxy (untuk pemakaian lokal via `/etc/hosts` atau
  `curl --resolve`).
- Pages: `/sites/:name/*`. Objek presigned: `/o/:bucket/:key?token=...`.
- Daftar lengkap endpoint dan perilaku: lihat `SPEC.md`.

## Variabel environment

Salin `.env.example` ke `.env` (lokal) atau isi satu per satu di Railway →
Variables. Jangan pernah commit `.env` atau nilai asli ke git.

| Variabel | Wajib? | Keterangan |
|---|---|---|
| `JWT_SECRET` | Wajib di production | Min 32 karakter, rahasia, bukan placeholder. Tanpa ini backend menolak start saat `NODE_ENV=production`; di development dibuat acak per-boot (sesi tidak bertahan restart). Dipakai juga untuk menandatangani cookie clearance challenge. |
| `ADMIN_EMAIL` | Wajib (admin pertama) | Email admin seed. |
| `ADMIN_PASSWORD` | Wajib (admin pertama) | Kata sandi admin seed (min 8 karakter). Tanpa keduanya, backend jalan tanpa admin. |
| `NODE_ENV` | Opsional (`development`) | `production` = validasi ketat `JWT_SECRET`. |
| `PORT` | Opsional (`3000`) | Di Railway diisi otomatis oleh platform. |
| `DB_PATH` | Opsional | Path file SQLite utama (default `backend/data/sbcloud.db`). |
| `DNS_PORT` | Opsional (`53`) | Port server DNS otoritatif `node src/dns-server.js [port]`. |
| `SMTP_HOST` | Opsional | Host SMTP relay untuk kirim email nyata. Tanpa SMTP, `POST /api/email/send` mengembalikan 503 `smtp_not_configured` (tidak pura-pura terkirim). |
| `SMTP_PORT` | Opsional (`587`) | Port SMTP. |
| `SMTP_USER` | Opsional | Username SMTP. |
| `SMTP_PASSWORD` | Opsional | Kata sandi SMTP (rahasia). |
| `SMTP_FROM` | Opsional | Alamat pengirim (default: `SMTP_USER` bila kosong). |
| `SMTP_SECURE` | Opsional (`false`) | `true` = TLS langsung (port 465); `false` = STARTTLS. |
| `SMTP_PASS` | Opsional | Alias `SMTP_PASSWORD` (dipakai bila `SMTP_PASSWORD` kosong). |
| `SMTP_STARTTLS` | Opsional (`true`) | `false` = lewati STARTTLS. |
| `SMTP_TIMEOUT_MS` | Opsional (`15000`) | Timeout koneksi SMTP (ms). |
| `SMTP_DKIM_PRIVATE_KEY` | Opsional | Kunci privat DKIM (PEM) — email keluar ditandatangani DKIM bila ini + `SMTP_DKIM_DOMAIN` diisi. |
| `SMTP_DKIM_DOMAIN` | Opsional | Domain penandatangan DKIM. |
| `SMTP_DKIM_SELECTOR` | Opsional | Selector DKIM. |
| `EMAIL_INBOUND_PORT` | Opsional | Bila diisi, backend menjalankan listener SMTP inbound di port itu dan meneruskan email untuk alamat yang di-routing (lihat `/api/email/forwards`); kosong = mati. |
| `EMAIL_INBOUND_HOST` | Opsional (`127.0.0.1`) | Host bind listener SMTP inbound. `0.0.0.0` di VPS supaya bisa dijangkau internet (port 25 tidak terekspos di Railway — di sana pakai webhook di bawah). |
| `MAILGUN_WEBHOOK_KEY` | Opsional | Signing key webhook Mailgun untuk `POST /api/email/inbound` (HMAC-SHA256 atas `timestamp+token`). Bila ini maupun `INBOUND_WEBHOOK_SECRET` kosong, endpoint menolak semua (503). |
| `INBOUND_WEBHOOK_SECRET` | Opsional | Shared secret untuk webhook inbound generik (`POST /api/email/inbound` JSON `{raw}` + header `X-SB-Inbound-Secret`). |
| `INBOUND_DEFAULT_DESTINATION` | Opsional | Destinasi default (satu alamat email) bila penerima tidak cocok route eksplisit maupun wildcard `*@domain` — dipakai temp box. Kosong = tanpa default, penerima tak dikenal ditolak 422. |
| `INBOUND_MAIL_HOST` | Opsional | Host gateway mail inbound SB Cloud (mis. `mail.sbmedia.my.id`) — dipakai `GET /api/zones/:id/email-routing/dns` untuk mengisi record MX/SPF. Kosong = record dilaporkan `not_configured`, bukan placeholder. |
| `ACME_DIRECTORY_URL` | Opsional | Directory ACME untuk `ssl/issue` (default: Let's Encrypt **STAGING** — sertifikat staging tidak dipercaya browser; isi `https://acme-v02.api.letsencrypt.org/directory` untuk sertifikat asli, atau URL Pebble lokal untuk tes). |
| `ACME_CONTACT_EMAIL` | Opsional | Email kontak akun ACME (dikirim ke Let's Encrypt). |
| `ACME_INSECURE_TLS` | Opsional | `1` = jangan validasi cert TLS server ACME (untuk Pebble lokal yang cert-nya self-signed). |
| `ACME_TIMEOUT_MS` | Opsional (`120000`) | Timeout operasi ACME (ms). |
| `LOGIN_MAX_ATTEMPTS` | Opsional (`5`) | Maks percobaan login gagal per email sebelum email itu dikunci sementara. |
| `LOGIN_MAX_ATTEMPTS_IP` | Opsional (`20`) | Maks percobaan login gagal per IP sebelum IP itu dikunci sementara. |
| `LOGIN_LOCKOUT_WINDOW_SECONDS` | Opsional (`900`) | Jendela hitung kegagalan login (detik). |
| `LOGIN_LOCKOUT_SECONDS` | Opsional (`900`) | Lama kunci login setelah mencapai maks percobaan (detik). |
| `ALLOWED_ORIGINS` | Opsional (``) | Daftar origin yang diizinkan CORS, dipisah koma (mis. `https://app.example.com,https://admin.example.com`). Default: same-origin saja — origin lain tidak mendapat header `Access-Control-Allow-Origin`, dan `*` tidak pernah dipakai bersama credential. Preflight `OPTIONS` ke `/api/*` dijawab `204`. |
| `REGISTRAR_API_KEY` | Opsional | API key registrar mitra untuk `POST /api/domains/register` (bisa juga disimpan lewat dashboard/API, tersimpan di server). Tanpa ini + `REGISTRAR_API_URL`, register mengembalikan `registrar_not_configured`. |
| `REGISTRAR_API_URL` | Opsional | URL endpoint API registrar mitra. |

CORS ketat: hanya origin di `ALLOWED_ORIGINS` (atau same-origin bila
variabel kosong) yang mendapat header `Access-Control-Allow-Origin`;
origin lain tidak mendapat header itu dan preflight `OPTIONS` ke `/api/*`
dijawab `204` tanpa header CORS. Credential (`Authorization` / cookie)
hanya berlaku untuk origin yang diizinkan.

## ACME / WHOIS-RDAP / DNS UDP / Email — cara kerja saat live

### ACME otomatis (SSL Let's Encrypt, HTTP-01)
`POST /api/zones/:id/ssl/issue` benar-benar menjalankan issuance RFC 8555
via `acme-client` (`backend/src/lib/acme.js`): buat akun ACME (kunci akun
disimpan `data/certs/acme-account.key`, URL akun per-directory di
`data/certs/acme-accounts.json`), buat order + tantangan HTTP-01, simpan
token di tabel `acme_challenges`, dan layani token itu di
`/.well-known/acme-challenge/:token` dari server HTTP utama — untuk host
apa pun, sebelum pencocokan zona. Setelah validasi, sertifikat + kunci
disimpan `data/certs/:zone/` (mode 0600) dan status per zona tercatat di
`zone_certs` (issuer, expiry, auto_renew, `last_error` yang jujur bila
gagal). Default directory = **staging** Let's Encrypt (sertifikat staging
tidak dipercaya browser — aman untuk tes); set `ACME_DIRECTORY_URL` ke
`https://acme-v02.api.letsencrypt.org/directory` untuk sertifikat asli.
Domain non-publik (`.local`/`.test`/localhost/IP privat) ditolak dengan
`domain_not_public` + langkah yang harus dilakukan; domain publik yang
DNS-nya belum mengarah ke server ini gagal dengan `acme_validation_failed`
+ detail dari CA + langkah perbaikan (bukan klaim sukses palsu).
**Auto-renew:** job berkala (cek pertama 10 menit setelah boot, lalu tiap
6 jam) memperpanjang sertifikat ACME yang kedaluwarsa < 30 hari; renew
manual: `POST /api/zones/:id/ssl/renew`. Tes E2E membuktikan issuance
penuh lawan Pebble (CA ACME lokal) termasuk validasi tantangan oleh otoritas
Pebble + renew — lihat `E2E-REPORT.md`.

### WHOIS + RDAP (cek ketersediaan domain)
`GET /api/domains/check?name=...` (`backend/src/lib/whois.js`) memakai
rantai: **RDAP** dulu (`https://rdap.org/domain/<nama>`, fallback Verisign
`https://rdap.verisign.com/com/v1/` untuk `.com` dan `/net/v1/` untuk
`.net`) — 404 = tersedia, 200 + status aktif = terdaftar (beserta
registrar + tanggal kedaluwarsa bila ada); kalau RDAP gagal, **WHOIS**
TCP port 43 (tanya `whois.iana.org` untuk referral, lalu server WHOIS
registrar); kalau keduanya gagal, **DNS publik** (dns.google, NXDOMAIN =
kemungkinan tersedia). Respons selalu menyebut `source: rdap|whois|dns`
dan `reason`; kalau semua sumber gagal, `available: null` + alasan jujur,
bukan tebakan. Catatan: di VM sandbox ini koneksi TCP mentah (port 43)
diblokir egress sehingga WHOIS jatuh ke RDAP/DNS — di VPS normal WHOIS
jalan; RDAP (HTTPS) jalan di mana-mana.

### DNS UDP (batasan sandbox — hasil pengukuran pasti)
Server DNS otoritatif (`backend/src/dns-server.js`) mendengarkan UDP dan
TCP dan menjawab dari DB dengan benar (diverifikasi langsung lewat
`handleDnsQuery` di `test/dns-unit.js`: A/AAAA/CNAME-chain/TXT/NXDOMAIN).
Tapi di VM sandbox ini **kirim UDP loopback diblokir kernel/egress
(`send EPERM`)** — dibuktikan `test/dns-udp-probe.js` (bind OK, send
EPERM) dan `dig` UDP timeout di port 5353 maupun 53 (sudo), sementara
`dig +tcp` menjawab dengan benar di kedua port. Jadi: kode server tetap
benar, UDP jalan di host/VPS normal, dan di sandbox ini yang dipakai
adalah TCP + `GET /api/zones/:id/dns-check` (DoH via dns.google) sebagai
alternatif — yang di Railway juga satu-satunya jalan karena port 53
tidak terekspos.

### Email nyata (SMTP + DKIM + forward)
`backend/src/lib/smtp.js` adalah klien SMTP penuh tanpa dependensi:
EHLO, STARTTLS, AUTH PLAIN/LOGIN, multi-line reply parsing, DKIM
(RSA-SHA256, relaxed/simple, header `DKIM-Signature`) bila
`SMTP_DKIM_PRIVATE_KEY` + `SMTP_DKIM_DOMAIN` diisi. Endpoint:
`GET /api/email/status` (jujur `configured:true/false` + host + panduan),
`POST /api/email/verify` (cek koneksi + AUTH nyata ke relay),
`POST /api/email/send` (kirim nyata bila SMTP ada; tanpa SMTP ->
503 `smtp_not_configured` + panduan). **Email Routing forward:**
`EMAIL_INBOUND_PORT` menghidupkan listener SMTP masuk
(`backend/src/lib/inbound-smtp.js`); mail ke alamat yang punya aturan
`address -> destination` diteruskan verbatim lewat relay (header `To:`
diganti tujuan + stempel `X-SB-Forwarded-For`), tercatat di
`GET /api/email/forwards`; alamat tanpa aturan ditolak 550; tanpa relay,
mail ditolak 451 (tidak hilang diam-diam).
**Ingress webhook (jalan di Railway, tempat port 25 tidak terekspos):**
`POST /api/email/inbound` (tanpa login, diautentikasi pengirim: HMAC
Mailgun via `MAILGUN_WEBHOOK_KEY`, atau header `X-SB-Inbound-Secret`
via `INBOUND_WEBHOOK_SECRET`) menerima MIME mentah dari penerima mail
(mis. Mailgun) lalu memakai pipeline penerusan yang sama. Tanpa satu
pun kredensial itu, endpoint menolak semua (503
`inbound_webhook_not_configured`).
**Urutan routing penerima (sama di listener SMTP maupun webhook):**
route eksplisit dulu (alamat pribadi, mis. `halo@sbmedia.my.id` ->
Gmail `sakurabeatmedia@gmail.com`), lalu baris wildcard `*@domain`
(alamat temp box acak seperti `xyz123@sbmedia.my.id` di domain yang
sama), lalu `INBOUND_DEFAULT_DESTINATION`. Bila ketiganya tidak cocok,
mail ditolak (422 webhook / 550 SMTP) + tercatat `rejected` di
`email_forwards`.
**SATU MX saja, Zoho harus tetap OFF:** arahkan MX domain hanya ke
gateway inbound SB Cloud. Mengaktifkan lagi MX Zoho (`mx.zoho.com`)
akan mencuri SEMUA mail masuk — forwarding Gmail maupun temp box
sama-sama berakhir di Zoho, bukan di SB Cloud. Peringatan yang sama
juga dikembalikan `GET /api/zones/:id/email-routing/dns` (field
`warning`), dan record MX/SPF di sana berasal dari
`INBOUND_MAIL_HOST` (kosong = `not_configured`, bukan placeholder).
**Pengaman (opsional, belum dibangun):** beri temp mail subdomain
sendiri, mis. `tmp.sbmedia.my.id`, dengan MX-nya sendiri ke jalur
inbound yang sama + baris wildcard `*@tmp.sbmedia.my.id`, supaya temp
mail tetap jalan walau MX apex suatu saat berubah. Contoh konfigurasi Zoho Mail
(mailbox `admin@sbmedia.my.id` yang sudah dimiliki user — isi nilai
sendiri, jangan commit kata sandi):
`SMTP_HOST=smtp.zoho.com`, `SMTP_PORT=465`, `SMTP_SECURE=true`,
`SMTP_USER=admin@sbmedia.my.id`, `SMTP_PASSWORD=<app password Zoho>`,
`SMTP_FROM=admin@sbmedia.my.id` (atau port 587 + STARTTLS).

### Login email (hardening)
Login rilis ini hanya email + kata sandi (PBKDF2 100.000 iterasi + JWT
HS256) — lihat "Rencana berikutnya" untuk yang sengaja tidak dibangun.
Hardening yang aktif: kunci brute-force (5 gagal per email / 20 per IP
dalam 15 menit -> kunci 15 menit, 429 `too_many_attempts` + header
`Retry-After`; atur via `LOGIN_MAX_ATTEMPTS` / `LOGIN_MAX_ATTEMPTS_IP` /
`LOGIN_LOCKOUT_SECONDS`), respons gagal yang identik untuk email ada
maupun tidak ada (tidak ada enumerasi akun), PBKDF2 selalu dijalankan
bahkan untuk email tak dikenal (tidak ada kebocoran via timing), batas
panjang input (email ≤ 254, kata sandi ≤ 128), hash kata sandi tidak
pernah keluar dari API (`publicUser` hanya id/email/role).

## Rencana berikutnya (BUKAN bagian rilis publik ini)

Keputusan user 2026-12-02 03:16 WIB: login rilis ini **hanya email + kata
sandi**. Ketiga fitur di bawah ini sengaja TIDAK dibangun sekarang dan TIDAK
ada tes/langkahnya di E2E maupun DEPLOY-CHECKLIST — dicatat di sini supaya
tidak dikira lupa:

- Login Google / OAuth (tombol "Masuk dengan Google", callback OAuth).
- MFA / TOTP untuk akun pengguna.
- Lupa password / reset kata sandi via email (butuh SMTP terkonfigurasi +
  token reset kedaluwarsa).

## Tes

```bash
bash test/e2e.sh   # hasil lengkap di E2E-REPORT.md
```

## Plans (feature gate di DB)

Plans `free` / `pro` / `business` menyimpan kuota (dns_records, waf_rules,
workers, kv_namespaces, d1_databases, buckets, queues, pages, pools).
Gate ditegakkan di API (HTTP 402 `plan_limit` kalau kuota habis), bukan code
path terpisah.
