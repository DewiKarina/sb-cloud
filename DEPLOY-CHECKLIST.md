# SB Cloud — Deploy Checklist (Railway + cloud.sbmedia.my.id)

> JANGAN jalankan langkah di bawah ini tanpa perintah user. Checklist ini
> disiapkan untuk dieksekusi langkah demi langkah; tiap langkah punya bukti
> keberhasilan. Login rilis ini HANYA email + kata sandi — tidak ada
> Google/OAuth, MFA, atau lupa password/reset via email (ketiganya fitur
> nanti, lihat README "Rencana berikutnya").

Prasyarat: akun GitHub + akun Railway user, domain `sbmedia.my.id` di
murah.co.id, dan file `.env` lokal SUDAH diisi dari `.env.example`
(JWT_SECRET min 32 karakter, ADMIN_EMAIL, ADMIN_PASSWORD). Nilai rahasia
tidak pernah ditulis di checklist ini, di chat, atau di-commit ke git.

## 1. Git init + commit awal (lokal)

Perintah (dari `~/workspace/sb-cloud/`):

```bash
cd ~/workspace/sb-cloud
git init
git add -A
git status --short   # PERIKSA: tidak ada backend/data/, *.db, node_modules/, .env
git commit -m "SB Cloud v0.1.0: edge, DNS, WAF, Workers, DO, dashboard"
```

Bukti berhasil: `git status` bersih setelah commit; `git ls-files | grep -E
'backend/data|\.db$|node_modules|\.env$'` TIDAK menghasilkan baris apa pun
(kecuali `.env.example` dan `.gitignore` sendiri). Kalau ada file data ikut,
hentikan — perbaiki `.gitignore` dulu, jangan lanjut.

## 2. Buat repo GitHub + push

1. GitHub → New repository, nama mis. `sb-cloud`, Private, JANGAN centang
   "Add a README" (repo lokal sudah punya).
2. Jalankan perintah yang ditampilkan GitHub (ganti `USER`):

```bash
git remote add origin https://github.com/USER/sb-cloud.git
git branch -M main
git push -u origin main
```

Bukti berhasil: halaman repo GitHub menampilkan file `README.md`,
`railway.json`, `test/e2e.sh`, `.env.example` — dan TIDAK menampilkan
`backend/data/` atau `.env`.

## 3. Buat project Railway baru

1. Railway → New Project → Deploy from GitHub repo → pilih repo `sb-cloud`.
2. Railway mendeteksi `railway.json`: build `bash scripts/railway-build.sh`,
   start `bash scripts/railway-start.sh`, healthcheck `/health`.
3. Tunggu build pertama selesai (atau lanjut ke langkah 4 dulu — deploy akan
   gagal start sampai env wajib diisi, itu normal).

Bukti berhasil: service muncul di project dengan status build/deploy terlihat
di dashboard Railway.

## 4. Set environment variables di Railway

Railway → service sb-cloud → Variables → isi SATU PER SATU (Raw Editor boleh,
tapi jangan paste dari chat):

| Variabel | Nilai |
|---|---|
| `JWT_SECRET` | Min 32 karakter, rahasia (buat baru, JANGAN pakai secret E2E) |
| `ADMIN_EMAIL` | Email admin pertama |
| `ADMIN_PASSWORD` | Kata sandi admin pertama (min 8 karakter) |
| `NODE_ENV` | `production` |

Opsional (boleh kosong dulu, fitur terkait mengembalikan error jujur):
`SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM`,
`SMTP_SECURE`, `SMTP_DKIM_PRIVATE_KEY`, `SMTP_DKIM_DOMAIN`,
`SMTP_DKIM_SELECTOR`, `EMAIL_INBOUND_PORT`, `ACME_DIRECTORY_URL`,
`ACME_CONTACT_EMAIL`, `REGISTRAR_API_KEY`, `REGISTRAR_API_URL`, `DB_PATH`,
`DNS_PORT`, `LOGIN_MAX_ATTEMPTS`, `LOGIN_LOCKOUT_WINDOW_SECONDS`,
`LOGIN_LOCKOUT_SECONDS`.

Bukti berhasil: daftar Variables menampilkan `JWT_SECRET`, `ADMIN_EMAIL`,
`ADMIN_PASSWORD`, `NODE_ENV=production` (nilainya tersembunyi — itu benar).
JANGAN isi `PORT` — Railway mengisinya otomatis.

## 5. Deploy + verifikasi health

1. Railway akan redeploy otomatis setelah env disimpan. Tunggu sampai status
   service `Active` dan log menampilkan:

```
[sb-cloud] listening on port <PORT Railway>
[sb-cloud] health: http://localhost:<PORT>/health
```

2. Cek dari laptop/VM:

```bash
APP=https://<nama-service>.up.railway.app   # ganti dengan domain Railway
curl -s $APP/health
# -> {"ok":true}
```

Bukti berhasil: `/health` mengembalikan `{"ok":true}` dan log tidak berisi
`JWT_SECRET is required` / `Error: JWT_SECRET`.

## 6. Verifikasi dashboard + login email

1. Buka `$APP/` di browser → dashboard SB Cloud tampil (sidebar + halaman
   utama), tanpa error JS di console.
2. Login dengan `ADMIN_EMAIL` + `ADMIN_PASSWORD` dari langkah 4.
3. Di dashboard: buat satu zona tes (domain bebas, mis. `tes.sbmedia.my.id`),
   buka halaman DNS dan SSL — status tampil apa adanya.

Bukti berhasil: login sukses dan nama admin tampil; zona tes tersimpan.
Login yang dipakai HANYA email + kata sandi — tidak ada tombol Google/OAuth
di halaman login (sesuai keputusan rilis ini). Catatan: login gagal 5x
berturut-turut mengunci email/IP itu selama 15 menit (default
`LOGIN_MAX_ATTEMPTS=5`, `LOGIN_LOCKOUT_SECONDS=900`) — kalau terkunci,
tunggu 15 menit atau ubah env lockout lalu redeploy, jangan spam login.

## 7. Pasang volume data (opsional tapi dianjurkan)

Tanpa volume, `backend/data/` (SQLite, cache, Pages, objek, D1, DO) hilang
saat redeploy. Railway → service → Settings → Volumes → Add Volume, mount
path `/app/backend/data`.

Bukti berhasil: volume tercantum di Settings service; setelah redeploy
berikutnya, zona + akun yang dibuat di langkah 6 masih ada.

## 8. Update DNS cloud.sbmedia.my.id di murah.co.id

1. Salin domain Railway dari langkah 5 (`<nama-service>.up.railway.app`).
2. murah.co.id → login → domain `sbmedia.my.id` → DNS Management.
3. Ubah record `cloud` (saat ini A `198.18.138.206` — IP placeholder) menjadi
   CNAME ke `<nama-service>.up.railway.app`.
   - Kalau panel murah.co.id tidak mengizinkan CNAME di `cloud`, pakai A
     record ke IP publik Railway (lihat Railway → service → Settings →
     Networking) — JANGAN biarkan `198.18.138.206` tetap terpasang.
4. Tunggu propagasi (biasanya 5 menit – 24 jam).

Bukti berhasil:

```bash
dig +short cloud.sbmedia.my.id
# -> mengarah ke domain/IP Railway, BUKAN 198.18.138.206
curl -s https://cloud.sbmedia.my.id/health
# -> {"ok":true}
```

## 9. Verifikasi live final

```bash
curl -s https://cloud.sbmedia.my.id/health   # {"ok":true}
```

Buka `https://cloud.sbmedia.my.id/` → dashboard tampil → login email
berhasil → zona tes dari langkah 6 masih ada (kalau volume dipasang).

Bukti berhasil: ketiga cek hijau. Setelah ini, umumkan URL
`https://cloud.sbmedia.my.id` sebagai alamat SB Cloud.

## Batasan yang tetap berlaku setelah deploy (jujur)

- **DNS port 53 tidak terekspos di Railway** — server DNS otoritatif
  (`dns-server.js`) tidak bisa dipakai dari Railway; pakai
  `GET /api/zones/:id/dns-check` atau jalankan `dns-server.js` di VPS.
- **Spectrum TCP tidak bisa dijangkau dari internet di Railway** — port TCP
  mentah tidak terekspos; di VPS/host yang portnya bisa di-bind, Spectrum
  bekerja normal.
- **ACME sudah di-wire, tapi default STAGING** — `POST .../ssl/issue`
  memakai Let's Encrypt STAGING kecuali `ACME_DIRECTORY_URL` diisi URL
  production; sertifikat staging TIDAK dipercaya browser. Domain harus
  publik dan mengarah ke server ini, kalau tidak Issue mengembalikan error
  jujur `domain_not_public` + panduan certbot manual. Sertifikat Railway
  (HTTPS domain `*.up.railway.app` / custom domain) tetap disediakan Railway.
- **Tidak ada nameserver publik SB Cloud** — jangan delegasikan NS domain ke
  SB Cloud; arahkan record A/CNAME di registrar ke edge SB Cloud.
- **Auto-renew domain tidak otomatis** — SB Cloud hanya mencatat preferensi +
  pengingat; perpanjangan tetap manual di registrar.
- **WHOIS** hanya bila binary `whois` ada di server; tanpa itu ketersediaan
  domain dinilai dari DNS saja (dilabeli di respons).
- **Email** hanya terkirim bila SMTP dikonfigurasi; tanpa itu
  `POST /api/email/send` mengembalikan 503 `smtp_not_configured`.
