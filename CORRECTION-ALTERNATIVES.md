# KOREKSI — Alternatif Fungsional (User, 2026-12-02 02:40 WIB)

> "Yang gak bisa di buat nyata, kau cari agar bisa di buat dengan cara lain"
> "Yang fungsinya hampir sama"

Aturan: JANGAN potong fitur yang di riset dibilang tidak bisa ditiru. Cari jalan
lain supaya fungsinya hampir sama dan tetap benar-benar jalan. Pemotongan hanya
pilihan terakhir kalau setelah dicari jalan lain pun tetap mustahil — dan itu pun
harus dilaporkan dulu alasannya, bukan diam-diam dipotong.

Catatan pengiriman: koreksi ini GAGAL dikirim ke subagent backend via
`subagent.send` (tool error: agent outside scope, 2x percobaan) — frontend
berhasil menerima koreksi yang sama. File ini adalah sumber kebenaran untuk
subagent lanjutan yang menerapkan alternatif-alternatif di bawah ke backend
setelah backend agent pertama selesai.

## Alternatif yang WAJIB diimplementasikan

### 1. Anycast global 330+ kota -> Multi-region edge (3 lokasi)
- Modul edge registry: daftar edge nodes (region + latency terakhir).
- `GET /api/edges`, `POST /api/edges/:id/probe` (ukur latency ke origin).
- Logika pemilihan edge tercepat di proxy (kalau hanya 1 edge lokal, pilih itu + catat).
- GeoDNS / latency-based routing sederhana + cache bertingkat edge -> regional.
- Label jujur: "multi-region (3 lokasi)", BUKAN "330+ kota".

### 2. Serap DDoS multi-Tbps -> Proteksi DDoS level situs kecil-menengah
- Rate limiting agresif + Under Attack Mode + IP reputation blocklist publik
  (daftar lokal yang bisa diupdate) + auto-ban IP + challenge.
- `GET /api/zones/:id/ddos-events` (dari log nyata: IP kena ban/rate-limit),
  `POST /api/zones/:id/ip-reputation/refresh`.
- Fungsi: situs tetap hidup saat diserang. JANGAN klaim tahan Tbps.

### 3. Backbone Argo -> Smart Routing
- Probe latency ke origin dari tiap edge secara berkala (perluas health check
  loop, simpan latency history per origin), pilih jalur/egress tercepat, cache
  rute itu, failover kalau jalur lambat/down.
- `GET /api/zones/:id/smart-routing` (rute aktif + latency per origin).
- Label: "Smart Routing (pengukuran latency aktif)".

### 4. Registrar ICANN -> Domain Management
- `GET /api/domains/check?name=...` — cek ketersediaan via DNS publik
  (dns.google) + WHOIS sederhana.
- Panduan ganti nameserver, kelola DNS + lock + auto-renew reminder (field DB
  + endpoint).
- `POST /api/domains/register` hanya jalan kalau API key registrar
  dikonfigurasi (env); kalau tidak ada, kembalikan status jelas
  "butuh API key registrar" + panduan. JANGAN klaim jadi registrar sendiri.

### 5. Skor bot ML Cloudflare -> Bot Score heuristik 1-99
- Hitung di proxy dari: UA, header order, IP reputation list publik,
  kecepatan request, lolos/tidaknya JS challenge/proof-of-work.
- Simpan kolom `bot_score` di request log. Custom rule bisa pakai field
  `bot_score` (operator <, >, =).
- Label: "Bot Score (heuristik SB Cloud, 1-99)".

### 6. Turnstile -> Challenge widget proof-of-work
- `GET /api/challenge/widget.js` — script JS proof-of-work untuk dipasang di
  form/login.
- `POST /api/challenge/verify` — server verifikasi nonce/hash memenuhi difficulty.
- Fungsinya sama: bedakan manusia/bot.

### 7. Universal SSL skala global -> ACME Let's Encrypt
- `POST /api/zones/:id/ssl/issue` — coba ACME via library acme-client kalau
  tersedia; kalau gagal karena tidak ada domain publik, kembalikan error jujur
  + panduan manual.
- `GET /api/zones/:id/ssl/status` (issuer, expiry, auto-renew on/off).
- `POST /api/zones/:id/ssl/upload {cert,key}` + generate self-signed via
  openssl sebagai fallback yang dilabeli jujur.
- Full Strict tetap jalan dengan validasi cert.

### 8. Tiered Cache / Cache Reserve / APO -> Cache 2 tingkat
- L1 memory, L2 disk regional di `data/cache/regional/`.
- Lookup cek L1 lalu L2, simpan di keduanya saat MISS.
- `cache-stats` tampilkan hit L1/L2.

### 9. Email Routing / Email Service -> SMTP relay + DKIM
- MX ke SMTP relay yang dikonfigurasi + aturan forward address -> inbox +
  DKIM signing via library saat SMTP ada.
- Kalau SMTP belum ada: status jujur "belum terkonfigurasi" + cara setting.
  JANGAN pura-pura terkirim.

### 10. Spectrum / Magic Transit / Waiting Room
- **Waiting Room WAJIB nyata**: `POST/GET /api/zones/:id/waiting-room`
  (config max concurrent, queue timeout). Proxy: kalau concurrent aktif >
  max, visitor masuk antrian FIFO, dapat token antrian (cookie), halaman
  tunggu sederhana, lepas saat slot kosong.
- **Spectrum**: TCP proxy dasar — `POST/GET /api/spectrum` (host, port TCP)
  -> `net.createServer` + `net.connect` forward ke origin TCP, minimal satu
  port (mis. 25565 / 22). Kalau port TCP tidak bisa di-bind di Railway,
  dokumentasikan + tetap ada kode + tes lokal.

### 11. Managed Ruleset Cloudflare -> OWASP ModSecurity CRS
- File `backend/src/rules/crs.json` (regex OWASP CRS + CVE umum, bisa diupdate).
- Label sebagai pengganti, fungsinya sama: blokir SQLi/XSS/CVE umum.

## Aturan label
Setiap alternatif WAJIB dilabeli jujur apa adanya, tapi JANGAN tulis
"tidak bisa" / "pajangan" di mana pun (repo/dokumen/UI).

## E2E tambahan (masuk test/e2e.sh + E2E-REPORT.md)
- Matikan satu origin -> failover jalan.
- Serang 50 req/detik -> rate limit + challenge jalan, request normal tetap bisa dibuka.
- Bot score rendah -> kena challenge.
- Waiting room: saat concurrent penuh, request ke-N masuk antrian dan dapat token.
- E2E-REPORT.md berisi tabel: fitur asli Cloudflare | alternatif SB Cloud | bukti tes (curl/log).
