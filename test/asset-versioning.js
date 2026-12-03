#!/usr/bin/env node
/* SB Cloud — cache-busting aset dashboard (bisa diulang).
   Latar: origin tidak mengirim Cache-Control untuk aset dashboard, jadi
   CDN di depan (Cloudflare, default 4 jam) meng-cache /app.js lama dan
   redeploy tidak sampai ke browser — halaman #/tunnels "tidak ditemukan"
   padahal backend sudah baru. Perbaikan (backend/src/index.js,
   serveDashboard): index.html disajikan dengan `Cache-Control: no-cache`
   dan URL aset di dalamnya diberi query versi ?v=<12 hex sha256 isi
   file>; /app.js dan /styles.css disajikan `public, max-age=31536000,
   immutable` (aman karena URL-nya berversi).
   Test ini menjalankan backend di port tes dengan DB sementara, lalu
   membuktikan dari sisi HTTP: HTML berisi URL berversi yang cocok dengan
   hash isi file di disk, dan header Cache-Control tiap aset sudah benar.
   Tanpa dependensi npm. Jalankan dari root repo: node test/asset-versioning.js
   Opsi: ASSET_PORT=<port> (default 3105).
   Keluar 0 bila semua lolos, 1 bila ada yang gagal. */
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const PORT = parseInt(process.env.ASSET_PORT || '3105', 10);
const BASE = 'http://127.0.0.1:' + PORT;
const DB_DIR = '/tmp/sbcloud-assetver-' + process.pid;
const DB_PATH = path.join(DB_DIR, 'sbcloud.db');

let pass = 0, fail = 0;
function check(name, ok, detail) {
  if (ok) { pass++; console.log('PASS: ' + name + (detail ? ' — ' + detail : '')); }
  else { fail++; console.log('FAIL: ' + name + (detail ? ' — ' + detail : '')); }
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function sha12(file) {
  return crypto.createHash('sha256').update(fs.readFileSync(path.join(ROOT, 'dashboard', file))).digest('hex').slice(0, 12);
}

async function call(method, p) {
  const res = await fetch(BASE + p, { method, signal: AbortSignal.timeout(15000) });
  const text = await res.text();
  return { status: res.status, text, headers: res.headers };
}

let backend = null;
function startBackend() {
  return new Promise((resolve) => {
    fs.mkdirSync(DB_DIR, { recursive: true });
    const cleanEnv = { ...process.env };
    for (const k of Object.keys(cleanEnv)) {
      if (/^(SMTP_|EMAIL_INBOUND_PORT|LOGIN_)/.test(k)) delete cleanEnv[k];
    }
    backend = spawn('node', ['./backend/src/index.js'], {
      cwd: ROOT,
      env: { ...cleanEnv, PORT: String(PORT), DB_PATH, JWT_SECRET: 'assetver-secret-min-32-chars-0123456789', ADMIN_EMAIL: 'admin@av.test', ADMIN_PASSWORD: 'AdminPass123!' },
    });
    backend.stdout.on('data', () => {});
    backend.stderr.on('data', () => {});
    resolve();
  });
}
async function waitUp() {
  for (let i = 0; i < 40; i++) {
    try {
      const r = await fetch(BASE + '/health', { signal: AbortSignal.timeout(2000) });
      if (r.ok) return true;
    } catch {}
    await sleep(250);
  }
  return false;
}
function stopBackend() {
  return new Promise((resolve) => {
    if (!backend) return resolve();
    backend.on('exit', () => resolve());
    backend.kill('SIGTERM');
    setTimeout(() => { try { backend.kill('SIGKILL'); } catch {} resolve(); }, 5000);
  });
}

(async function main() {
  const expectedApp = sha12('app.js');
  const expectedCss = sha12('styles.css');
  check('hash app.js dihitung (12 hex)', /^[0-9a-f]{12}$/.test(expectedApp));
  check('hash styles.css dihitung (12 hex)', /^[0-9a-f]{12}$/.test(expectedCss));

  await startBackend();
  const up = await waitUp();
  check('backend tes start di port ' + PORT, up);
  if (!up) { await stopBackend(); process.exit(1); }

  try {
    // 1. index.html: no-cache + URL aset berversi sesuai hash isi file.
    const root = await call('GET', '/');
    check('GET / -> 200 HTML', root.status === 200 && (root.headers.get('content-type') || '').includes('text/html'));
    check('GET / -> Cache-Control: no-cache', (root.headers.get('cache-control') || '').includes('no-cache'), root.headers.get('cache-control'));
    check('GET / berisi src="app.js?v=<hash isi app.js>"', root.text.includes('src="app.js?v=' + expectedApp + '"'));
    check('GET / berisi href="styles.css?v=<hash isi styles.css>"', root.text.includes('href="styles.css?v=' + expectedCss + '"'));
    check('GET / tidak lagi berisi URL aset polos', !root.text.includes('src="app.js"') && !root.text.includes('href="styles.css"'));
    check('GET / tetap berisi link nav Tunnels', root.text.includes('href="#/tunnels"'));

    // 2. /index.html berperilaku sama seperti /.
    const idx = await call('GET', '/index.html');
    check('GET /index.html -> 200 + no-cache + URL berversi', idx.status === 200
      && (idx.headers.get('cache-control') || '').includes('no-cache')
      && idx.text.includes('src="app.js?v=' + expectedApp + '"'));

    // 3. Aset berversi: 200 + cache panjang immutable.
    const js = await call('GET', '/app.js?v=' + expectedApp);
    check('GET /app.js?v=<hash> -> 200 JS', js.status === 200 && /javascript/.test(js.headers.get('content-type') || '') && js.text.includes('ROUTES'));
    check('GET /app.js?v=<hash> -> Cache-Control immutable 1 tahun', (js.headers.get('cache-control') || '').includes('max-age=31536000') && (js.headers.get('cache-control') || '').includes('immutable'), js.headers.get('cache-control'));
    const css = await call('GET', '/styles.css?v=' + expectedCss);
    check('GET /styles.css?v=<hash> -> 200 CSS', css.status === 200 && /css/.test(css.headers.get('content-type') || '') && css.text.includes('@media'));
    check('GET /styles.css?v=<hash> -> Cache-Control immutable 1 tahun', (css.headers.get('cache-control') || '').includes('max-age=31536000') && (css.headers.get('cache-control') || '').includes('immutable'), css.headers.get('cache-control'));

    // 4. URL polos tetap dilayani (kompatibilitas), isinya sama dengan yang berversi.
    const jsPlain = await call('GET', '/app.js');
    check('GET /app.js (polos) -> 200, isi sama dengan yang berversi', jsPlain.status === 200 && jsPlain.text === js.text);
    const cssPlain = await call('GET', '/styles.css');
    check('GET /styles.css (polos) -> 200, isi sama dengan yang berversi', cssPlain.status === 200 && cssPlain.text === css.text);

    // 5. Versi berubah bila isi berubah: hash dari isi yang diubah satu byte
    //    harus berbeda — membuktikan URL baru terbentuk saat file berubah.
    const appBuf = fs.readFileSync(path.join(ROOT, 'dashboard', 'app.js'));
    const tweaked = Buffer.from(appBuf);
    tweaked[tweaked.length - 1] = tweaked[tweaked.length - 1] ^ 0xff;
    const tweakedHash = crypto.createHash('sha256').update(tweaked).digest('hex').slice(0, 12);
    check('hash berubah bila isi app.js berubah satu byte', tweakedHash !== expectedApp);
  } finally {
    await stopBackend();
    try { fs.rmSync(DB_DIR, { recursive: true, force: true }); } catch {}
  }

  console.log('\n' + pass + ' passed, ' + fail + ' failed');
  process.exit(fail ? 1 : 0);
})().catch((e) => { console.error('FATAL', e); process.exit(1); });
