#!/usr/bin/env node
/* SB Cloud — Verifikasi dashboard (bisa diulang).
   Tanpa dependensi npm, Node >= 22 (fetch + node:sqlite bawaan).
   Menjalankan backend di port tes dengan DB sementara, lalu memeriksa:
   (a) aset statis dashboard, (b) konsistensi statis app.js <-> route backend,
   (c) semua endpoint yang dipakai tiap halaman (live, dengan token),
   (d) form ganti kata sandi — 11 kasus, (e) tidak ada login Google/OAuth/MFA/
   lupa-kata-sandi di dashboard, (f) CSS responsif 390px.
   Keluar 0 bila semua lolos, 1 bila ada yang gagal.
   Jalankan dari root repo:  node test/dashboard-check.js
*/
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const net = require('node:net');
const { spawn, execSync } = require('node:child_process');
const { DatabaseSync } = require('node:sqlite');

const ROOT = path.join(__dirname, '..');
const PORT = parseInt(process.env.DASH_PORT || '3123', 10);
const BASE = 'http://127.0.0.1:' + PORT;
/* DB + log unik per proses: dua run paralel (mis. e2e.sh + verifikasi lain)
   TIDAK BOLEH berbagi file DB/port yang sama — run kedua dulu gagal 56 cek
   karena backend-nya menabrak backend run lain di port 3123 + DB yang sama
   (signup -> email_exists, token -> unauthorized). */
const DB_DIR = '/tmp/sbcloud-dashcheck-' + process.pid;
const DB_PATH = path.join(DB_DIR, 'sbcloud.db');
const APP_JS = fs.readFileSync(path.join(ROOT, 'dashboard', 'app.js'), 'utf8');
const INDEX_HTML = fs.readFileSync(path.join(ROOT, 'dashboard', 'index.html'), 'utf8');
const CSS = fs.readFileSync(path.join(ROOT, 'dashboard', 'styles.css'), 'utf8');

const results = [];
let pass = 0, fail = 0, note = 0;
function check(name, ok, detail) {
  if (ok === 'note') { note++; results.push({ name, s: 'NOTE', d: detail || '' }); console.log('NOTE: ' + name + (detail ? ' — ' + detail : '')); return; }
  if (ok) { pass++; results.push({ name, s: 'PASS', d: detail || '' }); console.log('PASS: ' + name + (detail ? ' — ' + detail : '')); }
  else { fail++; results.push({ name, s: 'FAIL', d: detail || '' }); console.log('FAIL: ' + name + (detail ? ' — ' + detail : '')); }
}

async function call(method, p, opts) {
  opts = opts || {};
  const headers = {};
  if (opts.token) headers.Authorization = 'Bearer ' + opts.token;
  let body;
  if (opts.form) body = opts.form;
  else if (opts.body !== undefined) { headers['Content-Type'] = 'application/json'; body = JSON.stringify(opts.body); }
  const res = await fetch(BASE + p, { method, headers, body, signal: AbortSignal.timeout(opts.timeout || 15000) });
  const text = await res.text();
  let json = null; try { json = JSON.parse(text); } catch (e) { /* bukan JSON */ }
  return { status: res.status, json, text, headers: res.headers };
}
const isOk = (r) => r.json && r.json.ok === true;
const errCode = (r) => (r.json && r.json.error && r.json.error.code) || ('HTTP ' + r.status);

/* ---------- Fase 1: cek statis (tanpa server) ---------- */
function staticChecks() {
  console.log('\n== Fase 1: cek statis app.js / index.html / styles.css ==');
  // 1a. Semua route hash punya render function.
  const routeRe = /'([a-z0-9-]*)':\s*(render\w+)/g;
  const routes = [];
  let m;
  while ((m = routeRe.exec(APP_JS))) routes.push({ hash: m[1], fn: m[2] });
  check('ROUTES terdaftar (' + routes.length + ' route)', routes.length >= 23, routes.map((r) => r.hash || '(overview)').join(', '));
  for (const r of routes) {
    check('render function ada: ' + r.fn + ' (#/' + (r.hash || '') + ')',
      new RegExp('function ' + r.fn + '\\s*\\(').test(APP_JS));
  }
  // 1b. Semua link nav punya route; semua route nav punya link.
  const navHrefs = [...INDEX_HTML.matchAll(/href="#\/([a-z0-9-]*)"/g)].map((x) => x[1]);
  // 22 sejak halaman Tunnels ditambah (2026-12-03): 21 link lama + #/tunnels di grup Account.
  check('link nav di sidebar (' + navHrefs.length + ')', navHrefs.length === 22, navHrefs.join(', '));
  for (const h of navHrefs) check('nav #/' + (h || '(overview)') + ' punya route', routes.some((r) => r.hash === h));
  // 1c. Keputusan user: TIDAK ada login Google/OAuth/MFA/lupa kata sandi di dashboard.
  // Catatan: kata "google" saja TIDAK dilarang — dns.google adalah resolver DNS
  // publik yang dipakai dns-check (dan disebut jujur di halaman DNS). Yang
  // dilarang adalah tombol/menu login Google, OAuth, MFA, dan lupa kata sandi.
  const forbidden = ['Login dengan Google', 'Masuk dengan Google', 'Sign in with Google',
    'Lupa kata sandi', 'Forgot password', 'lupa password', 'OAuth', 'oauth',
    'MFA', 'mfa', 'passkey', 'Passkey', 'SSO', 'accounts.google.com', 'googleapis.com'];
  for (const f of forbidden) {
    check('dashboard tidak menampilkan "' + f + '"', !APP_JS.includes(f) && !INDEX_HTML.includes(f));
  }
  // 1d. Tidak ada pesan menyesatkan "belum diimplementasi / coming soon".
  for (const f of ['menunggu implementasi', 'belum diimplementasi', 'coming soon', 'Coming soon', 'segera hadir']) {
    check('app.js bebas frasa "' + f + '"', !APP_JS.toLowerCase().includes(f.toLowerCase()));
  }
  // 1e. Tidak ada console.error yang dibiarkan di app.js.
  check('app.js tanpa console.error', !/console\.error/.test(APP_JS));
  // 1f. CSS responsif: drawer sidebar + tabel scroll + breakpoint 480px.
  check('styles.css: sidebar jadi drawer <=720px', CSS.includes('@media (max-width:720px)') && CSS.includes('translateX(-100%)'));
  check('styles.css: tabel bisa di-scroll horizontal di HP', CSS.includes('overflow-x:auto'));
  check('styles.css: breakpoint 480px (form 1 kolom)', CSS.includes('@media (max-width:480px)') && CSS.includes('grid-template-columns:1fr'));
  // 1g. Nav aktif memakai route hash (bukan perbandingan yang selalu true).
  check('setTitle: nav aktif dari route hash', APP_JS.includes("a.getAttribute('data-route')===route"));
  check('setTitle: pola lama yang selalu true sudah hilang', !APP_JS.includes("t===''?'':a.getAttribute('data-route')"));
  // 1g2. stripSecurityHeaders harus diekspor security-headers.js — pernah
  // hilang dari export (index.js memakainya di 4 tempat) sehingga semua
  // respons proxy/Pages/worker 500 "stripSecurityHeaders is not a function".
  {
    const sh = fs.readFileSync(path.join(ROOT, 'backend', 'src', 'lib', 'security-headers.js'), 'utf8');
    check('security-headers.js ekspor stripSecurityHeaders', /function stripSecurityHeaders/.test(sh) && sh.includes('stripSecurityHeaders'));
    const { stripSecurityHeaders } = require(path.join(ROOT, 'backend', 'src', 'lib', 'security-headers.js'));
    const h = { 'Content-Type': 'text/html', 'Content-Security-Policy': "default-src 'self'", 'X-Custom': '1' };
    const out = stripSecurityHeaders(h);
    check('stripSecurityHeaders: hapus CSP, pertahankan header lain, return objek',
      out === h && !('Content-Security-Policy' in out) && out['X-Custom'] === '1');
  }
  // 1h. Semua path API yang dipakai app.js ada di backend (cek pola route).
  const routeFiles = fs.readdirSync(path.join(ROOT, 'backend', 'src', 'routes')).filter((f) => f.endsWith('.js'));
  const backendPatterns = [];
  for (const f of routeFiles) {
    const src = fs.readFileSync(path.join(ROOT, 'backend', 'src', 'routes', f), 'utf8');
    for (const mm of src.matchAll(/router\.add\('([A-Z]+)',\s*'([^']+)'/g)) backendPatterns.push({ method: mm[1], pattern: mm[2] });
  }
  const patternMatches = (lit) => {
    // lit: path literal dari dashboard, mis. '/api/workers/' atau '/api/zones/:id/dns'
    for (const bp of backendPatterns) {
      const noParams = bp.pattern.replace(/\/:[^/]+/g, '/');
      const re = new RegExp('^' + bp.pattern.replace(/:[^/]+/g, '[^/]+') + '$');
      if (re.test(lit)) return true;
      if (lit.endsWith('/') && noParams.startsWith(lit)) return true; // prefix dinamis, mis. /api/workers/
      if (noParams.startsWith(lit) && lit.length > 1) return true;
    }
    return false;
  };
  const lits = new Set();
  for (const mm of APP_JS.matchAll(/zpath\('([^']+)'\)/g)) {
    const p = mm[1].split('?')[0].replace(/\/:[^/]*/g, '');
    lits.add('/api/zones/:id' + p);
  }
  for (const mm of APP_JS.matchAll(/api\('([^']+)'/g)) {
    const p = mm[1].split('?')[0];
    if (p.includes("'+")) lits.add(p.split("'+")[0]);
    else lits.add(p);
  }
  for (const mm of APP_JS.matchAll(/apiForm\('([^']+)'/g)) lits.add(mm[1].split('?')[0]);
  // fetch mentah di app.js (widget challenge)
  for (const mm of APP_JS.matchAll(/fetch\('([^']+)'\)/g)) lits.add(mm[1]);
  const missing = [...lits].filter((l) => !patternMatches(l));
  check('semua path API dashboard ada di backend (' + lits.size + ' path literal)', missing.length === 0,
    missing.length ? 'tidak ada route: ' + missing.join(', ') : 'semua cocok');
}

/* ---------- Fase 2: live ---------- */
let backend = null;
const BE_LOG = path.join(DB_DIR, 'backend.log');
async function startBackend() {
  // Pre-flight: port harus kosong. Kalau sudah ada backend lain yang
  // mendengarkan, JANGAN mengetes backend asing itu (dulu: spawn gagal
  // EADDRINUSE tapi health-check lolos ke backend asing -> 56 FAIL menyesatkan).
  try {
    const probe = await fetch(BASE + '/health', { signal: AbortSignal.timeout(2000) });
    if (probe.ok) { check('port ' + PORT + ' kosong (bukan backend lain)', false, 'sudah ada yang mendengarkan — jalankan satu per satu'); return false; }
  } catch (e) { /* connection refused = port kosong, lanjut */ }
  // Pakai argv './backend/src/index.js' (bukan 'backend/src/index.js') supaya
  // pkill -f "node backend/src/index.js" milik test/e2e.sh yang mungkin jalan
  // paralel TIDAK membunuh backend tes ini (dan sebaliknya).
  // Sengaja TIDAK ada pkill di sini: dulu ada pkill -f "node ./backend/..." untuk
  // bersih-bersih, tapi itu membunuh backend dashboard-check LAIN yang sedang
  // jalan paralel (e2e.sh menjalankan skrip ini juga) — friendly fire. Kalau
  // port sibuk, pre-flight di atas sudah gagal cepat dengan pesan jelas;
  // backend sisa dari run yang crash harus dimatikan manual.
  fs.rmSync(DB_DIR, { recursive: true, force: true });
  fs.mkdirSync(DB_DIR, { recursive: true });
  const logStream = fs.createWriteStream(BE_LOG, { flags: 'a' });
  // Lingkungan bersih: JANGAN warisi variabel e2e.sh (SMTP_*, EMAIL_INBOUND_PORT,
  // LOGIN_*) — dulu membuat backend tes mengira SMTP terkonfigurasi dan
  // inbound-smtp bentrok port dengan backend e2e.
  const cleanEnv = { ...process.env };
  for (const k of Object.keys(cleanEnv)) {
    if (/^(SMTP_|EMAIL_INBOUND_PORT|LOGIN_)/.test(k)) delete cleanEnv[k];
  }
  backend = spawn('node', ['./backend/src/index.js'], {
    cwd: ROOT,
    env: { ...cleanEnv, PORT: String(PORT), DB_PATH, JWT_SECRET: 'dashcheck-secret-min-32-chars-0123456789', ADMIN_EMAIL: 'admin@dc.test', ADMIN_PASSWORD: 'AdminPass123!' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  backend.stdout.pipe(logStream);
  backend.stderr.pipe(logStream);
  for (let i = 0; i < 30; i++) {
    try { const r = await call('GET', '/health'); if (r.status === 200 && isOk(r)) return true; } catch (e) {}
    await new Promise((r) => setTimeout(r, 500));
  }
  return false;
}
function stopBackend() { if (backend) { try { backend.kill('SIGTERM'); } catch (e) {} backend = null; } }

async function liveChecks() {
  console.log('\n== Fase 2: cek live terhadap backend port ' + PORT + ' ==');
  const stamp = Date.now().toString(36);
  const Z = 'dc-' + stamp; // prefix unik untuk semua entitas tes
  let token = null, adminToken = null, zoneId = null;

  // --- aset statis + health ---
  let r = await call('GET', '/');
  check('GET / -> 200 HTML dashboard', r.status === 200 && /text\/html/.test(r.headers.get('content-type') || '') && r.text.includes('SB Cloud') && r.text.includes('id="view"'));
  r = await call('GET', '/app.js');
  check('GET /app.js -> 200 JS', r.status === 200 && /javascript/.test(r.headers.get('content-type') || '') && r.text.includes('ROUTES'));
  r = await call('GET', '/styles.css');
  check('GET /styles.css -> 200 CSS', r.status === 200 && /css/.test(r.headers.get('content-type') || '') && r.text.includes('@media'));
  r = await call('GET', '/health');
  check('GET /health -> ok', r.status === 200 && isOk(r));

  // --- auth ---
  r = await call('POST', '/api/auth/signup', { body: { name: 'Dash Check', email: 'user@dc.test', password: 'UserPass123!' } });
  check('signup -> token', (r.status === 201 || r.status === 200) && isOk(r) && !!r.json.data.token, errCode(r));
  token = r.json && r.json.data && r.json.data.token;
  r = await call('POST', '/api/auth/signup', { body: { name: 'Dup', email: 'user@dc.test', password: 'UserPass123!' } });
  check('signup email duplikat -> 409', r.status === 409 && errCode(r) === 'email_exists', errCode(r));
  r = await call('POST', '/api/auth/login', { body: { email: 'user@dc.test', password: 'salah1234' } });
  check('login salah -> 401', r.status === 401 && errCode(r) === 'invalid_credentials', errCode(r));
  r = await call('GET', '/api/auth/me');
  check('me tanpa token -> 401', r.status === 401, 'HTTP ' + r.status);
  r = await call('GET', '/api/auth/me', { token });
  check('me dengan token -> user', r.status === 200 && isOk(r) && r.json.data.user.email === 'user@dc.test', errCode(r));
  r = await call('GET', '/api/zones');
  check('/api/zones tanpa token -> 401', r.status === 401, 'HTTP ' + r.status);
  r = await call('POST', '/api/auth/login', { body: { email: 'admin@dc.test', password: 'AdminPass123!' } });
  check('login admin seed -> ok', r.status === 200 && isOk(r), errCode(r));
  adminToken = r.json && r.json.data && r.json.data.token;

  // --- ganti kata sandi: 11 kasus (form TIDAK boleh rusak) ---
  console.log('\n-- ganti kata sandi (11 kasus) --');
  r = await call('POST', '/api/auth/signup', { body: { name: 'PW', email: 'pw@dc.test', password: 'PwAwal123!' } });
  const pwToken = r.json && r.json.data && r.json.data.token;
  check('CPW-1 signup user pw -> token', !!pwToken);
  r = await call('POST', '/api/auth/change-password', { token: pwToken, body: { current_password: 'PwAwal123!', new_password: 'PwBaru123!' } });
  check('CPW-2 ganti berhasil -> changed:true', r.status === 200 && isOk(r) && r.json.data.changed === true, errCode(r));
  r = await call('POST', '/api/auth/login', { body: { email: 'pw@dc.test', password: 'PwBaru123!' } });
  check('CPW-3 login dengan kata sandi baru -> ok', r.status === 200 && isOk(r), errCode(r));
  r = await call('POST', '/api/auth/login', { body: { email: 'pw@dc.test', password: 'PwAwal123!' } });
  check('CPW-4 login dengan kata sandi lama -> 401', r.status === 401, 'HTTP ' + r.status);
  r = await call('POST', '/api/auth/change-password', { token: pwToken, body: { current_password: 'salah1234', new_password: 'PwLain123!' } });
  check('CPW-5 current salah -> 401 invalid_credentials', r.status === 401 && errCode(r) === 'invalid_credentials', errCode(r));
  r = await call('POST', '/api/auth/change-password', { token: pwToken, body: { current_password: 'PwBaru123!', new_password: 'pendek' } });
  check('CPW-6 new < 8 karakter -> 400 weak_password', r.status === 400 && errCode(r) === 'weak_password', errCode(r));
  r = await call('POST', '/api/auth/change-password', { token: pwToken, body: { new_password: 'PwLain123!' } });
  check('CPW-7 current kosong -> 400', r.status === 400, 'HTTP ' + r.status);
  r = await call('POST', '/api/auth/change-password', { token: pwToken, body: { current_password: 'PwBaru123!' } });
  check('CPW-8 new kosong -> 400', r.status === 400, 'HTTP ' + r.status);
  r = await call('POST', '/api/auth/change-password', { body: { current_password: 'PwBaru123!', new_password: 'PwLain123!' } });
  check('CPW-9 tanpa token -> 401', r.status === 401, 'HTTP ' + r.status);
  r = await call('POST', '/api/auth/change-password', { token: pwToken, body: { current_password: 'PwBaru123!', new_password: 'Pas8Kata' } });
  check('CPW-10 new tepat 8 karakter -> ok', r.status === 200 && isOk(r), errCode(r));
  check('CPW-11 form dashboard: minlength 8 + cek konfirmasi + pesan #pwMsg',
    APP_JS.includes('name="new_password"') && APP_JS.includes('minlength="8"') &&
    APP_JS.includes("nw !== cf") && APP_JS.includes("getElementById('pwMsg')") &&
    APP_JS.includes('/api/auth/change-password'));

  // --- zona ---
  r = await call('POST', '/api/zones', { token, body: { domain: Z + '.test', origin_host: '127.0.0.1', origin_port: 18080, origin_protocol: 'http', ssl_mode: 'Full' } });
  check('POST /api/zones -> 201', (r.status === 201 || r.status === 200) && isOk(r), errCode(r));
  zoneId = r.json && r.json.data && (r.json.data.zone || r.json.data).id;
  const zp = (p) => '/api/zones/' + encodeURIComponent(zoneId) + p;
  r = await call('GET', '/api/zones', { token });
  check('GET /api/zones -> berisi zona baru', isOk(r) && Array.isArray(r.json.data.zones) && r.json.data.zones.some((z) => z.id === zoneId), errCode(r));
  r = await call('GET', '/api/zones/' + zoneId, { token });
  check('GET /api/zones/:id -> zone', isOk(r) && (r.json.data.zone || r.json.data).domain === Z + '.test', errCode(r));

  // --- DNS ---
  r = await call('POST', zp('/dns'), { token, body: { type: 'A', name: '@', content: '127.0.0.1', ttl: 300, proxied: false } });
  check('DNS: tambah A -> 201', (r.status === 201 || r.status === 200) && isOk(r), errCode(r));
  const dnsId = r.json && r.json.data && (r.json.data.record || r.json.data).id;
  r = await call('POST', zp('/dns'), { token, body: { type: 'A', name: 'bad', content: 'not-an-ip' } });
  check('DNS: A tidak valid -> 400', r.status === 400, 'HTTP ' + r.status);
  r = await call('GET', zp('/dns'), { token });
  check('DNS: list -> 1 record', isOk(r) && Array.isArray(r.json.data.records) && r.json.data.records.length >= 1, errCode(r));
  r = await call('PUT', zp('/dns/' + dnsId), { token, body: { type: 'A', name: '@', content: '127.0.0.2', ttl: 300 } });
  check('DNS: edit record -> ok', isOk(r), errCode(r));
  r = await call('GET', zp('/dns-check'), { token, timeout: 20000 });
  if (isOk(r)) check('DNS: dns-check -> ok', true, JSON.stringify(r.json.data).slice(0, 120));
  else check('DNS: dns-check -> endpoint hidup (resolver publik tidak terjangkau, error jujur)', errCode(r) === 'resolver_unreachable', errCode(r));
  r = await call('DELETE', zp('/dns/' + dnsId), { token });
  check('DNS: hapus record -> ok', isOk(r), errCode(r));

  // --- SSL ---
  r = await call('GET', zp('/ssl/status'), { token });
  check('SSL: status -> no_certificate (jujur)', isOk(r) && r.json.data.status === 'no_certificate', errCode(r));
  r = await call('POST', zp('/ssl/issue'), { token, body: {} });
  // Error jujur, kodenya tergantung lingkungan: domain tes .test bukan publik
  // (400 domain_not_public), acme-client tidak terpasang (501 acme_unavailable),
  // atau ACME gagal (502 acme_failed). Semuanya membawa panduan certbot.
  check('SSL: issue domain .test -> error jujur + panduan certbot',
    ((r.status === 400 && errCode(r) === 'domain_not_public') ||
     (r.status === 501 && errCode(r) === 'acme_unavailable') ||
     (r.status === 502 && errCode(r) === 'acme_failed')) &&
    JSON.stringify(r.json).includes('certbot'), 'HTTP ' + r.status + ' ' + errCode(r));
  r = await call('POST', zp('/ssl/upload'), { token, body: { cert: 'bukan-pem', key: 'bukan-pem' } });
  check('SSL: upload PEM tidak valid -> 400', r.status === 400, 'HTTP ' + r.status);
  r = await call('POST', zp('/ssl/self-signed'), { token, body: {} });
  if (isOk(r)) check('SSL: self-signed -> generated (tombol baru dashboard)', r.json.data.generated === true && /bukan Let's Encrypt/.test(r.json.data.issuer || ''), JSON.stringify(r.json.data).slice(0, 120));
  else check('SSL: self-signed -> endpoint hidup (openssl tidak tersedia, error jujur)', r.status === 501 && errCode(r) === 'openssl_unavailable', errCode(r));
  r = await call('GET', zp('/ssl/status'), { token });
  check('SSL: status setelah self-signed -> active', isOk(r) && r.json.data.status === 'active', errCode(r));
  r = await call('POST', zp('/ssl/renew'), { token, body: {} });
  check('SSL: renew sertifikat self-signed -> 400 not_acme_certificate (jujur, tombol baru dashboard)',
    r.status === 400 && errCode(r) === 'not_acme_certificate', 'HTTP ' + r.status + ' ' + errCode(r));
  r = await call('PUT', '/api/zones/' + zoneId, { token, body: { ssl_mode: 'Flexible' } });
  check('SSL: PUT zona ssl_mode -> ok', isOk(r), errCode(r));

  // --- Security: WAF / managed / ratelimit / IP / bots / ddos / challenge ---
  r = await call('POST', zp('/rules'), { token, body: { name: 'block-admin', field: 'path', operator: 'starts_with', value: '/admin', action: 'Block', position: 0, enabled: true } });
  check('WAF: tambah rule -> 201', (r.status === 201 || r.status === 200) && isOk(r), errCode(r));
  const ruleId = r.json && r.json.data && (r.json.data.rule || r.json.data).id;
  r = await call('GET', zp('/rules'), { token });
  check('WAF: list -> berisi rule', isOk(r) && JSON.stringify(r.json.data).includes('block-admin'), errCode(r));
  r = await call('PUT', zp('/rules/' + ruleId), { token, body: { enabled: false } });
  check('WAF: toggle rule -> ok', isOk(r), errCode(r));
  r = await call('GET', zp('/managed-rules'), { token });
  check('Managed: list ruleset CRS -> ok', isOk(r) && JSON.stringify(r.json.data).includes('sqli'), errCode(r));
  const firstRs = r.json && r.json.data && (r.json.data.managed_rules || [])[0];
  if (firstRs) {
    r = await call('PUT', zp('/managed-rules/' + firstRs.id), { token, body: { enabled: false } });
    check('Managed: toggle ruleset -> ok', isOk(r), errCode(r));
    await call('PUT', zp('/managed-rules/' + firstRs.id), { token, body: { enabled: true } });
  }
  r = await call('POST', zp('/managed-rules/refresh'), { token, body: {} });
  check('Managed: refresh crs.json -> ok', isOk(r), errCode(r));
  r = await call('POST', zp('/ratelimits'), { token, body: { name: 'rl-login', path_pattern: '/login', limit_count: 10, period_seconds: 60, action: 'Block', enabled: true } });
  check('RateLimit: tambah -> 201', (r.status === 201 || r.status === 200) && isOk(r), errCode(r));
  const rlId = r.json && r.json.data && (r.json.data.ratelimit || r.json.data).id;
  r = await call('PUT', zp('/ratelimits/' + rlId), { token, body: { limit_count: 20 } });
  check('RateLimit: edit -> ok', isOk(r), errCode(r));
  r = await call('POST', zp('/ip-rules'), { token, body: { value: '203.0.113.9', action: 'Block', note: 'tes' } });
  check('IP rule: tambah -> 201', (r.status === 201 || r.status === 200) && isOk(r), errCode(r));
  const ipId = r.json && r.json.data && (r.json.data.ip_rule || r.json.data).id;
  r = await call('PUT', zp('/ip-rules/' + ipId), { token, body: { value: '203.0.113.10', action: 'Challenge', note: 'diubah' } });
  check('IP rule: edit via PUT (endpoint baru, dulu 404) -> ok', isOk(r), errCode(r));
  r = await call('GET', zp('/ip-rules'), { token });
  check('IP rule: list menunjukkan edit', isOk(r) && JSON.stringify(r.json.data).includes('203.0.113.10'), errCode(r));
  r = await call('PUT', '/api/zones/' + zoneId, { token, body: { bot_fight: true } });
  check('Security: toggle bot_fight -> ok', isOk(r) && (r.json.data.zone || r.json.data).bot_fight === true, errCode(r));
  r = await call('PUT', '/api/zones/' + zoneId, { token, body: { bot_fight: false, under_attack: false } });
  check('Security: toggle under_attack -> ok', isOk(r), errCode(r));
  r = await call('GET', zp('/ddos-events'), { token });
  check('DDoS: events -> ok (array)', isOk(r) && Array.isArray(r.json.data.ddos_events), errCode(r));
  r = await call('POST', zp('/ip-reputation/refresh'), { token, body: {} });
  check('DDoS: ip-reputation refresh -> ok (publik atau fallback lokal jujur)', isOk(r), errCode(r));
  r = await call('GET', zp('/logs?per_page=10&page=1'), { token });
  check('Logs: list -> ok', isOk(r) && Array.isArray(r.json.data.logs), errCode(r));

  // --- Challenge (proof-of-work) ---
  r = await call('GET', '/api/challenge/widget.js');
  check('Challenge: widget.js -> 200 JS', r.status === 200 && /javascript/.test(r.headers.get('content-type') || '') && r.text.length > 100, 'HTTP ' + r.status);
  r = await call('GET', '/api/challenge/new?d=2');
  check('Challenge: new -> challenge+difficulty', isOk(r) && r.json.data.challenge && r.json.data.difficulty === 2, errCode(r));
  const ch = r.json.data.challenge, diff = r.json.data.difficulty;
  let nonce = 0, found = null;
  for (; nonce < 200000; nonce++) {
    const h = crypto.createHash('sha256').update(ch + String(nonce)).digest('hex');
    if (h.startsWith('0'.repeat(diff))) { found = nonce; break; }
  }
  check('Challenge: nonce valid terhitung lokal', found !== null, 'nonce=' + found);
  r = await call('POST', '/api/challenge/verify', { body: { challenge: ch, nonce: 0, difficulty: diff } });
  check('Challenge: nonce salah -> 400', r.status === 400, 'HTTP ' + r.status);
  r = await call('POST', '/api/challenge/verify', { body: { challenge: ch, nonce: found, difficulty: diff } });
  check('Challenge: nonce benar -> valid:true', isOk(r) && r.json.data.valid === true, errCode(r));

  // --- Caching ---
  r = await call('GET', zp('/cache-settings'), { token });
  check('Cache: settings -> ok', isOk(r) && r.json.data.cache_settings, errCode(r));
  r = await call('PUT', zp('/cache-settings'), { token, body: { edge_ttl: 3600, browser_ttl: 7200, cache_level: 'standard' } });
  check('Cache: simpan settings -> ok', isOk(r), errCode(r));
  r = await call('POST', zp('/purge'), { token, body: { everything: true } });
  check('Cache: purge everything -> ok', isOk(r), errCode(r));
  r = await call('POST', zp('/purge'), { token, body: { urls: ['https://' + Z + '.test/x.png'] } });
  check('Cache: purge by URL -> ok', isOk(r), errCode(r));
  r = await call('GET', zp('/cache-stats'), { token });
  check('Cache: stats punya hits_l1/hits_l2/misses (dipakai kartu L1/L2 baru)',
    isOk(r) && r.json.data.cache_stats && r.json.data.cache_stats.hits_l1 !== undefined &&
    r.json.data.cache_stats.hits_l2 !== undefined && r.json.data.cache_stats.misses !== undefined,
    JSON.stringify((r.json.data || {}).cache_stats || {}).slice(0, 200));

  // --- Rules: cache / redirect / transform / config ---
  const ruleKinds = [
    ['cache-rules', { name: 'rc', pattern: '/img/*', action: 'cache', ttl_seconds: 600 }],
    ['redirect-rules', { name: 'rr', pattern: '/old*', target: '/new', status: 301 }],
    ['transform-rules', { name: 'rt', phase: 'response', operation: 'set', header_name: 'X-DC-Test', header_value: 'yes' }],
    ['config-rules', { name: 'rcfg', pattern: '/api/*', ssl_mode: 'Full', cache_level: 'standard' }],
  ];
  for (const [kind, body] of ruleKinds) {
    r = await call('POST', zp('/' + kind), { token, body });
    check('Rules: tambah ' + kind + ' -> 201', (r.status === 201 || r.status === 200) && isOk(r), errCode(r));
    const rid = r.json && r.json.data && (r.json.data.rule || r.json.data).id;
    if (kind === 'transform-rules') {
      check('Rules: transform tersimpan TANPA pattern (kolom memang tidak ada)', isOk(r) && (r.json.data.rule || r.json.data).pattern === undefined, JSON.stringify(r.json.data).slice(0, 160));
    }
    r = await call('GET', zp('/' + kind), { token });
    check('Rules: list ' + kind + ' -> ok', isOk(r), errCode(r));
    r = await call('PUT', zp('/' + kind + '/' + rid), { token, body: { name: body.name + '-edit' } });
    check('Rules: edit ' + kind + ' -> ok', isOk(r), errCode(r));
    r = await call('DELETE', zp('/' + kind + '/' + rid), { token });
    check('Rules: hapus ' + kind + ' -> ok', isOk(r), errCode(r));
  }

  // --- Analytics ---
  r = await call('GET', zp('/analytics?range=24h'), { token });
  check('Analytics 24h -> requests/cache_hit_ratio/top_paths',
    isOk(r) && r.json.data.analytics && r.json.data.analytics.requests !== undefined &&
    Array.isArray(r.json.data.analytics.top_paths), errCode(r));
  r = await call('GET', zp('/analytics?range=7d'), { token });
  check('Analytics 7d -> ok', isOk(r), errCode(r));

  // --- Workers ---
  const workerScript = 'async function fetch(req, env) {\n  return new Response("hello from worker");\n}';
  r = await call('POST', '/api/workers', { token, body: { name: Z + '-w-bad', routes: [], script: 'async function fetch( {' } });
  check('Worker: script syntax error -> 400 invalid_script', r.status === 400 && errCode(r) === 'invalid_script', 'HTTP ' + r.status + ' ' + errCode(r));
  r = await call('POST', '/api/workers', { token, body: { name: Z + '-w-nofetch', routes: [], script: 'const x = 1;' } });
  check('Worker: script tanpa handler fetch -> 201 (diterima saat buat, gagal jujur saat test)', r.status === 201 && isOk(r), 'HTTP ' + r.status + ' ' + errCode(r));
  const nofetchId = r.json && r.json.data && (r.json.data.worker || r.json.data).id;
  r = await call('POST', '/api/workers/' + nofetchId + '/test', { token, body: {} });
  check('Worker: test script tanpa handler -> 500 worker_error dg pesan handler', r.status === 500 && errCode(r) === 'worker_error' && JSON.stringify(r.json).includes('fetch'), 'HTTP ' + r.status + ' ' + errCode(r));
  r = await call('POST', '/api/kv-namespaces', { token, body: { name: Z + '-wkns' } });
  const wkNsId = r.json && r.json.data && (r.json.data.namespace || r.json.data).id;
  r = await call('POST', '/api/kv-namespaces', { token: adminToken, body: { name: Z + '-wkns-admin' } });
  const wkNsAdminId = r.json && r.json.data && (r.json.data.namespace || r.json.data).id;
  r = await call('POST', '/api/workers', { token, body: { name: Z + '-w-badbind', routes: [], script: workerScript, bindings: { MY_KV: { type: 'kv', id: 'tidak-ada' } } } });
  check('Worker: binding ke target tidak ada -> 400 invalid_bindings', r.status === 400 && errCode(r) === 'invalid_bindings', 'HTTP ' + r.status + ' ' + errCode(r));
  r = await call('POST', '/api/workers', { token, body: { name: Z + '-w-xbind', routes: [], script: workerScript, bindings: { MY_KV: { type: 'kv', id: wkNsAdminId } } } });
  check('Worker: binding ke namespace user lain -> 400 invalid_bindings', r.status === 400 && errCode(r) === 'invalid_bindings', 'HTTP ' + r.status + ' ' + errCode(r));
  r = await call('POST', '/api/workers', { token, body: { name: Z + '-w', routes: [Z + '.test/hello'], script: workerScript, bindings: { MY_KV: { type: 'kv', id: wkNsId } } } });
  check('Worker: buat + binding KV (bentuk dashboard {type,id}) -> 201', (r.status === 201 || r.status === 200) && isOk(r), errCode(r));
  const workerId = r.json && r.json.data && (r.json.data.worker || r.json.data).id;
  r = await call('GET', '/api/workers', { token });
  check('Worker: list -> berisi worker', isOk(r) && Array.isArray(r.json.data.workers) && r.json.data.workers.some((w) => w.id === workerId), errCode(r));
  r = await call('GET', '/api/workers/' + workerId, { token });
  check('Worker: detail -> script+routes', isOk(r) && (r.json.data.worker || r.json.data).script === workerScript, errCode(r));
  r = await call('PUT', '/api/workers/' + workerId, { token, body: { routes: [Z + '.test/hello'], script: workerScript.replace('hello from worker', 'hello v2'), cron: null } });
  check('Worker: deploy v2 -> version 2', isOk(r) && (r.json.data.worker || r.json.data).version === 2, errCode(r));
  r = await call('GET', '/api/workers/' + workerId + '/versions', { token });
  check('Worker: versions -> 2 versi', isOk(r) && Array.isArray(r.json.data.versions) && r.json.data.versions.length === 2, errCode(r));
  r = await call('POST', '/api/workers/' + workerId + '/test', { token, body: {} });
  check('Worker: test -> ok', isOk(r), errCode(r));
  r = await call('GET', '/api/workers/' + workerId + '/logs', { token });
  check('Worker: logs -> ok', isOk(r) && Array.isArray(r.json.data.logs), errCode(r));
  r = await call('POST', '/api/workers/' + workerId + '/rollback/1', { token, body: {} });
  check('Worker: rollback ke v1 -> ok', isOk(r), errCode(r));
  r = await call('PUT', '/api/workers/' + workerId, { token, body: { bindings: { MY_KV: { type: 'kv', id: wkNsId } } } });
  check('Worker: tambah binding via editor (bentuk dashboard) -> ok', isOk(r), errCode(r));
  r = await call('PUT', '/api/workers/' + workerId, { token, body: { bindings: { MY_KV: { type: 'kv', id: 'tidak-ada' } } } });
  check('Worker: binding target tidak ada saat update -> 400 invalid_bindings', r.status === 400 && errCode(r) === 'invalid_bindings', 'HTTP ' + r.status + ' ' + errCode(r));

  // bukti binding hidup di runtime (bukan cuma diterima saat create):
  r = await call('PUT', '/api/kv/' + encodeURIComponent(Z + '-wkns') + '/probe', { token, body: { value: 'binding-hidup' } });
  check('Worker: isi KV untuk uji binding -> ok', isOk(r), errCode(r));
  const probeScript = 'async function fetch(req, env) { const v = await env.MY_KV.get("probe"); return new Response("kv:" + v); }';
  r = await call('POST', '/api/workers', { token, body: { name: Z + '-w-probe', routes: [], script: probeScript, bindings: { MY_KV: { type: 'kv', id: wkNsId } } } });
  const probeId = r.json && r.json.data && (r.json.data.worker || r.json.data).id;
  r = await call('POST', '/api/workers/' + probeId + '/test', { token, body: {} });
  check('Worker: binding KV hidup di runtime -> test kembalikan nilai KV', isOk(r) && JSON.stringify(r.json).includes('kv:binding-hidup'), errCode(r));

  // --- Pages ---
  const pageFiles = [{ path: 'index.html', content: Buffer.from('<h1>DashCheck Page</h1>').toString('base64'), encoding: 'base64' }];
  r = await call('POST', '/api/pages', { token, body: { name: Z + '-page', files: pageFiles } });
  check('Pages: buat via files JSON -> 201', (r.status === 201 || r.status === 200) && isOk(r), errCode(r));
  r = await call('GET', '/sites/' + Z + '-page/');
  check('Pages: preview /sites/ -> 200 berisi konten', r.status === 200 && r.text.includes('DashCheck Page'), 'HTTP ' + r.status);
  r = await call('GET', '/api/pages/' + Z + '-page/deployments', { token });
  check('Pages: deployments -> files array terisi', isOk(r) && Array.isArray(r.json.data.deployments) && r.json.data.deployments.length >= 1, errCode(r));
  // Uji langsung fungsi asFiles() dari app.js terhadap respons live (dulu: JSON.parse(array) throw -> kolom kosong).
  {
    // Ekstrak fungsi asFiles dari app.js dengan pencocokan kurung berimbang
    // (fungsinya satu baris; regex non-greedy akan terpotong di tengah).
    const start = APP_JS.indexOf('function asFiles(f)');
    let asFilesOk = false, filesOut = null;
    if (start >= 0) {
      let depth = 0, end = -1;
      for (let i = start; i < APP_JS.length; i++) {
        if (APP_JS[i] === '{') depth++;
        else if (APP_JS[i] === '}') { depth--; if (depth === 0) { end = i + 1; break; } }
      }
      if (end > start) {
        const asFiles = eval('(' + APP_JS.slice(start, end).replace(/^function asFiles/, 'function') + ')');
        filesOut = asFiles(r.json.data.deployments[0].files);
        asFilesOk = Array.isArray(filesOut) && filesOut.length >= 1 &&
          ((filesOut[0].path || filesOut[0]) === 'index.html');
      }
    }
    check('Pages: asFiles() dashboard mem-parse deployments live -> 1 file index.html', asFilesOk, JSON.stringify(filesOut));
  }
  r = await call('POST', '/api/pages/' + Z + '-page/domains', { token, body: { domain: 'www.' + Z + '.test' } });
  check('Pages: tambah custom domain -> 201', (r.status === 201 || r.status === 200) && isOk(r), errCode(r));
  r = await call('GET', '/api/pages/' + Z + '-page/domains', { token });
  check('Pages: list domains -> ok', isOk(r), errCode(r));
  // upload ZIP via multipart (jalur yang dipakai form dashboard)
  {
    const form = new FormData();
    form.append('name', Z + '-page2');
    form.append('zip', new Blob([Buffer.from('PK\x05\x06' + '\x00'.repeat(18))], { type: 'application/zip' }), 'empty.zip');
    r = await call('POST', '/api/pages', { token, form });
    check('Pages: upload ZIP kosong/rusak -> 400 invalid_zip (ditolak jujur, dulu 500)', r.status === 400 && errCode(r) === 'invalid_zip', 'HTTP ' + r.status + ' ' + errCode(r));
  }

  // --- Storage ---
  r = await call('POST', '/api/buckets', { token, body: { name: Z + '-bucket', is_public: false } });
  check('Bucket: buat -> 201', (r.status === 201 || r.status === 200) && isOk(r), errCode(r));
  const bucketId = r.json && r.json.data && (r.json.data.bucket || r.json.data).id;
  {
    const form = new FormData();
    form.append('file', new Blob(['hello storage'], { type: 'text/plain' }), 'hello.txt');
    r = await call('POST', '/api/buckets/' + bucketId + '/objects', { token, form });
    check('Object: upload multipart -> 201', (r.status === 201 || r.status === 200) && isOk(r), errCode(r));
  }
  r = await call('GET', '/api/buckets/' + bucketId + '/objects', { token });
  check('Object: list -> hello.txt', isOk(r) && JSON.stringify(r.json.data).includes('hello.txt'), errCode(r));
  r = await call('GET', '/api/buckets/' + bucketId + '/objects/hello.txt/presign', { token });
  check('Object: presign -> url /o/ + token', isOk(r) && typeof r.json.data.url === 'string' && r.json.data.url.startsWith('/o/') && r.json.data.url.includes('token='), JSON.stringify(r.json.data).slice(0, 160));
  if (isOk(r) && r.json.data.url) {
    const presigned = await call('GET', r.json.data.url);
    check('Object: download via presigned URL -> 200 isi benar', presigned.status === 200 && presigned.text === 'hello storage', 'HTTP ' + presigned.status);
  }
  r = await call('PUT', '/api/buckets/' + bucketId, { token, body: { is_public: true } });
  check('Bucket: jadikan public -> ok', isOk(r), errCode(r));
  r = await call('DELETE', '/api/buckets/' + bucketId + '/objects/hello.txt', { token });
  check('Object: hapus -> ok', isOk(r), errCode(r));

  // --- KV & D1 ---
  r = await call('POST', '/api/kv-namespaces', { token, body: { name: Z + '-ns' } });
  check('KV: buat namespace -> 201', (r.status === 201 || r.status === 200) && isOk(r), errCode(r));
  const nsId = r.json && r.json.data && (r.json.data.namespace || r.json.data).id;
  r = await call('PUT', '/api/kv/' + encodeURIComponent(Z + '-ns') + '/greeting', { token, body: { value: 'hi', ttl: 3600 } });
  check('KV: put key+ttl -> ok', isOk(r), errCode(r));
  r = await call('GET', '/api/kv/' + encodeURIComponent(Z + '-ns'), { token });
  check('KV: list -> expires_at ada (dipakai kolom TTL dashboard)',
    isOk(r) && Array.isArray(r.json.data.keys) && r.json.data.keys.length === 1 &&
    r.json.data.keys[0].expires_at > Date.now(), errCode(r));
  r = await call('DELETE', '/api/kv/' + encodeURIComponent(Z + '-ns') + '/greeting', { token });
  check('KV: hapus key -> ok', isOk(r), errCode(r));
  r = await call('POST', '/api/d1', { token, body: { name: Z + '_db' } });
  check('D1: buat database -> 201', (r.status === 201 || r.status === 200) && isOk(r), errCode(r));
  const d1Id = r.json && r.json.data && (r.json.data.database || r.json.data).id;
  r = await call('POST', '/api/d1/' + d1Id + '/query', { token, body: { sql: 'CREATE TABLE t (id INTEGER, name TEXT)' } });
  check('D1: CREATE TABLE -> ok', isOk(r), errCode(r));
  r = await call('POST', '/api/d1/' + d1Id + '/query', { token, body: { sql: "INSERT INTO t VALUES (1, 'a')" } });
  check('D1: INSERT -> changes:1', isOk(r) && r.json.data.changes === 1, errCode(r));
  r = await call('POST', '/api/d1/' + d1Id + '/query', { token, body: { sql: 'SELECT * FROM t' } });
  check('D1: SELECT -> row a', isOk(r) && Array.isArray(r.json.data.rows) && r.json.data.rows[0] && r.json.data.rows[0].name === 'a', errCode(r));
  r = await call('POST', '/api/d1/' + d1Id + '/query', { token, body: { sql: 'DROP DATABASE x' } });
  check('D1: SQL berbahaya diblokir -> 400', r.status === 400, 'HTTP ' + r.status);
  r = await call('GET', '/api/d1/' + d1Id + '/export', { token });
  check('D1: export -> 200', r.status === 200, 'HTTP ' + r.status);

  // --- Queues & Durable Objects ---
  r = await call('POST', '/api/queues', { token, body: { name: Z + '-q' } });
  check('Queue: buat -> 201', (r.status === 201 || r.status === 200) && isOk(r), errCode(r));
  const queueId = r.json && r.json.data && (r.json.data.queue || r.json.data).id;
  r = await call('GET', '/api/queues', { token });
  check('Queue: list -> pending/dead_letter terhitung', isOk(r) && Array.isArray(r.json.data.queues) && r.json.data.queues[0].pending !== undefined, errCode(r));
  r = await call('POST', '/api/queues/' + queueId + '/send', { token, body: { hello: 'world' } });
  check('Queue: kirim message -> 201', (r.status === 201 || r.status === 200) && isOk(r), errCode(r));
  r = await call('GET', '/api/queues/' + queueId + '/dlq', { token });
  check('Queue: DLQ -> ok (array)', isOk(r) && Array.isArray(r.json.data.dead_letter), errCode(r));
  r = await call('POST', '/api/do/ChatRoom/' + Z + '-room', { token, body: { key: 'counter', value: 42 } });
  check('DO: tulis state -> ok', isOk(r), errCode(r));
  r = await call('GET', '/api/do/ChatRoom/' + Z + '-room', { token });
  check('DO: baca state -> counter 42', isOk(r) && r.json.data.state && r.json.data.state.counter === 42, errCode(r));
  r = await call('GET', '/api/do/ChatRoom/' + Z + '-room?key=counter', { token });
  check('DO: baca per-key -> 42', isOk(r) && r.json.data.value === 42, errCode(r));

  // --- Load Balancing ---
  r = await call('POST', zp('/pools'), { token, body: { name: Z + '-pool', origins: [{ host: '127.0.0.1', port: 18080, protocol: 'http', weight: 1 }], steering: 'round_robin' } });
  check('Pool: buat -> 201', (r.status === 201 || r.status === 200) && isOk(r), errCode(r));
  const poolId = r.json && r.json.data && (r.json.data.pool || r.json.data).id;
  r = await call('GET', zp('/pools'), { token });
  check('Pool: list -> origins terisi', isOk(r) && Array.isArray(r.json.data.pools) && r.json.data.pools[0].origins && r.json.data.pools[0].origins.length === 1, errCode(r));

  // --- Zero Trust (semua endpoint admin-only sejak batch ownership) ---
  r = await call('GET', '/api/access/apps', { token });
  check('Access: user biasa list apps -> 403 admin_only (jujur)', r.status === 403 && errCode(r) === 'admin_only', 'HTTP ' + r.status + ' ' + errCode(r));
  r = await call('POST', '/api/access/apps', { token, body: { name: 'internal', hostname: 'internal.' + Z + '.test', path_prefix: '/', emails: ['user@dc.test'] } });
  check('Access: user biasa tambah app -> 403 admin_only', r.status === 403 && errCode(r) === 'admin_only', 'HTTP ' + r.status + ' ' + errCode(r));
  r = await call('POST', '/api/access/apps', { token: adminToken, body: { name: 'internal', hostname: 'internal.' + Z + '.test', path_prefix: '/', emails: ['user@dc.test'] } });
  check('Access: admin tambah app -> 201', (r.status === 201 || r.status === 200) && isOk(r), errCode(r));
  const appId = r.json && r.json.data && (r.json.data.app || r.json.data).id;
  r = await call('GET', '/api/access/apps', { token: adminToken });
  check('Access: admin list apps -> emails terisi', isOk(r) && Array.isArray(r.json.data.apps) && JSON.stringify(r.json.data.apps).includes('user@dc.test'), errCode(r));
  r = await call('POST', '/api/access/policies', { token: adminToken, body: { app_id: appId, email: 'admin@dc.test' } });
  check('Access: admin tambah policy -> 201', (r.status === 201 || r.status === 200) && isOk(r), errCode(r));
  const polId = r.json && r.json.data && (r.json.data.policy || r.json.data).id;
  r = await call('GET', '/api/access/policies', { token: adminToken });
  check('Access: admin list policies -> ok', isOk(r) && Array.isArray(r.json.data.policies), errCode(r));

  // --- Email ---
  r = await call('GET', '/api/email/status', { token });
  check('Email: status SMTP -> configured:false jujur', isOk(r) && r.json.data.configured === false, errCode(r));
  r = await call('POST', zp('/email-routing'), { token, body: { address: 'halo@' + Z + '.test', destination: 'user@dc.test' } });
  check('Email: tambah routing rule -> 201', (r.status === 201 || r.status === 200) && isOk(r), errCode(r));
  const emailId = r.json && r.json.data && (r.json.data.route || r.json.data).id;
  r = await call('GET', zp('/email-routing/dns'), { token });
  check('Email: DNS yang dibutuhkan -> ok', isOk(r) && r.json.data.required_records, errCode(r));
  r = await call('GET', zp('/email-routing'), { token });
  check('Email: list rules -> ok', isOk(r), errCode(r));

  // --- Settings ---
  r = await call('GET', '/api/settings', { token });
  check('Settings: GET -> plan free', isOk(r) && r.json.data.settings && r.json.data.settings.plan, errCode(r));
  r = await call('PUT', '/api/settings', { token, body: { account_name: 'DashCheck' } });
  check('Settings: PUT account_name -> ok', isOk(r), errCode(r));
  r = await call('PUT', '/api/settings', { token, body: { plan: 'pro' } });
  check('Settings: user biasa ubah plan -> 403 admin_only', r.status === 403 && errCode(r) === 'admin_only', 'HTTP ' + r.status + ' ' + errCode(r));
  r = await call('PUT', '/api/settings', { token: adminToken, body: { plan: 'free' } });
  check('Settings: admin ubah plan -> ok', isOk(r), errCode(r));

  // --- Edges / Smart Routing / Domains / Waiting Room / Spectrum ---
  r = await call('GET', '/api/edges', { token });
  check('Edges: list -> node local ada', isOk(r) && Array.isArray(r.json.data.edges) && r.json.data.edges.some((e) => e.id === 'local'), errCode(r));
  r = await call('POST', '/api/edges/local/probe', { token, body: {} });
  check('Edges: probe local -> ok', isOk(r), errCode(r));
  r = await call('GET', zp('/smart-routing'), { token });
  check('Smart Routing: GET -> smart_routing.enabled true + routes',
    isOk(r) && r.json.data.smart_routing && r.json.data.smart_routing.enabled === true && Array.isArray(r.json.data.routes), errCode(r));
  r = await call('GET', '/api/domains/check?name=example.com', { token });
  if (isOk(r)) check('Domains: cek example.com -> available:false', r.json.data.available === false, JSON.stringify(r.json.data).slice(0, 120));
  else check('Domains: cek -> endpoint hidup (resolver tidak terjangkau, error jujur)', errCode(r) === 'resolver_unreachable', errCode(r));
  r = await call('GET', '/api/domains', { token });
  check('Domains: list -> ok', isOk(r) && Array.isArray(r.json.data.domains), errCode(r));
  r = await call('POST', '/api/domains/registrar-key', { token, body: { provider: 'tes', api_key: 'kunci-tes' } });
  check('Domains: user biasa simpan registrar key -> 403 admin_only', r.status === 403 && errCode(r) === 'admin_only', 'HTTP ' + r.status + ' ' + errCode(r));
  r = await call('POST', '/api/domains/registrar-key', { token: adminToken, body: { provider: 'tes', api_key: 'kunci-tes' } });
  check('Domains: admin simpan registrar key -> ok', isOk(r), errCode(r));
  r = await call('POST', '/api/domains/register', { token, body: { name: Z + '-domain.test', years: 1 } });
  check('Domains: user biasa register -> 403 admin_only', r.status === 403 && errCode(r) === 'admin_only', 'HTTP ' + r.status + ' ' + errCode(r));
  r = await call('POST', '/api/domains/register', { token: adminToken, body: { name: Z + '-domain.test', years: 1 } });
  check('Domains: admin register tanpa REGISTRAR_API_URL -> 503 registrar_not_configured (jujur)', r.status === 503 && errCode(r) === 'registrar_not_configured', 'HTTP ' + r.status + ' ' + errCode(r));
  r = await call('GET', zp('/waiting-room'), { token });
  check('Waiting Room: GET -> max_concurrent + queued_count',
    isOk(r) && r.json.data.max_concurrent !== undefined && r.json.data.queued_count !== undefined, errCode(r));
  r = await call('POST', zp('/waiting-room'), { token, body: { max_concurrent: 5, queue_timeout: 60, enabled: false } });
  check('Waiting Room: POST config -> ok', isOk(r) && r.json.data.max_concurrent === 5, errCode(r));

  // Spectrum: echo server lokal + proxy TCP dashboard-shape
  // Port unik per run (PID): run verifikasi lain yang masih hidup di VM
  // ini pernah menahan port 19191, bikin bind_failed padahal bukan bug.
  const echoPort = 21000 + (process.pid % 500);
  const specPort = 22000 + (process.pid % 500);
  const echo = net.createServer((s) => { s.on('data', (d) => s.write(d)); });
  await new Promise((res) => echo.listen(echoPort, '127.0.0.1', res));
  r = await call('POST', '/api/spectrum', { token, body: { host: 'game.' + Z + '.test', port: specPort, origin: '127.0.0.1:' + echoPort, target: '127.0.0.1:' + echoPort } });
  check('Spectrum: buat proxy (bentuk dashboard) -> 201 running', (r.status === 201 || r.status === 200) && isOk(r), errCode(r));
  const specId = r.json && r.json.data && (r.json.data.proxy || r.json.data).id;
  r = await call('GET', '/api/spectrum', { token });
  check('Spectrum: list -> origin host:port', isOk(r) && JSON.stringify(r.json.data).includes('127.0.0.1:' + echoPort), errCode(r));
  {
    const echoed = await new Promise((resolve) => {
      const sock = net.connect(specPort, '127.0.0.1', () => sock.write('ping-spectrum'));
      sock.once('data', (d) => { sock.end(); resolve(d.toString()); });
      sock.once('error', () => resolve(null));
      setTimeout(() => { try { sock.destroy(); } catch (e) {} resolve(null); }, 5000);
    });
    check('Spectrum: TCP forward echo -> ping-spectrum kembali', echoed === 'ping-spectrum', 'dapat: ' + echoed);
  }
  echo.close();

  // --- bersih-bersih entitas tes (via API bila ada) ---
  const del = async (m, p, tok) => { try { await call(m, p, { token: tok || token }); } catch (e) {} };
  await del('DELETE', '/api/workers/' + workerId);
  await del('DELETE', '/api/workers/' + probeId);
  await del('DELETE', '/api/workers/' + nofetchId);
  await del('DELETE', '/api/queues/' + queueId);
  await del('DELETE', '/api/kv-namespaces/' + nsId);
  await del('DELETE', '/api/kv-namespaces/' + wkNsId);
  await del('DELETE', '/api/kv-namespaces/' + wkNsAdminId, adminToken);
  await del('DELETE', '/api/d1/' + d1Id);
  await del('DELETE', '/api/access/policies/' + polId, adminToken);
  await del('DELETE', '/api/access/apps/' + appId, adminToken);
  await del('DELETE', zp('/email-routing/' + emailId));
  await del('DELETE', zp('/pools/' + poolId));
  await del('DELETE', zp('/rules/' + ruleId));
  await del('DELETE', zp('/ratelimits/' + rlId));
  await del('DELETE', zp('/ip-rules/' + ipId));
  await del('DELETE', '/api/buckets/' + bucketId);
  if (specId) await del('DELETE', '/api/spectrum/' + specId);
  await del('DELETE', '/api/zones/' + zoneId);
  // Pages tidak punya endpoint DELETE: hapus baris + direktori langsung dari DB tes.
  try {
    const d = new DatabaseSync(DB_PATH);
    const pages = d.prepare("SELECT id, name FROM pages WHERE name LIKE 'dc-%'").all();
    for (const pg of pages) {
      d.prepare('DELETE FROM page_deployments WHERE page_id=?').run(pg.id);
      d.prepare('DELETE FROM page_domains WHERE page_id=?').run(pg.id);
      d.prepare('DELETE FROM pages WHERE id=?').run(pg.id);
      fs.rmSync(path.join(ROOT, 'backend', 'data', 'pages', pg.name), { recursive: true, force: true });
    }
    d.close();
    check('Cleanup: halaman tes terhapus dari DB+disk', true, pages.length + ' page');
  } catch (e) { check('Cleanup: halaman tes terhapus dari DB+disk', false, e.message); }
  try { fs.rmSync(path.join(ROOT, 'backend', 'data', 'd1', d1Id + '.db'), { force: true }); } catch (e) {}
  try {
    for (const f of fs.readdirSync(path.join(ROOT, 'backend', 'data', 'do'))) {
      if (f.includes(Z)) fs.rmSync(path.join(ROOT, 'backend', 'data', 'do', f), { force: true });
    }
  } catch (e) {}
  r = await call('POST', '/api/auth/logout', { token, body: {} });
  check('Logout -> ok', isOk(r), errCode(r));
}

(async () => {
  staticChecks();
  const up = await startBackend();
  check('backend tes start di port ' + PORT, up);
  if (up) {
    try { await liveChecks(); } catch (e) {
      check('live checks selesai tanpa exception tak terduga', false, (e && e.stack || e).toString().slice(0, 500));
      try {
        const tail = fs.readFileSync(BE_LOG, 'utf8').split('\n').slice(-25).join('\n');
        console.log('--- ekor log backend tes (' + BE_LOG + ') ---\n' + tail + '\n--- akhir log ---');
      } catch (e2) { console.log('(log backend tidak bisa dibaca: ' + e2.message + ')'); }
    }
  }
  stopBackend();
  console.log('\n== Ringkasan: ' + pass + ' PASS, ' + fail + ' FAIL, ' + note + ' NOTE ==');
  if (fail) { console.log('GAGAL:'); for (const x of results.filter((x) => x.s === 'FAIL')) console.log(' - ' + x.name + (x.d ? ' — ' + x.d : '')); }
  process.exit(fail ? 1 : 0);
})();
