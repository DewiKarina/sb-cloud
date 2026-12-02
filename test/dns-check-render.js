#!/usr/bin/env node
/* SB Cloud — Regression test untuk render hasil API ala Cloudflare
   (dashboard/app.js). Bug: halaman DNS menampilkan hasil dns-check sebagai
   blok JSON mentah raksasa di <pre> gelap, begitu juga status sertifikat,
   status SMTP, dan beberapa halaman lain. Cloudflare tidak pernah
   menampilkan JSON mentah ke pengguna. Perbaikan: helper dnsCheckHtml() dkk.
   memformat hasil jadi badge + tabel; JSON mentah hanya ada di dalam
   <details> yang tertutup. Test ini memuat app.js ASLI di node:vm dan
   menegaskan: (1) dnsCheckHtml() mengubah payload dns-check backend
   {name,type,status,answer:[{name,type,TTL,data}],authority,resolver}
   menjadi tabel berisi IP jawaban, tanpa blok <pre> JSON yang terlihat;
   (2) renderDNS() di halaman #/dns menampilkan tabel itu, bukan JSON;
   (3) jawaban kosong menampilkan empty state, bukan tabel kosong.
   Tanpa dependensi npm. Jalankan dari root repo: node test/dns-check-render.js
   Keluar 0 bila semua lolos, 1 bila ada yang gagal. */
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const APP_JS = fs.readFileSync(path.join(__dirname, '..', 'dashboard', 'app.js'), 'utf8');

let pass = 0, fail = 0;
function check(name, ok, detail) {
  if (ok) { pass++; console.log('PASS: ' + name + (detail ? ' — ' + detail : '')); }
  else { fail++; console.log('FAIL: ' + name + (detail ? ' — ' + detail : '')); }
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/* Payload persis seperti yang dikembalikan backend (dns.google via
   GET /api/zones/:id/dns-check): lihat backend/src/routes/zones.js. */
const SAMPLE = {
  name: 'sbmedia.my.id', type: 'A', status: 0,
  answer: [
    { name: 'sbmedia.my.id.', type: 1, TTL: 3588, data: '185.199.110.153' },
    { name: 'sbmedia.my.id.', type: 1, TTL: 3588, data: '185.199.109.153' },
  ],
  authority: [],
  resolver: 'dns.google (public resolver — live answer for this domain as the public internet sees it)',
};

/* Hapus semua blok <details>...</details> dari HTML, lalu periksa sisanya:
   tidak boleh ada lagi <pre class="code"> yang terlihat. */
function stripDetails(html) {
  return String(html).replace(/<details[\s\S]*?<\/details>/g, '');
}
function visiblePreCount(html) {
  return (stripDetails(html).match(/<pre class="code">/g) || []).length;
}

function makeEl() {
  return {
    innerHTML: '', textContent: '', value: '', className: '',
    style: {},
    classList: { add() {}, remove() {}, toggle() {} },
    addEventListener() {}, appendChild() {}, remove() {},
    querySelectorAll() { return []; },
    querySelector() { return null; },
    getAttribute() { return null; },
    setAttribute() {},
    onclick: null,
  };
}
const els = {};
function getEl(id) {
  if (!els[id]) els[id] = makeEl();
  return els[id];
}
els.view = makeEl();
els.view.innerHTML = '<div class="loading">Memuat…</div>';
els.pageTitle = makeEl();
els.zoneSelect = makeEl();
els.healthBadge = makeEl();
els.healthBadge.textContent = 'API: memeriksa…';
els.userBox = makeEl();
els.logoutBtn = makeEl();
els.toastRoot = makeEl();
els.modalRoot = makeEl();
els.sidebar = makeEl();

const store = new Map([['sbcloud_token', 'test-token'], ['sbcloud_zone', 'z1']]);
const localStorageStub = {
  getItem(k) { const v = store.get(k); return v === undefined ? null : v; },
  setItem(k, v) { store.set(k, String(v)); },
  removeItem(k) { store.delete(k); },
};

async function fetchStub(url) {
  let payload;
  if (url === '/api/auth/me') {
    payload = { ok: true, data: { user: { email: 'dewi@example.com', name: 'Dewi' } } };
  } else if (url === '/api/zones') {
    payload = { ok: true, data: { zones: [{ id: 'z1', domain: 'sbmedia.my.id', origin_host: '192.0.2.10', origin_port: 80, ssl_mode: 'Full', plan_id: 'free', status: 'aktif' }] } };
  } else if (url === '/api/zones/z1/dns') {
    payload = { ok: true, data: { records: [] } };
  } else if (url === '/api/zones/z1/dns-check') {
    payload = { ok: true, data: SAMPLE };
  } else if (url === '/api/health') {
    payload = { ok: true, data: { ok: true, service: 'sb-cloud', version: '0.1.0' } };
  } else {
    payload = { ok: true, data: {} };
  }
  return { status: 200, json: async () => payload };
}

const sandbox = {
  console,
  setTimeout, clearTimeout,
  AbortController,
  fetch: fetchStub,
  localStorage: localStorageStub,
  location: { hash: '#/dns' },
  window: { addEventListener() {} },
  document: {
    getElementById: (id) => getEl(id),
    querySelectorAll: () => [],
    querySelector: () => null,
    createElement: () => makeEl(),
  },
};
vm.createContext(sandbox);

async function main() {
  vm.runInContext(APP_JS, sandbox, { filename: 'dashboard/app.js' });
  await sleep(500); // beri waktu init() + renderDNS() selesai

  // --- 1. dnsCheckHtml() langsung ---
  const html = sandbox.dnsCheckHtml(SAMPLE);
  check('dnsCheckHtml menampilkan IP jawaban dalam tabel',
    html.includes('185.199.110.153') && html.includes('<table>') && html.includes('185.199.109.153'),
    'memuat kedua IP answer');
  check('dnsCheckHtml memetakan kode tipe 1 ke "A"',
    html.includes('>A</span>'));
  check('dnsCheckHtml menampilkan badge status OK',
    html.includes('>OK</span>'));
  check('dnsCheckHtml menampilkan resolver',
    html.includes('dns.google'));
  check('dnsCheckHtml TIDAK menampilkan blok <pre> JSON yang terlihat',
    visiblePreCount(html) === 0, 'visible <pre> count=' + visiblePreCount(html));
  check('dnsCheckHtml menyimpan JSON mentah di <details> tertutup',
    html.includes('<details') && html.includes('Detail teknis'));

  const emptyHtml = sandbox.dnsCheckHtml({ name: 'example.com', type: 'A', status: 0, answer: [], authority: [], resolver: 'dns.google' });
  check('dnsCheckHtml jawaban kosong menampilkan empty state',
    emptyHtml.includes('Tidak ada jawaban'));
  check('dnsCheckHtml jawaban kosong tetap tanpa <pre> terlihat',
    visiblePreCount(emptyHtml) === 0);

  // --- 2. renderDNS() di halaman #/dns ---
  const viewHtml = els.view.innerHTML;
  check('renderDNS menampilkan tabel hasil cek DNS (bukan JSON mentah)',
    viewHtml.includes('185.199.110.153') && viewHtml.includes('<table>'),
    'view memuat IP + tabel');
  check('renderDNS TIDAK menampilkan blok <pre> JSON yang terlihat',
    visiblePreCount(viewHtml) === 0, 'visible <pre> count=' + visiblePreCount(viewHtml));
  check('renderDNS mempersingkat paragraf info zona (teks EPERM hanya di dalam <details>)',
    stripDetails(viewHtml).indexOf('send EPERM') === -1 && viewHtml.indexOf('send EPERM') !== -1,
    'teks EPERM ada di halaman tapi hanya di dalam <details>');

  // --- 3. Helper halaman lain (bonus) ---
  const certHtml = sandbox.sslCertHtml({ zone: 'example.com', status: 'active', issuer: "Let's Encrypt", expiry: '2027-01-01T00:00:00.000Z', auto_renew: true, source: 'acme' });
  check('sslCertHtml menampilkan badge Aktif + issuer tanpa <pre> terlihat',
    certHtml.includes('Aktif') && certHtml.includes("Let&#39;s Encrypt") && visiblePreCount(certHtml) === 0);
  const emailHtml = sandbox.emailStatusHtml({ configured: false, host: null, port: null, secure: false, user: null, from: null, dkim_configured: false, inbound_smtp: 'off (set EMAIL_INBOUND_PORT to enable inbound mail forwarding)' });
  check('emailStatusHtml menampilkan status belum terkonfigurasi tanpa <pre> terlihat',
    emailHtml.includes('Belum terkonfigurasi') && visiblePreCount(emailHtml) === 0);

  console.log('\n' + pass + ' lolos, ' + fail + ' gagal.');
  process.exit(fail ? 1 : 0);
}
main().catch((e) => { console.log('FAIL: test crash — ' + (e && e.stack || e)); process.exit(1); });
