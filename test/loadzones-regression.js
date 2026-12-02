#!/usr/bin/env node
/* SB Cloud — Regression test untuk bug loadZones() (dashboard/app.js).
   Bug: GET /api/zones mengembalikan {ok:true, data:{zones:[...]}} (kontrak
   SPEC.md), tapi loadZones() lama memperlakukannya sebagai array mentah:
   zonesCache.map di luar try/catch melempar TypeError, init() mati sebelum
   checkHealth()/render(), halaman mentok di "Memuat…" + "API: memeriksa…"
   + dropdown zona kosong. Perbaikan: loadZones() membuka {zones} via
   asList() dan tidak pernah throw; init() selalu menjalankan render().
   Test ini memuat app.js ASLI di node:vm dengan stub DOM/fetch, mensimulasikan
   boot dalam keadaan login, dan menegaskan halaman tidak lagi mentok.
   Tanpa dependensi npm. Jalankan dari root repo: node test/loadzones-regression.js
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

// Bila app.js yang diuji masih mengandung bug lama, init() yang tanpa
// try/catch melempar sebagai unhandled rejection — tangkap jadi laporan FAIL.
let bootCrashed = null;
process.on('unhandledRejection', (e) => { if (!bootCrashed) bootCrashed = e; });

/* ---------- Stub DOM minimal ---------- */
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
// Isi awal seperti dashboard/index.html (teks statis sebelum render jalan).
els.view = makeEl();
els.view.innerHTML = '<div class="loading">Memuat…</div>';
els.pageTitle = makeEl();
els.pageTitle.textContent = 'Overview';
els.zoneSelect = makeEl();
els.zoneSelect.innerHTML = '<option value="">— pilih zona —</option>';
els.healthBadge = makeEl();
els.healthBadge.textContent = 'API: memeriksa…';
els.userBox = makeEl();
els.logoutBtn = makeEl();
els.toastRoot = makeEl();
els.modalRoot = makeEl();
els.sidebar = makeEl();

const store = new Map([['sbcloud_token', 'test-token']]);
const localStorageStub = {
  getItem(k) { const v = store.get(k); return v === undefined ? null : v; },
  setItem(k, v) { store.set(k, String(v)); },
  removeItem(k) { store.delete(k); },
};

/* ---------- Stub fetch: bentuk backend ASLI ---------- */
let zonesMode = 'one'; // 'one' | 'empty' | 'raw'
const calls = [];
async function fetchStub(url, opts) {
  calls.push(url);
  let payload;
  if (url === '/api/auth/me') {
    payload = { ok: true, data: { user: { email: 'dewi@example.com', name: 'Dewi' } } };
  } else if (url === '/api/zones') {
    if (zonesMode === 'one') {
      payload = { ok: true, data: { zones: [{ id: 'z1', domain: 'example.com', origin_host: '192.0.2.10', origin_port: 80, ssl_mode: 'Full', plan_id: 'free', status: 'aktif' }] } };
    } else if (zonesMode === 'empty') {
      payload = { ok: true, data: { zones: [] } };
    } else { // 'raw': bentuk lama yang defensif — tetap harus jalan
      payload = { ok: true, data: [{ id: 'z1', domain: 'example.com', origin_host: '192.0.2.10', origin_port: 80, ssl_mode: 'Full', plan_id: 'free', status: 'aktif' }] };
    }
  } else if (url === '/api/health') {
    payload = { ok: true, data: { ok: true, service: 'sb-cloud', version: '0.1.0' } };
  } else if (url === '/api/zones/z1/analytics?range=24h') {
    payload = { ok: true, data: { analytics: { requests: 5, total_requests: 5, bandwidth: { total_bytes: 1024 }, threats_blocked: 0, cache_hit_ratio: 0.5 } } };
  } else if (url === '/api/zones/z1/logs?per_page=100&page=1') {
    payload = { ok: true, data: { logs: [] } };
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
  location: { hash: '#/' },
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
  await sleep(500); // beri waktu init() + renderOverview() selesai

  if (bootCrashed) {
    check('boot tidak crash (init selesai tanpa throw)', false,
      'unhandled rejection: ' + (bootCrashed && bootCrashed.message));
    console.log('\n' + pass + ' lolos, ' + fail + ' gagal.');
    process.exit(1);
  }

  const zoneHtml = els.zoneSelect.innerHTML;
  const badge = els.healthBadge.textContent;
  const viewHtml = els.view.innerHTML;

  check('boot memanggil GET /api/zones', calls.includes('/api/zones'));
  check('dropdown zona berisi example.com (dari {zones:[...]})',
    zoneHtml.includes('example.com') && zoneHtml.includes('z1'), 'innerHTML=' + JSON.stringify(zoneHtml));
  check('badge kesehatan menjadi "API: OK"',
    typeof badge === 'string' && badge.indexOf('API: OK') === 0, 'badge=' + JSON.stringify(badge));
  check('#view tidak lagi mentok di "Memuat…"',
    viewHtml.indexOf('Memuat') === -1 && viewHtml.indexOf('Zona Anda') !== -1,
    'view memuat ' + (viewHtml.indexOf('Zona Anda') !== -1 ? '"Zona Anda"' : 'bukan overview'));

  // loadZones() dengan daftar kosong: harus [] tanpa throw, dropdown kembali ke placeholder.
  zonesMode = 'empty';
  let emptyRes = null, emptyErr = null;
  try { emptyRes = await sandbox.loadZones(); } catch (e) { emptyErr = e; }
  check('loadZones() dengan {zones:[]} mengembalikan [] tanpa throw',
    emptyErr === null && Array.isArray(emptyRes) && emptyRes.length === 0,
    emptyErr ? 'throw: ' + emptyErr.message : 'returned ' + JSON.stringify(emptyRes));
  check('dropdown kembali ke placeholder saat zona kosong',
    els.zoneSelect.innerHTML.indexOf('example.com') === -1 &&
    els.zoneSelect.innerHTML.indexOf('pilih zona') !== -1,
    'innerHTML=' + JSON.stringify(els.zoneSelect.innerHTML));

  // Bentuk array mentah (defensif): tetap harus jalan.
  zonesMode = 'raw';
  let rawRes = null, rawErr = null;
  try { rawRes = await sandbox.loadZones(); } catch (e) { rawErr = e; }
  check('loadZones() dengan array mentah tetap mengembalikan array',
    rawErr === null && Array.isArray(rawRes) && rawRes.length === 1 &&
    els.zoneSelect.innerHTML.includes('example.com'),
    rawErr ? 'throw: ' + rawErr.message : 'returned ' + JSON.stringify(rawRes));

  console.log('\n' + pass + ' lolos, ' + fail + ' gagal.');
  process.exit(fail ? 1 : 0);
}
main().catch((e) => { console.log('FAIL: test crash — ' + (e && e.stack || e)); process.exit(1); });
