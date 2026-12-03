#!/usr/bin/env node
/* SB Cloud — tunnel origin harness (bisa diulang).
   Tanpa dependensi npm, Node >= 22 (fetch + WebSocket + node:sqlite bawaan).
   Menjalankan backend di port tes dengan DB sementara + control palsu di
   127.0.0.1:19100, lalu membuktikan relay + agen saling cocok tanpa PaaS
   asli: buat tunnel via API -> buat zona tunnel -> curl lewat host dan /p/
   -> verifikasi 200/502/504, rotate, delete, batas in-flight, dan bahwa
   token tidak pernah masuk log.
   Jalankan dari root repo:  node test/tunnel.js
   Opsi: TUNNEL_AGENT_PATH=<path ke platform/tunnel-agent/agent.js> untuk
   juga menguji agen asli (bukan hanya klien agen bawaan harness ini).
   TUNNEL_COUNTS=<file> untuk menulis "PASS FAIL" (dipakai test/e2e.sh).
   Keluar 0 bila semua lolos, 1 bila ada yang gagal.
*/
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const PORT = parseInt(process.env.TUNNEL_PORT || '3102', 10);
const BASE = 'http://127.0.0.1:' + PORT;
const CONTROL_PORT = parseInt(process.env.TUNNEL_CONTROL_PORT || '19100', 10);
const DB_DIR = '/tmp/sbcloud-tunnel-' + process.pid;
const DB_PATH = path.join(DB_DIR, 'sbcloud.db');
const LOG_PATH = path.join(DB_DIR, 'backend.log');
const TUNNEL_ID = 'paas';
const ZONE_DOMAIN = 'paas.tunnel.test';
const ZONE_SLUG = 'paas-tunnel-test';

let pass = 0, fail = 0;
function check(name, ok, detail) {
  if (ok) { pass++; console.log('PASS: ' + name + (detail ? ' — ' + detail : '')); }
  else { fail++; console.log('FAIL: ' + name + (detail ? ' — ' + detail : '')); }
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function call(method, p, opts) {
  opts = opts || {};
  const headers = {};
  if (opts.token) headers.Authorization = 'Bearer ' + opts.token;
  if (opts.host) headers.Host = opts.host;
  let body;
  if (opts.body !== undefined) { headers['Content-Type'] = 'application/json'; body = JSON.stringify(opts.body); }
  else if (opts.rawBody !== undefined) { headers['Content-Type'] = opts.rawContentType || 'application/octet-stream'; body = opts.rawBody; }
  const res = await fetch(BASE + p, { method, headers, body, signal: AbortSignal.timeout(opts.timeout || 15000) });
  const text = await res.text();
  let json = null; try { json = JSON.parse(text); } catch (e) { /* bukan JSON */ }
  return { status: res.status, json, text, headers: res.headers };
}
const isOk = (r) => r.json && r.json.ok === true;
const errCode = (r) => (r.json && r.json.error && r.json.error.code) || ('HTTP ' + r.status);
// Raw HTTP (bukan fetch): fetch melarang header Host, jadi pemeriksaan
// lewat Host zona harus memakai http.request langsung.
function callRaw(method, p, opts) {
  opts = opts || {};
  return new Promise((resolve) => {
    const req = http.request({ host: '127.0.0.1', port: PORT, path: p, method, headers: opts.headers || {} }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null; try { json = JSON.parse(text); } catch (e) { /* bukan JSON */ }
        resolve({ status: res.statusCode, json, text, headers: res.headers });
      });
    });
    req.on('error', (e) => resolve({ status: 0, json: null, text: 'error: ' + e.message, headers: {} }));
    req.setTimeout(opts.timeout || 15000, () => { try { req.destroy(); } catch {} resolve({ status: 0, json: null, text: 'timeout', headers: {} }); });
    if (opts.body) req.write(opts.body);
    req.end();
  });
}

/* ---------- Control palsu (pengganti PaaS control di 127.0.0.1) ---------- */
const BINARY_BODY = Buffer.alloc(256 * 1024);
for (let i = 0; i < BINARY_BODY.length; i++) BINARY_BODY[i] = i % 251;
function startControl() {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const body = Buffer.concat(chunks);
        if (req.url === '/login' || req.url.startsWith('/login?')) {
          res.writeHead(200, { 'Content-Type': 'text/html' });
          return res.end('<h1>PaaS login</h1>');
        }
        if (req.url === '/health' || req.url.startsWith('/health?')) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          return res.end(JSON.stringify({ ok: true, service: 'sb-paas' }));
        }
        if (req.url === '/binary') {
          res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': BINARY_BODY.length });
          return res.end(BINARY_BODY);
        }
        if (req.url === '/setcookie') {
          res.writeHead(200, {
            'Content-Type': 'text/plain',
            'Set-Cookie': ['session=abc; Path=/; HttpOnly', 'theme=dark; Path=/'],
          });
          return res.end('cookies set');
        }
        if (req.url === '/slow' || req.url.startsWith('/slow?')) {
          setTimeout(() => { try { res.writeHead(200, { 'Content-Type': 'text/plain' }); res.end('slow ok'); } catch {} }, 20000);
          return;
        }
        // /echo: gema method/path/header/body (body sebagai base64 supaya
        // biner bisa dibandingkan lewat JSON).
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({
          method: req.method, path: req.url, host: req.headers.host || null,
          xTest: req.headers['x-test'] || null,
          bodyBase64: body.toString('base64'), bodyLen: body.length,
        }));
      });
    });
    server.listen(CONTROL_PORT, '127.0.0.1', () => resolve(server));
  });
}

/* ---------- Klien agen bawaan harness (bicara protokol tunnel) ---------- */
// Klien ini BUKAN agent.js — ia mengimplementasikan sisi agen dari
// protokol yang sama, supaya relay diuji tanpa bergantung pada repo lain.
// Agen asli diuji terpisah oleh platform/tunnel-agent/test-agent.js dan,
// bila TUNNEL_AGENT_PATH diset, juga di akhir harness ini.
class TestAgent {
  constructor(url, id, token, opts) {
    this.url = url; this.id = id; this.token = token;
    this.stallPaths = (opts && opts.stallPaths) || []; // path yang tidak pernah dijawab (uji timeout relay)
    this.ws = null; this.authed = false; this.awaitingBody = null;
    this.connectedAt = 0;
  }
  connect() {
    return new Promise((resolve, reject) => {
      const ws = new WebSocket(this.url);
      this.ws = ws;
      ws.binaryType = 'arraybuffer';
      const timer = setTimeout(() => { try { ws.close(); } catch {} reject(new Error('connect/auth timeout')); }, 10000);
      ws.onopen = () => { ws.send(JSON.stringify({ type: 'auth', id: this.id, token: this.token })); };
      ws.onmessage = (ev) => {
        const data = ev.data;
        if (typeof data === 'string') {
          let msg = null;
          try { msg = JSON.parse(data); } catch { return; }
          if (!this.authed) {
            if (msg.type === 'auth-ok') { this.authed = true; this.connectedAt = Date.now(); clearTimeout(timer); resolve(); }
            else if (msg.type === 'auth-error') { clearTimeout(timer); reject(new Error('auth-error: ' + (msg.error || 'unknown'))); }
            return;
          }
          if (msg.type !== 'request' || typeof msg.id !== 'string') return;
          if (this.awaitingBody) { try { ws.close(); } catch {} return; }
          if (msg.bodyLen > 0) { this.awaitingBody = msg; return; }
          this.handleRequest(ws, msg, null);
          return;
        }
        const buf = Buffer.from(data);
        if (!this.awaitingBody) { try { ws.close(); } catch {} return; }
        const header = this.awaitingBody;
        this.awaitingBody = null;
        this.handleRequest(ws, header, buf);
      };
      ws.onerror = () => { /* close follows */ };
      ws.onclose = () => {
        clearTimeout(timer);
        this.authed = false;
        if (!this.connectedAt) reject(new Error('closed before auth'));
      };
    });
  }
  handleRequest(ws, header, bodyBuf) {
    if (this.stallPaths.some((p) => header.path === p || header.path.startsWith(p + '?'))) return; // diam: relay harus 504 sendiri
    const headers = {};
    for (const pair of header.headers || []) {
      if (!Array.isArray(pair) || pair.length !== 2) continue;
      const name = String(pair[0]).toLowerCase();
      const value = String(pair[1]);
      if (['connection', 'keep-alive', 'transfer-encoding', 'upgrade'].includes(name)) continue;
      if (headers[name] === undefined) headers[name] = value;
      else if (Array.isArray(headers[name])) headers[name].push(value);
      else headers[name] = [headers[name], value];
    }
    const req = http.request({
      host: '127.0.0.1', port: CONTROL_PORT, path: header.path, method: header.method, headers,
      timeout: 14000,
    }, (res) => {
      const chunks = [];
      let total = 0;
      res.on('data', (c) => { total += c.length; if (total <= 20 * 1024 * 1024) chunks.push(c); });
      res.on('end', () => {
        const body = Buffer.concat(chunks);
        const pairs = [];
        for (const [k, v] of Object.entries(res.headers)) {
          if (['connection', 'keep-alive', 'transfer-encoding', 'content-length'].includes(k)) continue;
          if (Array.isArray(v)) for (const item of v) pairs.push([k, String(item)]);
          else pairs.push([k, String(v)]);
        }
        this.sendResponse(ws, header.id, { status: res.statusCode, headers: pairs, body });
      });
      res.on('error', () => this.sendResponse(ws, header.id, { status: 502, headers: [['content-type', 'application/json']], body: Buffer.from('{"ok":false}') }));
    });
    req.on('timeout', () => { try { req.destroy(); } catch {} this.sendResponse(ws, header.id, { status: 504, headers: [['content-type', 'application/json']], body: Buffer.from('{"ok":false}') }); });
    req.on('error', () => this.sendResponse(ws, header.id, { status: 502, headers: [['content-type', 'application/json']], body: Buffer.from('{"ok":false}') }));
    if (bodyBuf && bodyBuf.length) req.write(bodyBuf);
    req.end();
  }
  sendResponse(ws, id, result) {
    if (ws.readyState !== WebSocket.OPEN) return;
    ws.send(JSON.stringify({ type: 'response', id, status: result.status, headers: result.headers, bodyLen: result.body ? result.body.length : 0 }));
    if (result.body && result.body.length) ws.send(result.body);
  }
  close() { try { this.ws && this.ws.close(); } catch {} }
}

let backend = null;
let control = null;
async function main() {
  fs.mkdirSync(DB_DIR, { recursive: true });
  const logStream = fs.createWriteStream(LOG_PATH);
  control = await startControl();
  console.log('== Tunnel harness: backend port ' + PORT + ', control palsu :' + CONTROL_PORT + ' ==');

  // Lingkungan bersih: jangan warisi SMTP/EMAIL/LOGIN dari e2e.sh.
  const cleanEnv = { ...process.env };
  for (const k of Object.keys(cleanEnv)) if (/^(SMTP_|EMAIL_INBOUND_PORT|LOGIN_)/.test(k)) delete cleanEnv[k];
  backend = spawn('node', ['./backend/src/index.js'], {
    cwd: ROOT,
    env: { ...cleanEnv, PORT: String(PORT), DB_PATH, JWT_SECRET: 'tunnel-test-secret-min-32-chars-0123456789', ADMIN_EMAIL: 'admin@tunnel.test', ADMIN_PASSWORD: 'AdminPass123!' },
  });
  backend.stdout.pipe(logStream);
  backend.stderr.pipe(logStream);
  let up = false;
  for (let i = 0; i < 40; i++) {
    try { const r = await fetch(BASE + '/health', { signal: AbortSignal.timeout(2000) }); if (r.ok) { up = true; break; } } catch {}
    await sleep(250);
  }
  check('backend tes start di port ' + PORT, up);
  if (!up) { await cleanup(1); return; }

  const adminLogin = await call('POST', '/api/auth/login', { body: { email: 'admin@tunnel.test', password: 'AdminPass123!' } });
  check('login admin seed', isOk(adminLogin));
  const ADMIN = adminLogin.json && adminLogin.json.data && adminLogin.json.data.token;
  const signup = await call('POST', '/api/auth/signup', { body: { email: 'user@tunnel.test', password: 'UserPass123!' } });
  const USER = signup.json && signup.json.data && signup.json.data.token;
  check('signup user biasa', isOk(signup));

  const AUTH = { token: ADMIN };
  const USER_AUTH = { token: USER };

  /* ---------- REST /api/tunnels ---------- */
  const noAuth = await call('POST', '/api/tunnels', { body: { id: TUNNEL_ID } });
  check('POST /api/tunnels tanpa JWT -> 401', noAuth.status === 401);
  const notAdmin = await call('POST', '/api/tunnels', { token: USER, body: { id: TUNNEL_ID } });
  check('POST /api/tunnels user biasa -> 403 admin_only', notAdmin.status === 403 && errCode(notAdmin) === 'admin_only');
  const badId = await call('POST', '/api/tunnels', { ...AUTH, body: { id: 'bad id!' } });
  check('POST /api/tunnels id tidak valid -> 400', badId.status === 400 && errCode(badId) === 'invalid_tunnel');
  const created = await call('POST', '/api/tunnels', { ...AUTH, body: { id: TUNNEL_ID } });
  const TOKEN1 = created.json && created.json.data && created.json.data.token;
  check('POST /api/tunnels -> 201 + token 64-hex', created.status === 201 && typeof TOKEN1 === 'string' && /^[0-9a-f]{64}$/.test(TOKEN1));
  const dup = await call('POST', '/api/tunnels', { ...AUTH, body: { id: TUNNEL_ID } });
  check('POST /api/tunnels id sama -> 409 tunnel_exists', dup.status === 409 && errCode(dup) === 'tunnel_exists');
  const listed = await call('GET', '/api/tunnels', AUTH);
  check('GET /api/tunnels memuat paas, connected false', isOk(listed) && Array.isArray(listed.json.data.tunnels) && listed.json.data.tunnels.some((t) => t.id === TUNNEL_ID && t.connected === false));
  const one = await call('GET', '/api/tunnels/' + TUNNEL_ID, AUTH);
  check('GET /api/tunnels/paas -> connected false', isOk(one) && one.json.data.tunnel.connected === false);
  const ghost = await call('GET', '/api/tunnels/nope', AUTH);
  check('GET /api/tunnels/nope -> 404', ghost.status === 404 && errCode(ghost) === 'tunnel_not_found');

  /* ---------- Zona tunnel: validasi ---------- */
  const zoneTunnel = await call('POST', '/api/zones', { ...AUTH, body: { domain: ZONE_DOMAIN, origin_host: TUNNEL_ID, origin_protocol: 'tunnel', ssl_mode: 'Full' } });
  const ZID = zoneTunnel.json && zoneTunnel.json.data && zoneTunnel.json.data.zone && zoneTunnel.json.data.zone.id;
  check('POST /api/zones tunnel -> 201, origin_port 0', zoneTunnel.status === 201 && zoneTunnel.json.data.zone.origin_port === 0 && zoneTunnel.json.data.zone.origin_protocol === 'tunnel');
  const zoneForced = await call('POST', '/api/zones', { ...AUTH, body: { domain: 'forced.tunnel.test', origin_host: TUNNEL_ID, origin_protocol: 'tunnel', origin_port: 8080, ssl_mode: 'Full' } });
  check('POST zona tunnel origin_port 8080 -> dipaksa 0', zoneForced.status === 201 && zoneForced.json.data.zone.origin_port === 0);
  const zoneBadPort = await call('POST', '/api/zones', { ...AUTH, body: { domain: 'bad.tunnel.test', origin_host: '127.0.0.1', origin_protocol: 'http', origin_port: 0, ssl_mode: 'Flexible' } });
  check('POST zona http origin_port 0 -> 400 (jebakan parseInt(0)||80)', zoneBadPort.status === 400);
  const zoneBadProto = await call('POST', '/api/zones', { ...AUTH, body: { domain: 'bad2.tunnel.test', origin_host: '127.0.0.1', origin_protocol: 'bogus', origin_port: 80 } });
  check('POST zona origin_protocol bogus -> 400', zoneBadProto.status === 400 && errCode(zoneBadProto) === 'invalid_origin_protocol');
  const zoneHttp = await call('POST', '/api/zones', { ...AUTH, body: { domain: 'plain.tunnel.test', origin_host: '127.0.0.1', origin_protocol: 'http', origin_port: 18080, ssl_mode: 'Flexible' } });
  const HID = zoneHttp.json && zoneHttp.json.data && zoneHttp.json.data.zone && zoneHttp.json.data.zone.id;
  check('POST zona http biasa tetap jalan', zoneHttp.status === 201 && zoneHttp.json.data.zone.origin_port === 18080);
  const putBadProto = await call('PUT', '/api/zones/' + HID, { ...AUTH, body: { origin_protocol: 'bogus' } });
  check('PUT zona origin_protocol bogus -> 400', putBadProto.status === 400 && errCode(putBadProto) === 'invalid_origin_protocol');
  const putToTunnel = await call('PUT', '/api/zones/' + HID, { ...AUTH, body: { origin_protocol: 'tunnel', origin_host: TUNNEL_ID } });
  check('PUT zona http -> tunnel memaksa origin_port 0', isOk(putToTunnel) && putToTunnel.json.data.zone.origin_port === 0 && putToTunnel.json.data.zone.origin_protocol === 'tunnel');
  const putBack = await call('PUT', '/api/zones/' + HID, { ...AUTH, body: { origin_protocol: 'http', origin_host: '127.0.0.1' } });
  check('PUT zona tunnel -> http mengembalikan origin_port 80', isOk(putBack) && putBack.json.data.zone.origin_port === 80);

  /* ---------- Belum ada agen: 502 + test-origin ---------- */
  const originDown = await call('POST', '/api/zones/' + ZID + '/test-origin', AUTH);
  check('test-origin zona tunnel tanpa agen -> reachable false + tunnel_unavailable', isOk(originDown) && originDown.json.data.reachable === false && originDown.json.data.code === 'tunnel_unavailable');
  const p502 = await call('GET', '/p/' + ZONE_SLUG + '/login', {});
  check('GET /p/<zona>/login tanpa agen -> 502', p502.status === 502);
  const host502 = await callRaw('GET', '/login', { headers: { Host: ZONE_DOMAIN } });
  check('GET /login via Host zona tanpa agen -> 502', host502.status === 502);

  /* ---------- Agen: auth salah, lalu auth benar ---------- */
  const badAgent = new TestAgent('ws://127.0.0.1:' + PORT + '/ws/' + TUNNEL_ID + '-tunnel', TUNNEL_ID, '0'.repeat(64));
  let badFailed = false;
  try { await badAgent.connect(); } catch (e) { badFailed = /auth-error: invalid_token/.test(e.message); }
  check('agen token salah -> auth-error invalid_token + koneksi ditutup', badFailed);
  badAgent.close();

  const agent = new TestAgent('ws://127.0.0.1:' + PORT + '/ws/' + TUNNEL_ID + '-tunnel', TUNNEL_ID, TOKEN1, { stallPaths: ['/slow'] });
  let agentOk = false;
  try { await agent.connect(); agentOk = true; } catch (e) { console.log('  agent connect error: ' + e.message); }
  check('agen token benar -> auth-ok', agentOk);
  const connected = await call('GET', '/api/tunnels/' + TUNNEL_ID, AUTH);
  check('GET /api/tunnels/paas sesudah agen tersambung -> connected true', isOk(connected) && connected.json.data.tunnel.connected === true);

  /* ---------- Lewat tunnel: host + /p/, body biner, cookie ---------- */
  const viaP = await call('GET', '/p/' + ZONE_SLUG + '/login', {});
  check('GET /p/<zona>/login lewat tunnel -> 200 + halaman login', viaP.status === 200 && viaP.text.includes('PaaS login'));
  const viaHost = await callRaw('GET', '/login', { headers: { Host: ZONE_DOMAIN } });
  check('GET /login via Host zona lewat tunnel -> 200', viaHost.status === 200 && viaHost.text.includes('PaaS login'));
  const viaHealth = await callRaw('GET', '/health', { headers: { Host: ZONE_DOMAIN } });
  check('GET /health via Host zona -> JSON sb-paas', viaHealth.status === 200 && viaHealth.json && viaHealth.json.service === 'sb-paas');
  const echoBody = Buffer.from([0x00, 0x01, 0x02, 0xfe, 0xff, 0x89, 0x50, 0x4e, 0x47]);
  let echoOk = false;
  try {
    const res = await fetch(BASE + '/p/' + ZONE_SLUG + '/echo?x=1', {
      method: 'POST', headers: { 'Content-Type': 'application/octet-stream', 'X-Test': 'tunnel-hdr' },
      body: echoBody, signal: AbortSignal.timeout(15000),
    });
    const j = await res.json();
    echoOk = res.status === 200 && j.method === 'POST' && j.path === '/echo?x=1' && j.host === ZONE_DOMAIN && j.xTest === 'tunnel-hdr' && j.bodyBase64 === echoBody.toString('base64');
  } catch (e) { console.log('  echo error: ' + e.message); }
  check('POST /echo body biner + header kustom lewat tunnel -> gema sama persis', echoOk);
  let binOk = false;
  try {
    const res = await fetch(BASE + '/p/' + ZONE_SLUG + '/binary', { signal: AbortSignal.timeout(15000) });
    const buf = Buffer.from(await res.arrayBuffer());
    binOk = res.status === 200 && buf.equals(BINARY_BODY);
  } catch (e) { console.log('  binary error: ' + e.message); }
  check('GET /binary 256 KB lewat tunnel -> byte sama persis', binOk);
  let cookieOk = false;
  try {
    const res = await fetch(BASE + '/p/' + ZONE_SLUG + '/setcookie', { signal: AbortSignal.timeout(15000) });
    const cookies = res.headers.getSetCookie ? res.headers.getSetCookie() : [];
    cookieOk = res.status === 200 && cookies.length === 2 && cookies.some((c) => c.startsWith('session=abc')) && cookies.some((c) => c.startsWith('theme=dark'));
  } catch (e) { console.log('  cookie error: ' + e.message); }
  check('GET /setcookie lewat tunnel -> dua Set-Cookie dipertahankan', cookieOk);
  const originUp = await call('POST', '/api/zones/' + ZID + '/test-origin', AUTH);
  check('test-origin zona tunnel agen tersambung -> reachable true, status 200', isOk(originUp) && originUp.json.data.reachable === true && originUp.json.data.status === 200);

  /* ---------- 504: agen tersambung tapi control diam ---------- */
  const t0 = Date.now();
  const slow = await call('GET', '/p/' + ZONE_SLUG + '/slow', { timeout: 20000 });
  const slowMs = Date.now() - t0;
  check('GET /slow (control diam 20 dtk) -> 504 setelah ~15 dtk', slow.status === 504 && slowMs >= 14000 && slowMs < 20000, slowMs + 'ms');

  /* ---------- Agen kedua mengambil alih (replaced) ---------- */
  const agent2 = new TestAgent('ws://127.0.0.1:' + PORT + '/ws/' + TUNNEL_ID + '-tunnel', TUNNEL_ID, TOKEN1, { stallPaths: ['/slow'] });
  let agent2Ok = false;
  try { await agent2.connect(); agent2Ok = true; } catch (e) { console.log('  agent2 connect error: ' + e.message); }
  await sleep(500);
  const still2 = await call('GET', '/p/' + ZONE_SLUG + '/login', {});
  check('agen kedua id sama -> tersambung + request tetap 200', agent2Ok && still2.status === 200);
  agent.close(); // agen pertama sudah diganti; menutupnya tidak boleh mematikan tunnel
  await sleep(300);
  const afterClose1 = await call('GET', '/api/tunnels/' + TUNNEL_ID, AUTH);
  check('menutup agen lama sesudah replaced -> tunnel tetap connected', isOk(afterClose1) && afterClose1.json.data.tunnel.connected === true);

  /* ---------- Batas in-flight: 101 x /slow -> minimal 1x 503 ---------- */
  // http.request mentah (bukan fetch) supaya 101 koneksi paralel tidak
  // dibatasi connection pool klien. Request dikirim 1x/120ms: cukup rapat
  // supaya 101-nya masih in-flight bersamaan (agen mendiamkan /slow,
  // relay baru menyerah setelah 15 dtk), tapi cukup renggang supaya
  // deteksi burst DDoS (100 req/10 dtk/IP) tidak ikut terpicu — kalau
  // DDoS yang menjawab duluan, 503 tunnel tidak akan pernah terlihat.
  const capPromises = [];
  for (let i = 0; i < 101; i++) {
    capPromises.push(new Promise((resolve) => {
      const req = http.request({ host: '127.0.0.1', port: PORT, path: '/p/' + ZONE_SLUG + '/slow', method: 'GET' }, (res) => {
        res.resume();
        res.on('end', () => resolve(res.statusCode));
      });
      req.on('error', () => resolve('aborted'));
      // Sengaja TIDAK memutus klien lebih cepat: 100 request pertama harus
      // tetap terhubung sampai relay menyerah (15 dtk) supaya slot
      // in-flight mereka benar-benar terisi; memutus klien lebih awal
      // akan membuat server menulis 504 ke socket yang sudah mati.
      req.setTimeout(30000, () => { try { req.destroy(); } catch {} resolve('aborted'); });
      req.end();
    }));
    await sleep(120);
  }
  const capResults = await Promise.allSettled(capPromises);
  const n503 = capResults.filter((r) => r.status === 'fulfilled' && r.value === 503).length;
  check('101 request /slow paralel -> minimal 1x 503 tunnel_overloaded', n503 >= 1, n503 + 'x 503');
  await sleep(300);

  /* ---------- Rotate: token lama mati, koneksi hidup diputus ---------- */
  const rotated = await call('POST', '/api/tunnels/' + TUNNEL_ID + '/rotate', AUTH);
  const TOKEN2 = rotated.json && rotated.json.data && rotated.json.data.token;
  check('POST /api/tunnels/paas/rotate -> 200 + token baru 64-hex', isOk(rotated) && typeof TOKEN2 === 'string' && /^[0-9a-f]{64}$/.test(TOKEN2) && TOKEN2 !== TOKEN1);
  await sleep(500);
  const afterRotate = await call('GET', '/api/tunnels/' + TUNNEL_ID, AUTH);
  check('sesudah rotate -> connected false (koneksi lama diputus)', isOk(afterRotate) && afterRotate.json.data.tunnel.connected === false);
  const oldAgent = new TestAgent('ws://127.0.0.1:' + PORT + '/ws/' + TUNNEL_ID + '-tunnel', TUNNEL_ID, TOKEN1);
  let oldFailed = false;
  try { await oldAgent.connect(); } catch (e) { oldFailed = /auth-error: invalid_token/.test(e.message); }
  check('agen token lama sesudah rotate -> auth-error', oldFailed);
  oldAgent.close();
  agent2.close();
  const agent3 = new TestAgent('ws://127.0.0.1:' + PORT + '/ws/' + TUNNEL_ID + '-tunnel', TUNNEL_ID, TOKEN2);
  let agent3Ok = false;
  try { await agent3.connect(); agent3Ok = true; } catch (e) { console.log('  agent3 connect error: ' + e.message); }
  check('agen token baru sesudah rotate -> auth-ok', agent3Ok);

  /* ---------- Agen asli (bila TUNNEL_AGENT_PATH diset) ---------- */
  const agentPath = process.env.TUNNEL_AGENT_PATH;
  if (agentPath && fs.existsSync(agentPath)) {
    agent3.close();
    await sleep(300);
    const real = spawn('node', [agentPath], {
      env: {
        ...process.env,
        SB_TUNNEL_RELAY: 'ws://127.0.0.1:' + PORT + '/ws/' + TUNNEL_ID + '-tunnel',
        SB_TUNNEL_TOKEN: TOKEN2, SB_TUNNEL_ID: TUNNEL_ID,
        SB_TUNNEL_UPSTREAM: 'http://127.0.0.1:' + CONTROL_PORT,
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let realOut = '';
    real.stdout.on('data', (d) => { realOut += d.toString(); });
    real.stderr.on('data', (d) => { realOut += d.toString(); });
    let realConnected = false;
    for (let i = 0; i < 40; i++) {
      const st = await call('GET', '/api/tunnels/' + TUNNEL_ID, AUTH);
      if (st.json && st.json.data && st.json.data.tunnel.connected) { realConnected = true; break; }
      await sleep(250);
    }
    check('agen asli (agent.js) tersambung dengan token baru', realConnected, realOut.slice(-300));
    if (realConnected) {
      const viaReal = await call('GET', '/p/' + ZONE_SLUG + '/login', {});
      check('GET /p/<zona>/login lewat agen asli -> 200', viaReal.status === 200 && viaReal.text.includes('PaaS login'));
    }
    try { real.kill('SIGTERM'); } catch {}
    await sleep(300);
  } else {
    console.log('NOTE: agen asli tidak diuji di sini (TUNNEL_AGENT_PATH tidak diset) — diuji terpisah oleh platform/tunnel-agent/test-agent.js');
  }

  /* ---------- Delete + token tidak pernah ke log ---------- */
  const deleted = await call('DELETE', '/api/tunnels/' + TUNNEL_ID, AUTH);
  check('DELETE /api/tunnels/paas -> 200 deleted', isOk(deleted) && deleted.json.data.deleted === true);
  const afterDelete = await call('GET', '/api/tunnels/' + TUNNEL_ID, AUTH);
  check('GET /api/tunnels/paas sesudah delete -> 404', afterDelete.status === 404);
  const p502b = await call('GET', '/p/' + ZONE_SLUG + '/login', {});
  check('GET /p/<zona>/login sesudah tunnel dihapus -> 502', p502b.status === 502);
  const delAgain = await call('DELETE', '/api/tunnels/' + TUNNEL_ID, AUTH);
  check('DELETE tunnel yang sudah tidak ada -> 404', delAgain.status === 404);

  try { agent3.close(); } catch {}
  await sleep(300);
  let logText = '';
  try { logText = fs.readFileSync(LOG_PATH, 'utf8'); } catch {}
  check('token tidak pernah tertulis di log backend', !!TOKEN1 && !logText.includes(TOKEN1) && !!TOKEN2 && !logText.includes(TOKEN2));

  console.log('----');
  console.log('TUNNEL: ' + pass + ' passed, ' + fail + ' failed');
  await cleanup(fail ? 1 : 0);
}

async function cleanup(code) {
  try { if (backend) backend.kill('SIGTERM'); } catch {}
  try { if (control) control.close(); } catch {}
  await sleep(300);
  try { if (backend) backend.kill('SIGKILL'); } catch {}
  if (process.env.TUNNEL_COUNTS) {
    try { fs.writeFileSync(process.env.TUNNEL_COUNTS, pass + ' ' + fail + '\n'); } catch {}
  }
  process.exit(code);
}

main().catch(async (e) => {
  console.error('TUNNEL harness error: ' + (e && e.stack ? e.stack : String(e)));
  fail++;
  console.log('TUNNEL: ' + pass + ' passed, ' + fail + ' failed');
  await cleanup(1);
});
