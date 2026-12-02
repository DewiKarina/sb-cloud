#!/usr/bin/env node
/* SB Cloud — Test endpoint inbound email webhook POST /api/email/inbound
   (backend/src/routes/misc.js) dan template DNS email-routing
   (backend/src/routes/zones.js).
   Latar: mail masuk ke @sbmedia.my.id tidak bisa sampai karena Railway
   tidak mengekspos port 25 dan listener inbound SMTP hanya bind 127.0.0.1.
   Perbaikan: penerima mail (mis. Mailgun) POST MIME mentah ke endpoint ini
   lewat HTTPS, lalu endpoint memakai pipeline penerusan yang sudah ada
   (findRoute -> rewriteForForward -> deliverRaw via relay SMTP).
   Test ini mem-boot backend ASLI (DB SQLite sementara + fake SMTP relay
   dari test/fake-smtp.js) dan menegaskan:
   (a) HMAC Mailgun valid -> mail diteruskan via relay + tercatat di
       email_forwards sebagai 'forwarded';
   (a2) webhook generik JSON + X-SB-Inbound-Secret valid -> diteruskan;
   (b) signature Mailgun salah / secret generik salah -> 401;
   (c) penerima tanpa route -> 422 + tercatat 'rejected' (tidak diam-diam
       dibuang);
   (d) tanpa kredensial verifikasi terkonfigurasi -> 503
       inbound_webhook_not_configured;
   (e) GET email-routing/dns tidak lagi mengembalikan *.example sebagai
       nilai nyata: tanpa INBOUND_MAIL_HOST, MX/SPF berstatus
       not_configured dengan content null; dengan INBOUND_MAIL_HOST di-set,
       MX berisi host asli itu.
   (f) Catch-all: baris wildcard "*@domain" meneruskan alamat acak tanpa
       route (temp box) ke tujuan wildcard + tercatat; route eksplisit
       tetap menang atas wildcard untuk alamat yang dikenal.
   (g) Destinasi default env INBOUND_DEFAULT_DESTINATION meneruskan alamat
       acak saat tidak ada route maupun wildcard; (c) di atas sudah
       membuktikan tanpa default apa pun, penerima tak dikenal ditolak.
   (h) Envelope sender (MAIL FROM) saat meneruskan adalah SMTP_FROM
       (alamat relay, gaya SRS), bukan pengirim asli — supaya relay
       (mis. Mailgun) menerima pesan dan SPF lolos di tujuan.
   (i) Payload Mailgun ASLI (regresi bug 400, 2026-12-03): forward() ke
       URL biasa (tidak berakhiran "mime"/"json") untuk pesan tanpa
       lampiran dikirim Mailgun sebagai application/x-www-form-urlencoded
       TANPA body-mime — handler lama memaksanya lewat cabang JSON dan
       menjawab 400 invalid_json untuk SEMUA pesan asli (dua 400 di log
       Mailgun 06:20 + 06:30 WIB, Delivered HTTP 0). Yang ditegaskan:
       urlencoded tanpa body-mime + HMAC valid -> 200 + rekonstruksi
       diteruskan; urlencoded signature salah -> 401; urlencoded tanpa
       field isi -> 400 invalid_email; multipart body-mime sebagai FILE
       part -> 200 (MIME verbatim); multipart tanpa body-mime -> 200
       (rekonstruksi); urlencoded DENGAN body-mime (bentuk URL "mime")
       -> 200.
   Tanpa dependensi npm. Jalankan dari root repo: node test/email-inbound.js
   Keluar 0 bila semua lolos, 1 bila ada yang gagal. */
'use strict';
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const ROOT = path.join(__dirname, '..');
const TMP = fs.mkdtempSync(path.join('/tmp', 'sbcloud-email-inbound-'));
// Port diturunkan dari pid supaya dua run paralel tidak bentrok.
const BASE_PORT = 13400 + (process.pid % 150);
const API1_PORT = BASE_PORT;
const API2_PORT = BASE_PORT + 1;
const API3_PORT = BASE_PORT + 3;
const SMTP_PORT = BASE_PORT + 2;
const CAPTURE = path.join(TMP, 'smtp-capture.jsonl');

const MG_KEY = 'test-mailgun-key-123';
const INBOUND_SECRET = 'test-inbound-secret-456';
const ADMIN_EMAIL = 'admin@test.local';
const ADMIN_PASS = 'admin-password-123';

let pass = 0, fail = 0;
function check(name, ok, detail) {
  if (ok) { pass++; console.log('PASS: ' + name + (detail ? ' — ' + detail : '')); }
  else { fail++; console.log('FAIL: ' + name + (detail ? ' — ' + detail : '')); }
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function req(base, method, p, { headers = {}, body = null, rawBody = null } = {}) {
  const res = await fetch(base + p, {
    method,
    headers: { ...(rawBody !== null ? {} : { 'Content-Type': 'application/json' }), ...headers },
    body: rawBody !== null ? rawBody : (body === null ? undefined : JSON.stringify(body)),
  });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* bukan JSON */ }
  return { status: res.status, json, text };
}

async function waitForHealth(base, timeoutMs = 20000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const r = await req(base, 'GET', '/api/health');
      if (r.status === 200 && r.json && r.json.data && r.json.data.ok) return true;
    } catch { /* belum siap */ }
    await sleep(200);
  }
  return false;
}

function spawnServer(port, dbPath, extraEnv) {
  const env = {
    ...process.env,
    PORT: String(port),
    DB_PATH: dbPath,
    JWT_SECRET: 'test-jwt-secret-min-32-chars-long!!',
    ADMIN_EMAIL,
    ADMIN_PASSWORD: ADMIN_PASS,
    SMTP_HOST: '127.0.0.1',
    SMTP_PORT: String(SMTP_PORT),
    SMTP_USER: 'relay@test.local',
    SMTP_PASSWORD: 'relaypass',
    SMTP_FROM: 'relay@test.local',
    ...extraEnv,
  };
  const child = spawn('node', ['backend/src/index.js'], { cwd: ROOT, env, stdio: ['ignore', 'pipe', 'pipe'] });
  let out = '';
  child.stdout.on('data', (d) => { out += d; });
  child.stderr.on('data', (d) => { out += d; });
  child._out = () => out;
  return child;
}

function mime({ from, to, subject, body }) {
  return 'From: ' + from + '\r\nTo: ' + to + '\r\nSubject: ' + subject
    + '\r\nDate: Thu, 03 Dec 2026 05:00:00 +0000\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n'
    + body + '\r\n';
}

function multipart(fields) {
  const boundary = '----sbcloud-test-' + crypto.randomBytes(8).toString('hex');
  let out = '';
  for (const [k, v] of Object.entries(fields)) {
    out += '--' + boundary + '\r\nContent-Disposition: form-data; name="' + k + '"\r\n\r\n' + v + '\r\n';
  }
  out += '--' + boundary + '--\r\n';
  return { body: out, contentType: 'multipart/form-data; boundary=' + boundary };
}

function mailgunFields(raw, recipient) {
  const timestamp = String(Math.floor(Date.now() / 1000));
  const token = crypto.randomBytes(16).toString('hex');
  const signature = crypto.createHmac('sha256', MG_KEY).update(timestamp + token).digest('hex');
  return { recipient, sender: 'sender@example.com', 'body-mime': raw, timestamp, token, signature };
}

// Field-field yang dikirim Mailgun forward() ke URL BIASA (tidak berakhiran
// "mime"/"json") untuk pesan tanpa lampiran — persis bentuk yang sampai ke
// endpoint live 2026-12-03 dan ditolak 400 sebelum perbaikan: TIDAK ada
// body-mime, dan content-type-nya application/x-www-form-urlencoded.
function mailgunParsedFields(recipient) {
  const timestamp = String(Math.floor(Date.now() / 1000));
  const token = crypto.randomBytes(25).toString('hex');
  return {
    recipient,
    sender: 'sender@example.com',
    from: 'Vikri Geleng <sender@example.com>',
    subject: 'Tes 2',
    'body-plain': 'Tes 2\r\n',
    'body-html': '<div dir="ltr">Tes 2</div>\r\n',
    'stripped-text': 'Tes 2',
    'stripped-signature': '',
    'stripped-html': '<div dir="ltr">Tes 2</div>',
    'attachment-count': '0',
    'message-headers': JSON.stringify([
      ['From', 'Vikri Geleng <sender@example.com>'],
      ['To', recipient],
      ['Subject', 'Tes 2'],
      ['Date', 'Wed, 03 Dec 2026 06:20:24 +0700'],
      ['Message-ID', '<tes2@mail.example.com>'],
      ['MIME-Version', '1.0'],
      ['Content-Type', 'multipart/alternative; boundary="000000000000a1b2c3d4e5f6"'],
    ]),
    'content-type': 'multipart/alternative; boundary="000000000000a1b2c3d4e5f6"',
    timestamp, token,
    signature: crypto.createHmac('sha256', MG_KEY).update(timestamp + token).digest('hex'),
  };
}
function urlencoded(fields) {
  return new URLSearchParams(fields).toString();
}
// Multipart yang sama, tapi body-mime sebagai FILE part (filename="...") —
// varian yang dikirim sebagian pengirim Mailgun; parser lama menaruhnya di
// files[] sehingga handler tidak pernah melihatnya.
function multipartWithFile(fields, fileField, filename, contentType, data) {
  const boundary = '----sbcloud-test-' + crypto.randomBytes(8).toString('hex');
  let out = '';
  for (const [k, v] of Object.entries(fields)) {
    out += '--' + boundary + '\r\nContent-Disposition: form-data; name="' + k + '"\r\n\r\n' + v + '\r\n';
  }
  out += '--' + boundary + '\r\nContent-Disposition: form-data; name="' + fileField + '"; filename="' + filename + '"\r\nContent-Type: ' + contentType + '\r\n\r\n' + data + '\r\n';
  out += '--' + boundary + '--\r\n';
  return { body: out, contentType: 'multipart/form-data; boundary=' + boundary };
}

function readCapture() {
  try {
    return fs.readFileSync(CAPTURE, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
  } catch { return []; }
}

const children = [];
function track(child) { children.push(child); return child; }
async function killAll() {
  for (const c of children) { try { c.kill('SIGTERM'); } catch {} }
  await sleep(500);
  for (const c of children) { try { c.kill('SIGKILL'); } catch {} }
}

(async () => {
  try {
    // --- Fake SMTP relay (merekam semua mail yang diteruskan) ---
    const fakeSmtp = track(spawn('node', ['test/fake-smtp.js', String(SMTP_PORT), CAPTURE], { cwd: ROOT, stdio: ['ignore', 'pipe', 'pipe'] }));
    await sleep(800);

    // --- Server 1: webhook terkonfigurasi (Mailgun + secret generik) ---
    const srv1 = track(spawnServer(API1_PORT, path.join(TMP, 'db1.db'), {
      MAILGUN_WEBHOOK_KEY: MG_KEY,
      INBOUND_WEBHOOK_SECRET: INBOUND_SECRET,
    }));
    const base1 = 'http://127.0.0.1:' + API1_PORT;
    check('server 1 boot (health OK)', await waitForHealth(base1), srv1._out().slice(-300));

    const login = await req(base1, 'POST', '/api/auth/login', { body: { email: ADMIN_EMAIL, password: ADMIN_PASS } });
    const token = login.json && login.json.data && (login.json.data.token || login.json.data.access_token || login.json.data.session);
    check('login admin server 1', login.status === 200 && !!token, 'status=' + login.status);
    const auth = { Authorization: 'Bearer ' + token };

    const zoneRes = await req(base1, 'POST', '/api/zones', { headers: auth, body: { domain: 'sbmedia.my.id', origin_host: '127.0.0.1', origin_port: 80 } });
    const zoneId = zoneRes.json && zoneRes.json.data && zoneRes.json.data.zone && zoneRes.json.data.zone.id;
    check('buat zona sbmedia.my.id', zoneRes.status === 201 && !!zoneId, 'status=' + zoneRes.status);

    const routeRes = await req(base1, 'POST', '/api/zones/' + zoneId + '/email-routing', { headers: auth, body: { address: 'halo@sbmedia.my.id', destination: 'dest@tempmail.local' } });
    check('buat email route halo@ -> dest@tempmail.local', routeRes.status === 201, 'status=' + routeRes.status);

    const raw1 = mime({ from: 'sender@example.com', to: 'halo@sbmedia.my.id', subject: 'Tes SB Cloud ke Temp Mail', body: 'Halo, ini isi tes webhook.' });

    // (a) Mailgun HMAC valid -> diteruskan via relay + tercatat.
    const mp1 = multipart(mailgunFields(raw1, 'halo@sbmedia.my.id'));
    const mgOk = await req(base1, 'POST', '/api/email/inbound', { headers: { 'Content-Type': mp1.contentType }, rawBody: mp1.body });
    check('(a) Mailgun HMAC valid -> 200 forwarded', mgOk.status === 200 && mgOk.json && mgOk.json.data && mgOk.json.data.forwarded === true && mgOk.json.data.destination === 'dest@tempmail.local', 'status=' + mgOk.status + ' ' + mgOk.text.slice(0, 200));
    await sleep(300);
    let captured = readCapture();
    check('(a) relay menerima 1 pesan ke dest@tempmail.local', captured.length === 1 && captured[0].rcpt_to.includes('dest@tempmail.local'), 'captured=' + captured.length);
    check('(a) pesan diteruskan verbatim + stempel X-SB-Forwarded-For', captured.length === 1 && captured[0].data.includes('X-SB-Forwarded-For: halo@sbmedia.my.id') && captured[0].data.includes('Halo, ini isi tes webhook.'), captured.length ? captured[0].data.slice(0, 160) : 'tidak ada pesan');
    check('(a) envelope sender (MAIL FROM) adalah alamat relay SMTP_FROM, bukan pengirim asli', captured.length === 1 && captured[0].mail_from === 'relay@test.local', captured.length ? 'mail_from=' + captured[0].mail_from : 'tidak ada pesan');
    const fwd1 = await req(base1, 'GET', '/api/email/forwards', { headers: auth });
    const rows1 = (fwd1.json && fwd1.json.data && fwd1.json.data.forwards) || [];
    check("(a) email_forwards mencatat 'forwarded'", rows1.some((r) => r.to_addr === 'halo@sbmedia.my.id' && r.status === 'forwarded' && r.destination === 'dest@tempmail.local'), 'rows=' + rows1.length);

    // (a2) Webhook generik JSON + secret valid -> diteruskan.
    const raw2 = mime({ from: 'sender2@example.com', to: 'halo@sbmedia.my.id', subject: 'Tes generik', body: 'Isi tes generik.' });
    const genOk = await req(base1, 'POST', '/api/email/inbound', { headers: { 'X-SB-Inbound-Secret': INBOUND_SECRET }, body: { raw: raw2 } });
    check('(a2) webhook generik JSON + secret valid -> 200 forwarded', genOk.status === 200 && genOk.json && genOk.json.data && genOk.json.data.forwarded === true, 'status=' + genOk.status);
    await sleep(300);
    captured = readCapture();
    check('(a2) relay menerima pesan ke-2', captured.length === 2 && captured[1].rcpt_to.includes('dest@tempmail.local'), 'captured=' + captured.length);

    // (b) Signature / secret salah -> 401, dan TIDAK ada pesan baru ke relay.
    const badFields = mailgunFields(raw1, 'halo@sbmedia.my.id');
    badFields.signature = '0'.repeat(64);
    const mpBad = multipart(badFields);
    const mgBad = await req(base1, 'POST', '/api/email/inbound', { headers: { 'Content-Type': mpBad.contentType }, rawBody: mpBad.body });
    check('(b) Mailgun signature salah -> 401', mgBad.status === 401, 'status=' + mgBad.status);
    const genBad = await req(base1, 'POST', '/api/email/inbound', { headers: { 'X-SB-Inbound-Secret': 'salah' }, body: { raw: raw2 } });
    check('(b) secret generik salah -> 401', genBad.status === 401, 'status=' + genBad.status);
    await sleep(200);
    check('(b) tidak ada pesan baru ke relay setelah 401', readCapture().length === 2, 'captured=' + readCapture().length);

    // (c) Penerima tanpa route -> 422 + tercatat 'rejected'.
    const mpNoRoute = multipart(mailgunFields(raw1, 'nobody@sbmedia.my.id'));
    const noRoute = await req(base1, 'POST', '/api/email/inbound', { headers: { 'Content-Type': mpNoRoute.contentType }, rawBody: mpNoRoute.body });
    check('(c) penerima tanpa route -> 422 no_route', noRoute.status === 422 && noRoute.json && noRoute.json.error && noRoute.json.error.code === 'no_route', 'status=' + noRoute.status + ' ' + noRoute.text.slice(0, 160));
    const fwd2 = await req(base1, 'GET', '/api/email/forwards', { headers: auth });
    const rows2 = (fwd2.json && fwd2.json.data && fwd2.json.data.forwards) || [];
    check("(c) penolakan tercatat 'rejected' (tidak diam-diam dibuang)", rows2.some((r) => r.to_addr === 'nobody@sbmedia.my.id' && r.status === 'rejected'), 'rows=' + rows2.length);
    check('(c) tidak ada pesan ke relay untuk penerima tanpa route', readCapture().length === 2, 'captured=' + readCapture().length);

    // (e) Template DNS: tanpa INBOUND_MAIL_HOST -> tidak ada *.example.
    const dns1 = await req(base1, 'GET', '/api/zones/' + zoneId + '/email-routing/dns', { headers: auth });
    const dnsText1 = JSON.stringify(dns1.json || {});
    const mx1 = (dns1.json && dns1.json.data && dns1.json.data.required_records || []).find((r) => r.type === 'MX');
    check('(e) email-routing/dns tanpa INBOUND_MAIL_HOST: tidak ada *.example', dns1.status === 200 && !dnsText1.includes('.example'), dnsText1.slice(0, 300));
    check("(e) MX berstatus not_configured + content null", !!mx1 && mx1.status === 'not_configured' && mx1.content === null, JSON.stringify(mx1));

    // --- Server 2: TANPA kredensial webhook, DENGAN INBOUND_MAIL_HOST ---
    const srv2 = track(spawnServer(API2_PORT, path.join(TMP, 'db2.db'), {
      INBOUND_MAIL_HOST: 'mail.sbmedia.my.id',
    }));
    const base2 = 'http://127.0.0.1:' + API2_PORT;
    check('server 2 boot (health OK)', await waitForHealth(base2), srv2._out().slice(-300));

    // (d) Tanpa kredensial verifikasi -> 503 inbound_webhook_not_configured.
    const mp2 = multipart(mailgunFields(raw1, 'halo@sbmedia.my.id'));
    const noCfg = await req(base2, 'POST', '/api/email/inbound', { headers: { 'Content-Type': mp2.contentType }, rawBody: mp2.body });
    check('(d) tanpa kredensial verifikasi -> 503 inbound_webhook_not_configured', noCfg.status === 503 && noCfg.json && noCfg.json.error && noCfg.json.error.code === 'inbound_webhook_not_configured', 'status=' + noCfg.status + ' ' + noCfg.text.slice(0, 200));

    const login2 = await req(base2, 'POST', '/api/auth/login', { body: { email: ADMIN_EMAIL, password: ADMIN_PASS } });
    const token2 = login2.json && login2.json.data && login2.json.data.token;
    const auth2 = { Authorization: 'Bearer ' + token2 };
    const zone2 = await req(base2, 'POST', '/api/zones', { headers: auth2, body: { domain: 'sbmedia.my.id', origin_host: '127.0.0.1', origin_port: 80 } });
    const zoneId2 = zone2.json && zone2.json.data && zone2.json.data.zone && zone2.json.data.zone.id;
    const dns2 = await req(base2, 'GET', '/api/zones/' + zoneId2 + '/email-routing/dns', { headers: auth2 });
    const dnsText2 = JSON.stringify(dns2.json || {});
    const mx2 = (dns2.json && dns2.json.data && dns2.json.data.required_records || []).find((r) => r.type === 'MX');
    check('(e) dengan INBOUND_MAIL_HOST: MX = host asli, tanpa *.example', dns2.status === 200 && !dnsText2.includes('.example') && !!mx2 && mx2.content === '10 mail.sbmedia.my.id' && mx2.status === 'configured', JSON.stringify(mx2));
    check('(e) dns mengingatkan Zoho harus tetap OFF dari MX', typeof (dns2.json && dns2.json.data && dns2.json.data.warning) === 'string' && dns2.json.data.warning.includes('Zoho'), String(dns2.json && dns2.json.data && dns2.json.data.warning).slice(0, 80));

    // (f) Catch-all wildcard: alamat acak tanpa route -> tujuan wildcard.
    const wildRes = await req(base1, 'POST', '/api/zones/' + zoneId + '/email-routing', { headers: auth, body: { address: '*@sbmedia.my.id', destination: 'catchall@tempmail.local' } });
    check('(f) buat route wildcard *@sbmedia.my.id', wildRes.status === 201, 'status=' + wildRes.status);
    const rawWild = mime({ from: 'sender@example.com', to: 'xyz123@sbmedia.my.id', subject: 'Temp acak', body: 'Isi temp acak.' });
    const mpWild = multipart(mailgunFields(rawWild, 'xyz123@sbmedia.my.id'));
    const wildOk = await req(base1, 'POST', '/api/email/inbound', { headers: { 'Content-Type': mpWild.contentType }, rawBody: mpWild.body });
    check("(f) alamat acak tanpa route -> 200 via wildcard", wildOk.status === 200 && wildOk.json && wildOk.json.data && wildOk.json.data.forwarded === true && wildOk.json.data.via === 'wildcard' && wildOk.json.data.destination === 'catchall@tempmail.local', 'status=' + wildOk.status + ' ' + wildOk.text.slice(0, 200));
    await sleep(300);
    captured = readCapture();
    check('(f) relay menerima pesan temp ke catchall@tempmail.local', captured.length === 3 && captured[2].rcpt_to.includes('catchall@tempmail.local'), 'captured=' + captured.length);
    const fwd3 = await req(base1, 'GET', '/api/email/forwards', { headers: auth });
    const rows3 = (fwd3.json && fwd3.json.data && fwd3.json.data.forwards) || [];
    check("(f) temp acak tercatat 'forwarded' ke catch-all", rows3.some((r) => r.to_addr === 'xyz123@sbmedia.my.id' && r.status === 'forwarded' && r.destination === 'catchall@tempmail.local'), 'rows=' + rows3.length);
    // Route eksplisit tetap menang atas wildcard untuk alamat yang dikenal.
    const mpHalo = multipart(mailgunFields(raw1, 'halo@sbmedia.my.id'));
    const haloAgain = await req(base1, 'POST', '/api/email/inbound', { headers: { 'Content-Type': mpHalo.contentType }, rawBody: mpHalo.body });
    check("(f) route eksplisit menang atas wildcard (halo@ -> dest, via route)", haloAgain.status === 200 && haloAgain.json && haloAgain.json.data && haloAgain.json.data.via === 'route' && haloAgain.json.data.destination === 'dest@tempmail.local', 'status=' + haloAgain.status + ' ' + haloAgain.text.slice(0, 160));
    await sleep(300);
    check('(f) relay menerima pesan halo@ ke dest (bukan catch-all)', readCapture().length === 4 && readCapture()[3].rcpt_to.includes('dest@tempmail.local'), 'captured=' + readCapture().length);

    // (g) Destinasi default env: tanpa route dan tanpa wildcard.
    const srv3 = track(spawnServer(API3_PORT, path.join(TMP, 'db3.db'), {
      MAILGUN_WEBHOOK_KEY: MG_KEY,
      INBOUND_WEBHOOK_SECRET: INBOUND_SECRET,
      INBOUND_DEFAULT_DESTINATION: 'envdefault@tempmail.local',
    }));
    const base3 = 'http://127.0.0.1:' + API3_PORT;
    check('server 3 boot (health OK)', await waitForHealth(base3), srv3._out().slice(-300));
    const rawEnv = mime({ from: 'sender@example.com', to: 'acak999@sbmedia.my.id', subject: 'Temp via env', body: 'Isi via env default.' });
    const envOk = await req(base3, 'POST', '/api/email/inbound', { headers: { 'X-SB-Inbound-Secret': INBOUND_SECRET }, body: { raw: rawEnv } });
    check("(g) tanpa route/wildcard -> 200 via env-default", envOk.status === 200 && envOk.json && envOk.json.data && envOk.json.data.forwarded === true && envOk.json.data.via === 'env-default' && envOk.json.data.destination === 'envdefault@tempmail.local', 'status=' + envOk.status + ' ' + envOk.text.slice(0, 200));
    await sleep(300);
    captured = readCapture();
    check('(g) relay menerima pesan ke envdefault@tempmail.local', captured.length === 5 && captured[4].rcpt_to.includes('envdefault@tempmail.local'), 'captured=' + captured.length);
    const login3 = await req(base3, 'POST', '/api/auth/login', { body: { email: ADMIN_EMAIL, password: ADMIN_PASS } });
    const token3 = login3.json && login3.json.data && login3.json.data.token;
    const fwd4 = await req(base3, 'GET', '/api/email/forwards', { headers: { Authorization: 'Bearer ' + token3 } });
    const rows4 = (fwd4.json && fwd4.json.data && fwd4.json.data.forwards) || [];
    check("(g) env default tercatat 'forwarded'", rows4.some((r) => r.to_addr === 'acak999@sbmedia.my.id' && r.status === 'forwarded' && r.destination === 'envdefault@tempmail.local'), 'rows=' + rows4.length);

    // (i) Payload Mailgun ASLI (regresi bug 400, 2026-12-03). Semua kirim
    // ke server 1 (route halo@ -> dest@tempmail.local sudah ada).
    const beforeI = readCapture().length;
    // (i1) urlencoded tanpa body-mime + HMAC valid -> 200, rekonstruksi.
    const ue1 = urlencoded(mailgunParsedFields('halo@sbmedia.my.id'));
    const ueOk = await req(base1, 'POST', '/api/email/inbound', { headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, rawBody: ue1 });
    check('(i1) urlencoded Mailgun asli (tanpa body-mime) -> 200 forwarded', ueOk.status === 200 && ueOk.json && ueOk.json.data && ueOk.json.data.forwarded === true && ueOk.json.data.destination === 'dest@tempmail.local', 'status=' + ueOk.status + ' ' + ueOk.text.slice(0, 200));
    await sleep(300);
    captured = readCapture();
    check('(i1) relay menerima pesan rekonstruksi ke dest@tempmail.local', captured.length === beforeI + 1 && captured[captured.length - 1].rcpt_to.includes('dest@tempmail.local'), 'captured=' + captured.length);
    check('(i1) pesan rekonstruksi berisi subjek + isi asli + stempel forward', captured.length === beforeI + 1 && captured[captured.length - 1].data.includes('Subject: Tes 2') && captured[captured.length - 1].data.includes('Tes 2') && captured[captured.length - 1].data.includes('X-SB-Forwarded-For: halo@sbmedia.my.id'), captured.length ? captured[captured.length - 1].data.slice(0, 200) : 'tidak ada pesan');
    // (i2) urlencoded dengan signature salah -> 401, tanpa pesan baru.
    const badUe = mailgunParsedFields('halo@sbmedia.my.id');
    badUe.signature = '0'.repeat(64);
    const ueBad = await req(base1, 'POST', '/api/email/inbound', { headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, rawBody: urlencoded(badUe) });
    check('(i2) urlencoded signature salah -> 401', ueBad.status === 401, 'status=' + ueBad.status);
    await sleep(200);
    check('(i2) tidak ada pesan baru ke relay setelah 401', readCapture().length === beforeI + 1, 'captured=' + readCapture().length);
    // (i3) urlencoded tanpa field isi apa pun -> 400 invalid_email.
    const emptyUe = mailgunParsedFields('halo@sbmedia.my.id');
    delete emptyUe['body-plain']; delete emptyUe['body-html'];
    delete emptyUe['stripped-text']; delete emptyUe['stripped-html'];
    const ueEmpty = await req(base1, 'POST', '/api/email/inbound', { headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, rawBody: urlencoded(emptyUe) });
    check('(i3) urlencoded tanpa body-plain/html -> 400 invalid_email', ueEmpty.status === 400 && ueEmpty.json && ueEmpty.json.error && ueEmpty.json.error.code === 'invalid_email', 'status=' + ueEmpty.status + ' ' + ueEmpty.text.slice(0, 160));
    // (i4) multipart, body-mime HANYA sebagai FILE part -> 200, verbatim.
    const rawFile = mime({ from: 'sender@example.com', to: 'halo@sbmedia.my.id', subject: 'Tes file part', body: 'Isi file part.' });
    const f4 = mailgunFields(rawFile, 'halo@sbmedia.my.id');
    delete f4['body-mime'];
    const mpFile = multipartWithFile(f4, 'body-mime', 'message.mime', 'message/rfc822', rawFile);
    const fileOk = await req(base1, 'POST', '/api/email/inbound', { headers: { 'Content-Type': mpFile.contentType }, rawBody: mpFile.body });
    check('(i4) multipart body-mime sebagai file part -> 200 forwarded', fileOk.status === 200 && fileOk.json && fileOk.json.data && fileOk.json.data.forwarded === true, 'status=' + fileOk.status + ' ' + fileOk.text.slice(0, 200));
    await sleep(300);
    captured = readCapture();
    check('(i4) relay menerima MIME verbatim dari file part', captured.length === beforeI + 2 && captured[captured.length - 1].data.includes('Subject: Tes file part') && captured[captured.length - 1].data.includes('Isi file part.'), 'captured=' + captured.length);
    // (i5) multipart tanpa body-mime (field parse saja) -> 200 rekonstruksi.
    const mpParsed = multipart(mailgunParsedFields('halo@sbmedia.my.id'));
    const mpParsedOk = await req(base1, 'POST', '/api/email/inbound', { headers: { 'Content-Type': mpParsed.contentType }, rawBody: mpParsed.body });
    check('(i5) multipart tanpa body-mime -> 200 forwarded (rekonstruksi)', mpParsedOk.status === 200 && mpParsedOk.json && mpParsedOk.json.data && mpParsedOk.json.data.forwarded === true, 'status=' + mpParsedOk.status + ' ' + mpParsedOk.text.slice(0, 200));
    // (i6) urlencoded DENGAN body-mime (bentuk URL berakhiran mime) -> 200.
    const ueMimeFields = mailgunParsedFields('halo@sbmedia.my.id');
    ueMimeFields['body-mime'] = raw1;
    const ueMime = await req(base1, 'POST', '/api/email/inbound', { headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, rawBody: urlencoded(ueMimeFields) });
    check('(i6) urlencoded DENGAN body-mime -> 200 forwarded', ueMime.status === 200 && ueMime.json && ueMime.json.data && ueMime.json.data.forwarded === true, 'status=' + ueMime.status + ' ' + ueMime.text.slice(0, 200));
  } catch (e) {
    fail++;
    console.log('FAIL: exception tak terduga — ' + (e && e.stack || e));
  } finally {
    await killAll();
    try { fs.rmSync(TMP, { recursive: true, force: true }); } catch {}
  }
  console.log('\n' + pass + ' lolos, ' + fail + ' gagal.');
  process.exit(fail ? 1 : 0);
})();
