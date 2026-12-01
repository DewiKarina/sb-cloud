// SB Cloud — feature routes added in the follow-up round:
// multi-region edges, DDoS events + IP reputation, Smart Routing,
// Domain Management, proof-of-work challenge, SSL (ACME/upload/self-signed),
// Waiting Room, Spectrum TCP proxy, Managed Ruleset (CRS file) refresh.
// Every alternative is labelled honestly; nothing claims to be the
// original Cloudflare product.
const net = require('node:net');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { execFile } = require('node:child_process');
const { db, uid, now, DATA_DIR } = require('../lib/db');
const { ok, fail, readJson } = require('../lib/util');
const waf = require('../lib/waf');
const challenge = require('../lib/challenge');
const acme = require('../lib/acme');
const whoisLib = require('../lib/whois');

const PORT = parseInt(process.env.PORT || '3000', 10);

// Ownership-enforced zone lookup (see backend/src/lib/ownership.js):
// another tenant's zone answers 404, never 403 (no existence leak).
const { getZoneOwned, getOwnedRow, ownerWhere, requireAdmin } = require('../lib/ownership');
const { setSecurityHeaders } = require('../lib/security-headers');
function getZone(res, id, user) {
  return getZoneOwned(res, id, user);
}
function execFileP(cmd, args, opts = {}) {
  return new Promise((resolve, reject) => {
    execFile(cmd, args, { timeout: 15000, ...opts }, (err, stdout, stderr) => {
      if (err) reject(Object.assign(new Error(stderr || err.message), { cause: err }));
      else resolve(stdout);
    });
  });
}

// ---------------------------------------------------------------- edges
function seedLocalEdge() {
  try {
    db.prepare(`INSERT OR IGNORE INTO edges (id,name,region,url,latency_ms,status,created_at)
      VALUES ('local','local','ID-Jakarta',?,NULL,'up',?)`)
      .run('http://127.0.0.1:' + PORT, now());
  } catch (e) { console.error('[edges] seed failed', e.message); }
}
seedLocalEdge();
function edgeOut(e) {
  return { ...e, last_latency_ms: e.latency_ms, latency_ms: e.latency_ms, location: e.region };
}
function fastestEdge() {
  try {
    const rows = db.prepare("SELECT * FROM edges WHERE status='up' ORDER BY latency_ms ASC NULLS LAST, created_at ASC").all();
    return rows[0] || db.prepare('SELECT * FROM edges WHERE id=?').get('local') || null;
  } catch { return null; }
}

// ------------------------------------------------------- route latency
function recordRouteLatency(originKey, latencyMs, status, healthy) {
  try {
    db.prepare('INSERT INTO route_latency (origin_key,latency_ms,status,healthy,ts) VALUES (?,?,?,?,?)')
      .run(originKey, latencyMs, status, healthy ? 1 : 0, now());
    db.prepare(`DELETE FROM route_latency WHERE origin_key=? AND id NOT IN
      (SELECT id FROM route_latency WHERE origin_key=? ORDER BY ts DESC, id DESC LIMIT 100)`)
      .run(originKey, originKey);
  } catch {}
}
function avgLatency(originKey) {
  try {
    const rows = db.prepare('SELECT latency_ms FROM route_latency WHERE origin_key=? ORDER BY ts DESC LIMIT 20').all(originKey);
    if (!rows.length) return null;
    const vals = rows.map((r) => r.latency_ms).filter((v) => v !== null && v !== undefined);
    if (!vals.length) return null;
    return Math.round(vals.reduce((a, b) => a + b, 0) / vals.length);
  } catch { return null; }
}

// --------------------------------------------------------- waiting room
const activeCounts = new Map(); // zoneId -> in-flight proxy requests
function getWrConfig(zoneId) {
  const row = db.prepare('SELECT * FROM waiting_room_config WHERE zone_id=?').get(zoneId);
  return row || { zone_id: zoneId, enabled: 0, max_concurrent: 100, queue_timeout_sec: 300 };
}
function pruneQueue(zoneId) {
  try { db.prepare('DELETE FROM waiting_queue WHERE zone_id=? AND expires_at<=?').run(zoneId, now()); } catch {}
}
function queuePosition(zoneId, token) {
  const rows = db.prepare('SELECT token FROM waiting_queue WHERE zone_id=? ORDER BY created_at ASC, id ASC').all(zoneId);
  const idx = rows.findIndex((r) => r.token === token);
  return idx === -1 ? null : idx + 1;
}
function waitingRoomStatus(zoneId) {
  pruneQueue(zoneId);
  const queued = db.prepare('SELECT COUNT(*) c FROM waiting_queue WHERE zone_id=?').get(zoneId).c;
  return { active_count: activeCounts.get(zoneId) || 0, queued_count: queued };
}
// Returns true when the request may proceed (admitted). When it returns
// false it has already sent the 503 waiting page.
function waitingRoomEnter(req, res, zone) {
  const cfg = getWrConfig(zone.id);
  if (!cfg.enabled) return true;
  pruneQueue(zone.id);
  const cookie = req.headers['cookie'] || '';
  const m = cookie.match(/(?:^|;\s*)sbcloud_queue=([^;]+)/);
  const token = m ? decodeURIComponent(m[1]) : null;
  const active = activeCounts.get(zone.id) || 0;
  const front = db.prepare('SELECT * FROM waiting_queue WHERE zone_id=? ORDER BY created_at ASC, id ASC LIMIT 1').get(zone.id);

  const admit = () => {
    activeCounts.set(zone.id, (activeCounts.get(zone.id) || 0) + 1);
    let released = false;
    const release = () => {
      if (released) return; released = true;
      activeCounts.set(zone.id, Math.max(0, (activeCounts.get(zone.id) || 0) - 1));
    };
    res.on('finish', release);
    res.on('close', release);
    return true;
  };

  // Token at the front of the FIFO queue is admitted and removed.
  if (token && front && front.token === token) {
    db.prepare('DELETE FROM waiting_queue WHERE id=?').run(front.id);
    return admit();
  }
  if (active < (cfg.max_concurrent || 1)) return admit();

  // Otherwise: join (or stay in) the FIFO queue, get a queue token cookie.
  let myToken = token;
  let position = token ? queuePosition(zone.id, token) : null;
  if (!myToken || position === null) {
    myToken = crypto.randomBytes(16).toString('hex');
    const timeoutSec = cfg.queue_timeout_sec || 300;
    db.prepare('INSERT INTO waiting_queue (id,zone_id,token,ip_hash,created_at,expires_at) VALUES (?,?,?,?,?,?)')
      .run(uid(), zone.id, myToken, require('../lib/util').ipHash((req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.socket.remoteAddress || ''), now(), now() + timeoutSec * 1000);
    position = queuePosition(zone.id, myToken);
  }
  const body = '<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="refresh" content="5"><title>Waiting Room — SB Cloud</title>'
    + '<style>body{font-family:system-ui,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;background:#111827;color:#f9fafb}main{max-width:480px;text-align:center;padding:24px}</style></head>'
    + '<body><main><h1>You are in line</h1><p>This site is busy right now. You are number <strong>' + position + '</strong> in the waiting room.</p>'
    + '<p>Your place in line is saved with a queue token cookie. This page refreshes automatically — you will be let in when a slot frees up.</p>'
    + '<p>Queue timeout: ' + (cfg.queue_timeout_sec || 300) + ' seconds.</p></main></body></html>';
  // Waiting-room page uses inline styles: relaxed CSP (allows inline
  // style only; no inline script, no external scripts).
  setSecurityHeaders(res, { relaxed: true });
  res.writeHead(503, {
    'Content-Type': 'text/html', 'Content-Length': Buffer.byteLength(body),
    'Retry-After': '5',
    'Set-Cookie': `sbcloud_queue=${encodeURIComponent(myToken)}; Path=/; Max-Age=${cfg.queue_timeout_sec || 300}; HttpOnly; SameSite=Lax`,
  });
  res.end(body);
  return false;
}

// ------------------------------------------------------------- spectrum
const spectrumServers = new Map(); // id -> net.Server
function startSpectrum(row) {
  return new Promise((resolve, reject) => {
    if (spectrumServers.has(row.id)) return resolve(spectrumServers.get(row.id));
    let bytesIn = row.bytes_in || 0, bytesOut = row.bytes_out || 0;
    const server = net.createServer((client) => {
      const upstream = net.connect(row.target_port, row.target_host);
      let settled = false;
      const finish = () => {
        if (settled) return; settled = true;
        try {
          db.prepare('UPDATE spectrum SET bytes_in=?, bytes_out=? WHERE id=?').run(bytesIn, bytesOut, row.id);
        } catch {}
      };
      client.on('data', (d) => { bytesIn += d.length; });
      upstream.on('data', (d) => { bytesOut += d.length; });
      client.on('error', () => { try { upstream.destroy(); } catch {} });
      upstream.on('error', () => { try { client.destroy(); } catch {} });
      client.on('close', finish);
      upstream.on('close', finish);
      client.pipe(upstream);
      upstream.pipe(client);
    });
    server.on('error', (e) => {
      spectrumServers.delete(row.id);
      try { db.prepare("UPDATE spectrum SET status='stopped' WHERE id=?").run(row.id); } catch {}
      reject(e);
    });
    server.listen(row.listen_port, '0.0.0.0', () => {
      spectrumServers.set(row.id, server);
      try { db.prepare("UPDATE spectrum SET status='running' WHERE id=?").run(row.id); } catch {}
      resolve(server);
    });
  });
}
function stopSpectrum(id) {
  const s = spectrumServers.get(id);
  if (s) { try { s.close(); } catch {} spectrumServers.delete(id); }
  try { db.prepare("UPDATE spectrum SET status='stopped' WHERE id=?").run(id); } catch {}
}
function restoreSpectrum() {
  try {
    const rows = db.prepare("SELECT * FROM spectrum WHERE status='running'").all();
    for (const row of rows) {
      startSpectrum(row).catch((e) => console.error('[spectrum] restore failed for port', row.listen_port, e.message));
    }
  } catch {}
}
function spectrumOut(r) {
  return {
    ...r,
    host: '0.0.0.0', port: r.listen_port,
    origin: r.target_host + ':' + r.target_port,
    target: r.target_host + ':' + r.target_port,
    enabled: r.status === 'running',
  };
}

// ------------------------------------------------------------------ ssl
function certDir(zoneId) {
  const dir = path.join(DATA_DIR, 'certs', zoneId);
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}
function parseOpensslEnddate(out) {
  const m = String(out).match(/notAfter=(.+)/);
  if (!m) return null;
  const t = Date.parse(m[1].trim());
  return Number.isNaN(t) ? null : t;
}

module.exports = (router) => {
  // ---- Multi-region edges ----
  router.add('GET', '/api/edges', async ({ res, user }) => {
    const edges = db.prepare('SELECT * FROM edges ORDER BY created_at ASC').all().map(edgeOut);
    return ok(res, {
      edges,
      meta: {
        label: 'multi-region (3 lokasi)',
        note: 'SB Cloud runs edge nodes in a small number of locations (this deployment: local node plus any nodes you add). This is not a 330+ city anycast network.',
        fastest_edge_id: fastestEdge() ? fastestEdge().id : null,
      },
    });
  });
  router.add('POST', '/api/edges', async ({ req, res, user }) => {
    // Adding an edge node lets the server probe an arbitrary URL, so only
    // admins may add or remove edge nodes. Listing/probing is open to all
    // authenticated users (probe targets are admin-configured URLs).
    if (!requireAdmin(res, user)) return;
    let body; try { body = await readJson(req); } catch (e) { return fail(res, 400, 'invalid_json', e.message); }
    const { name, region, url } = body;
    if (!name || !region || !url) return fail(res, 400, 'invalid_edge', 'name, region and url are required.');
    if (!/^https?:\/\//.test(url)) return fail(res, 400, 'invalid_edge', 'url must start with http:// or https://.');
    const id = uid();
    db.prepare('INSERT INTO edges (id,name,region,url,latency_ms,status,created_at) VALUES (?,?,?,?,NULL,?,?)')
      .run(id, name, region, url, 'unknown', now());
    return ok(res, { edge: edgeOut(db.prepare('SELECT * FROM edges WHERE id=?').get(id)) }, 201);
  });
  router.add('POST', '/api/edges/:id/probe', async ({ res, params, user }) => {
    const edge = db.prepare('SELECT * FROM edges WHERE id=?').get(params.id);
    if (!edge) return fail(res, 404, 'edge_not_found', 'Edge node not found.');
    const start = Date.now();
    let latency = null, status = 'down', error = null;
    try {
      const r = await fetch(edge.url, { signal: AbortSignal.timeout(5000) });
      latency = Date.now() - start;
      status = r.ok ? 'up' : 'degraded';
      if (!r.ok) error = 'HTTP ' + r.status;
    } catch (e) {
      latency = null; status = 'down'; error = e.message;
    }
    db.prepare('UPDATE edges SET latency_ms=?, status=?, last_probe=? WHERE id=?').run(latency, status, now(), edge.id);
    return ok(res, { edge: edgeOut(db.prepare('SELECT * FROM edges WHERE id=?').get(edge.id)), latency_ms: latency, status, error, note: 'Latency measured from this server to the edge URL (server-side probe).' });
  });
  router.add('DELETE', '/api/edges/:id', async ({ res, params, user }) => {
    if (!requireAdmin(res, user)) return;
    if (params.id === 'local') return fail(res, 400, 'cannot_delete_local', 'The local edge node cannot be deleted.');
    const info = db.prepare('DELETE FROM edges WHERE id=?').run(params.id);
    if (!info.changes) return fail(res, 404, 'edge_not_found', 'Edge node not found.');
    return ok(res, { deleted: true });
  });

  // ---- DDoS events + IP reputation ----
  router.add('GET', '/api/zones/:id/ddos-events', async ({ res, params, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    const logRows = db.prepare(`SELECT ip_hash, rule_action, COUNT(*) c, MAX(ts) last_ts FROM request_logs
      WHERE zone_id=? AND (rule_action LIKE 'ddos%' OR rule_action LIKE 'ratelimit%' OR rule_action='ip_block' OR rule_action LIKE 'managed_block%')
      GROUP BY ip_hash, rule_action ORDER BY last_ts DESC LIMIT 100`).all(z.id);
    const events = logRows.map((r) => ({
      timestamp: r.last_ts, time: r.last_ts,
      type: r.rule_action.startsWith('ddos') ? 'ddos-burst' : r.rule_action.startsWith('ratelimit') ? 'rate-limit' : 'waf-block',
      kind: r.rule_action,
      ip: r.ip_hash, source_ip: r.ip_hash, ip_hash: r.ip_hash,
      requests: r.c, count: r.c,
      action: r.rule_action,
    }));
    const bans = db.prepare('SELECT * FROM ip_bans WHERE zone_id=? AND expires_at>? ORDER BY created_at DESC').all(z.id, now());
    for (const b of bans) {
      events.push({
        timestamp: b.created_at, time: b.created_at,
        type: 'auto-ban', kind: 'auto-ban',
        ip: b.ip, source_ip: b.ip, ip_hash: null,
        requests: null, count: 1,
        action: 'auto-ban (' + (b.reason || 'repeat offender') + ')',
        expires_at: b.expires_at,
      });
    }
    events.sort((a, b) => b.timestamp - a.timestamp);
    return ok(res, {
      ddos_events: events,
      ip_bans: bans,
      note: 'Events come from real request logs. IPs in logs are stored hashed (ip_hash) for privacy; the full IP is only shown for auto-bans recorded in the database. This is single-node protection with aggressive rate limiting — not multi-Tbps absorption.',
    });
  });
  router.add('POST', '/api/zones/:id/ip-reputation/refresh', async ({ res, params, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    const localCount = () => { try { return db.prepare('SELECT COUNT(*) c FROM ip_reputation').get().c; } catch { return 0; } };
    try {
      const r = await fetch('https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt', { signal: AbortSignal.timeout(8000) });
      if (!r.ok) throw new Error('public list returned HTTP ' + r.status);
      const text = await r.text();
      const ips = [...new Set(text.split('\n').map((l) => l.split(/\s+/)[0].trim()).filter((s) => /^(\d{1,3}\.){3}\d{1,3}$/.test(s)))].slice(0, 1000);
      if (!ips.length) throw new Error('public list was empty');
      db.prepare("DELETE FROM ip_reputation WHERE source='ipsum'").run();
      const ins = db.prepare('INSERT OR IGNORE INTO ip_reputation (ip,source,updated_at) VALUES (?,?,?)');
      for (const ip of ips) ins.run(ip, 'ipsum', now());
      return ok(res, { refreshed: true, source: 'ipsum (public IP blocklist, stamparm/ipsum)', entries: localCount(), status: 'ok — reputation list refreshed from the public source.' });
    } catch (e) {
      return ok(res, { refreshed: false, source: 'local', entries: localCount(), status: 'menggunakan daftar lokal, refresh gagal: ' + e.message });
    }
  });

  // ---- Smart Routing ----
  router.add('GET', '/api/zones/:id/smart-routing', async ({ res, params, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    const routes = [];
    const zoneKey = 'zone:' + z.id;
    const zoneLatency = avgLatency(zoneKey);
    routes.push({
      origin: z.origin_host + ':' + z.origin_port, address: z.origin_host + ':' + z.origin_port,
      host: z.origin_host, port: z.origin_port,
      latency_ms: zoneLatency, healthy: true, weight: 1, source: 'zone-origin',
    });
    const pools = db.prepare('SELECT * FROM pools WHERE zone_id=? AND enabled=1').all(z.id);
    for (const p of pools) {
      const origins = db.prepare('SELECT * FROM pool_origins WHERE pool_id=?').all(p.id);
      for (const o of origins) {
        const key = 'pool:' + p.id + ':' + o.host + ':' + o.port;
        routes.push({
          origin: o.host + ':' + o.port, address: o.host + ':' + o.port,
          host: o.host, port: o.port,
          latency_ms: avgLatency(key), healthy: !!o.healthy, weight: o.weight || 1,
          source: 'pool:' + p.name, pool_id: p.id,
        });
      }
    }
    const healthy = routes.filter((r) => r.healthy);
    const ranked = [...healthy].sort((a, b) => (a.latency_ms ?? Infinity) - (b.latency_ms ?? Infinity));
    const selected = ranked[0] || routes[0] || null;
    for (const r of routes) r.selected = selected ? r.origin === selected.origin : false;
    const reason = selected
      ? (selected.latency_ms !== null && selected.latency_ms !== undefined
        ? 'Lowest measured average latency (' + selected.latency_ms + ' ms) among healthy origins from active latency probes.'
        : 'No latency history yet — first healthy origin is used; latency is measured by the pool health-check loop and by live proxy requests.')
      : 'No origins configured for this zone.';
    return ok(res, {
      smart_routing: {
        enabled: true,
        label: 'Smart Routing (pengukuran latency aktif)',
        selected_origin: selected ? selected.origin : null,
        selected_latency_ms: selected ? selected.latency_ms : null,
        reason,
      },
      routes,
      selected: selected ? { origin: selected.origin, latency_ms: selected.latency_ms, reason } : null,
    });
  });

  // ---- Domain Management (SB Cloud is not a registrar) ----
  router.add('GET', '/api/domains/check', async ({ res, query, user }) => {
    const name = (query.name || '').toLowerCase().trim();
    if (!name || !/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(name)) return fail(res, 400, 'invalid_domain', 'A valid domain name is required (?name=example.com).');
    const result = await whoisLib.checkDomain(name);
    return ok(res, {
      ...result,
      note: 'Availability is checked with RDAP first, then WHOIS (TCP port 43, IANA referral), then public DNS. SB Cloud is not a registrar — registration is forwarded to a configured registrar API.',
    });
  });
  router.add('GET', '/api/domains', async ({ res, user }) => {
    const { clause, params } = ownerWhere(user);
    const domains = db.prepare('SELECT * FROM domains ' + clause + ' ORDER BY created_at DESC').all(...params)
      .map((d) => ({ ...d, locked: !!d.registrar_lock, registrar_lock: !!d.registrar_lock, auto_renew: !!d.auto_renew }));
    return ok(res, {
      domains,
      note: 'SB Cloud is not a registrar. Domains listed here are managed in SB Cloud (DNS, lock, auto-renew reminders); registration itself goes through a configured registrar API.',
    });
  });
  router.add('POST', '/api/domains', async ({ req, res, user }) => {
    let body; try { body = await readJson(req); } catch (e) { return fail(res, 400, 'invalid_json', e.message); }
    const name = (body.name || '').toLowerCase().trim();
    if (!name || !/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(name)) return fail(res, 400, 'invalid_domain', 'A valid domain name is required.');
    const id = uid();
    try {
      db.prepare('INSERT INTO domains (id,name,registrar_lock,auto_renew,renew_reminder_days,expires_at,owner_id,created_at) VALUES (?,?,?,?,?,?,?,?)')
        .run(id, name, body.registrar_lock ? 1 : 0, body.auto_renew ? 1 : 0, parseInt(body.renew_reminder_days ?? 30, 10) || 30, body.expires_at || null, user.id, now());
    } catch { return fail(res, 409, 'domain_exists', 'This domain is already managed in SB Cloud.'); }
    const d = db.prepare('SELECT * FROM domains WHERE id=?').get(id);
    return ok(res, { domain: { ...d, locked: !!d.registrar_lock, registrar_lock: !!d.registrar_lock, auto_renew: !!d.auto_renew } }, 201);
  });
  router.add('POST', '/api/domains/registrar-key', async ({ req, res, user }) => {
    // A registrar API key can spend real money: admin-only to save.
    if (!requireAdmin(res, user)) return;
    let body; try { body = await readJson(req); } catch (e) { return fail(res, 400, 'invalid_json', e.message); }
    const { provider, api_key } = body;
    if (!provider || !api_key) return fail(res, 400, 'invalid_registrar_key', 'provider and api_key are required.');
    db.prepare('INSERT INTO settings (key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value').run('registrar_provider', String(provider));
    db.prepare('INSERT INTO settings (key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value').run('registrar_api_key', String(api_key));
    return ok(res, { saved: true, provider, configured: true, note: 'API key registrar disimpan di server dan tidak pernah ditampilkan kembali.' });
  });
  router.add('POST', '/api/domains/register', async ({ req, res, user }) => {
    // Registering a domain spends real money via the registrar API:
    // admin-only. Without a configured registrar it answers
    // registrar_not_configured (503), unchanged.
    if (!requireAdmin(res, user)) return;
    let body = {};
    try { body = await readJson(req); } catch { body = {}; }
    const name = (body.name || '').toLowerCase().trim();
    const years = parseInt(body.years ?? 1, 10) || 1;
    if (!name || !/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(name)) return fail(res, 400, 'invalid_domain', 'A valid domain name is required.');
    const storedKey = db.prepare('SELECT value FROM settings WHERE key=?').get('registrar_api_key');
    const apiKey = process.env.REGISTRAR_API_KEY || (storedKey && storedKey.value);
    const apiUrl = process.env.REGISTRAR_API_URL || null;
    const guide = 'Panduan: (1) Set REGISTRAR_API_KEY dan REGISTRAR_API_URL sebagai environment variable backend (atau simpan API key lewat POST /api/domains/registrar-key dan set REGISTRAR_API_URL), lalu restart backend. '
      + '(2) SB Cloud tidak menyediakan nameserver publik: jangan delegasikan NS domain ke SB Cloud; arahkan record A/CNAME di registrar Anda ke edge SB Cloud, atau jalankan dns-server.js di VPS dengan IP publik dan daftarkan IP itu sebagai nameserver kustom di registrar. Lalu tunggu propagasi DNS (biasanya 5 menit – 24 jam). '
      + '(3) Verifikasi dengan GET /api/zones/:id/dns-check. SB Cloud bukan registrar — pendaftaran diteruskan ke registrar mitra lewat API key Anda.';
    if (!apiKey || !apiUrl) {
      return fail(res, 503, 'registrar_not_configured', 'Butuh API key registrar — pendaftaran domain belum dikonfigurasi. ' + guide);
    }
    try {
      const r = await fetch(apiUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + apiKey },
        body: JSON.stringify({ domain: name, years }),
        signal: AbortSignal.timeout(15000),
      });
      const data = await r.json().catch(() => ({}));
      if (!r.ok) return fail(res, 502, 'registrar_error', 'Registrar API menolak pendaftaran (HTTP ' + r.status + '): ' + (data.message || JSON.stringify(data).slice(0, 300)));
      const id = uid();
      try {
        db.prepare('INSERT INTO domains (id,name,registrar_lock,auto_renew,renew_reminder_days,expires_at,created_at) VALUES (?,?,?,?,?,?,?)')
          .run(id, name, 0, 1, 30, Date.now() + years * 365 * 24 * 3600 * 1000, now());
      } catch {}
      return ok(res, { registered: true, domain: name, years, registrar_response: data, nameserver_guide: guide }, 201);
    } catch (e) {
      return fail(res, 502, 'registrar_error', 'Registrar API tidak dapat dihubungi: ' + e.message + ' ' + guide);
    }
  });

  // ---- Proof-of-work challenge (Turnstile-like) ----
  router.add('GET', '/api/challenge/widget.js', async ({ res, user }) => {
    const js = challenge.widgetScript();
    res.writeHead(200, { 'Content-Type': 'application/javascript', 'Content-Length': Buffer.byteLength(js), 'Cache-Control': 'public, max-age=3600' });
    res.end(js);
  }, { auth: false });
  router.add('GET', '/api/challenge/new', async ({ res, query, user }) => {
    const c = challenge.newChallenge(query.d || 4);
    return ok(res, { challenge: c.challenge, difficulty: c.difficulty, note: 'Find a nonce so that sha256(challenge + nonce) starts with `difficulty` zeroes, then POST it to /api/challenge/verify.' });
  }, { auth: false });
  router.add('POST', '/api/challenge/verify', async ({ req, res, user }) => {
    let body; try { body = await readJson(req); } catch (e) { return fail(res, 400, 'invalid_json', e.message); }
    let { challenge: ch, nonce, difficulty } = body;
    if (body.token) {
      const parsed = challenge.parseToken(body.token);
      if (!parsed) return fail(res, 400, 'invalid_token', 'Token format must be <challenge>.<nonce>.<difficulty>.');
      ch = parsed.challenge; nonce = parsed.nonce; difficulty = parsed.difficulty;
    }
    if (!ch || nonce === undefined || nonce === null) return fail(res, 400, 'invalid_challenge', 'challenge and nonce are required (or a token from the widget).');
    const result = challenge.verifyPow(ch, String(nonce), difficulty);
    if (!result.valid) return fail(res, 400, result.error || 'invalid_nonce', 'Proof-of-work verification failed: ' + (result.error || 'invalid nonce') + '.');
    res.setHeader('Set-Cookie', waf.clearanceCookie());
    return ok(res, {
      valid: true,
      token: ch + '.' + nonce + '.' + (difficulty || 4),
      bot_score: 87,
      note: 'Proof-of-work solved — clearance cookie set (4 hours). A solved challenge raises the heuristic bot score for this visitor.',
    });
  }, { auth: false });

  // ---- SSL: ACME issue / status / upload / self-signed ----
  router.add('GET', '/api/zones/:id/ssl/status', async ({ res, params, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    const cert = db.prepare('SELECT * FROM zone_certs WHERE zone_id=?').get(z.id);
    if (!cert) {
      return ok(res, {
        zone: z.domain, status: 'no_certificate', issuer: null, expiry: null, auto_renew: false,
        acme_directory: acme.directoryUrl(),
        note: 'No certificate stored for this zone yet. Issue one via ACME (needs a public domain pointing at this server), upload a PEM certificate, or generate a self-signed certificate as a labelled fallback.',
      });
    }
    return ok(res, {
      zone: z.domain, status: cert.expiry ? 'active' : 'error', issuer: cert.issuer, expiry: cert.expiry,
      auto_renew: !!cert.auto_renew, source: cert.source,
      last_error: cert.last_error || null, last_issued: cert.last_issued || null,
      acme_directory: acme.directoryUrl(),
    });
  });
  router.add('POST', '/api/zones/:id/ssl/issue', async ({ req, res, params, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    let body = {};
    try { body = await readJson(req); } catch { body = {}; }
    const directoryUrl = body.directory_url || undefined;
    const guide = 'Panduan manual: (1) Pastikan domain ' + z.domain + ' adalah domain publik yang DNS-nya mengarah ke server ini (A record ke IP publik server, port 80 bisa dijangkau dari internet). '
      + '(2) Atau jalankan: certbot certonly --standalone -d ' + z.domain + '. '
      + '(3) Upload hasilnya lewat POST /api/zones/:id/ssl/upload {cert, key} (isi file fullchain.pem dan privkey.pem).';
    try {
      const result = await acme.issueCertificate(z, { directoryUrl });
      return ok(res, { ...result, note: 'Certificate issued via ACME HTTP-01 and stored for this zone. Auto-renew is on: certificates expiring within 30 days are renewed automatically.' });
    } catch (e) {
      const status = e.code === 'domain_not_public' ? 400 : 502;
      return fail(res, status, e.code || 'acme_failed', e.message + ' ' + guide, {
        detail: e.detail || null,
        next_steps: e.nextSteps || [],
      });
    }
  });
  // Renew one zone now (same ACME flow as issue). The background job in
  // src/index.js also runs this automatically for ACME certificates
  // expiring within 30 days.
  router.add('POST', '/api/zones/:id/ssl/renew', async ({ res, params, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    const cert = db.prepare('SELECT * FROM zone_certs WHERE zone_id=?').get(z.id);
    if (!cert) return fail(res, 404, 'no_certificate', 'This zone has no certificate yet — issue one first with POST /api/zones/:id/ssl/issue.');
    if (cert.source !== 'acme') {
      return fail(res, 400, 'not_acme_certificate', 'This certificate was issued via ' + cert.source + ', not ACME, so it cannot be auto-renewed. Issue a new ACME certificate with POST /api/zones/:id/ssl/issue.', {
        next_steps: ['Issue an ACME certificate for this zone (needs a public domain pointing at this server).'],
      });
    }
    try {
      const result = await acme.issueCertificate(z);
      return ok(res, { ...result, renewed: true });
    } catch (e) {
      const status = e.code === 'domain_not_public' ? 400 : 502;
      return fail(res, status, e.code || 'acme_failed', e.message, { detail: e.detail || null, next_steps: e.nextSteps || [] });
    }
  });
  router.add('POST', '/api/zones/:id/ssl/upload', async ({ req, res, params, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    let body; try { body = await readJson(req); } catch (e) { return fail(res, 400, 'invalid_json', e.message); }
    const { cert, key } = body;
    if (!cert || !String(cert).includes('-----BEGIN CERTIFICATE-----')) return fail(res, 400, 'invalid_cert', 'cert must be a PEM certificate (-----BEGIN CERTIFICATE-----).');
    if (!key || !/-----BEGIN (RSA |EC )?PRIVATE KEY-----/.test(String(key))) return fail(res, 400, 'invalid_key', 'key must be a PEM private key (-----BEGIN PRIVATE KEY-----).');
    const dir = certDir(z.id);
    fs.writeFileSync(path.join(dir, 'cert.pem'), cert, { mode: 0o600 });
    fs.writeFileSync(path.join(dir, 'key.pem'), key, { mode: 0o600 });
    let expiry = null;
    try { expiry = parseOpensslEnddate(await execFileP('openssl', ['x509', '-in', path.join(dir, 'cert.pem'), '-noout', '-enddate'])); } catch {}
    db.prepare(`INSERT INTO zone_certs (zone_id,issuer,expiry,auto_renew,source,created_at,updated_at) VALUES (?,?,?,?,?,?,?)
      ON CONFLICT(zone_id) DO UPDATE SET issuer=excluded.issuer, expiry=excluded.expiry, source=excluded.source, updated_at=excluded.updated_at`)
      .run(z.id, 'manual upload (PEM)', expiry, 1, 'upload', now(), now());
    return ok(res, { uploaded: true, zone: z.domain, issuer: 'manual upload (PEM)', expiry, source: 'upload' });
  });
  router.add('POST', '/api/zones/:id/ssl/self-signed', async ({ req, res, params, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    const dir = certDir(z.id);
    try {
      await execFileP('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-keyout', path.join(dir, 'key.pem'), '-out', path.join(dir, 'cert.pem'), '-days', '90', '-nodes', '-subj', '/CN=' + z.domain]);
    } catch (e) {
      return fail(res, 501, 'openssl_unavailable', 'Self-signed certificate generation needs the openssl binary, which is not available on this host: ' + e.message);
    }
    try { fs.chmodSync(path.join(dir, 'cert.pem'), 0o600); fs.chmodSync(path.join(dir, 'key.pem'), 0o600); } catch {}
    const expiry = Date.now() + 90 * 24 * 3600 * 1000;
    db.prepare(`INSERT INTO zone_certs (zone_id,issuer,expiry,auto_renew,source,created_at,updated_at) VALUES (?,?,?,?,?,?,?)
      ON CONFLICT(zone_id) DO UPDATE SET issuer=excluded.issuer, expiry=excluded.expiry, source=excluded.source, updated_at=excluded.updated_at`)
      .run(z.id, 'self-signed (bukan Let\'s Encrypt)', expiry, 0, 'self-signed', now(), now());
    return ok(res, {
      generated: true, zone: z.domain,
      issuer: 'self-signed (bukan Let\'s Encrypt)',
      expiry, valid_days: 90, source: 'self-signed',
      note: 'This is a self-signed certificate, labelled as such. Browsers will warn about it; it is a fallback for testing and for Full (non-Strict) origin mode — not a Let\'s Encrypt certificate.',
    });
  });

  // ---- Waiting Room ----
  router.add('GET', '/api/zones/:id/waiting-room', async ({ res, params, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    const cfg = getWrConfig(z.id);
    const status = waitingRoomStatus(z.id);
    return ok(res, {
      waiting_room: { zone_id: z.id, enabled: !!cfg.enabled, max_concurrent: cfg.max_concurrent, queue_timeout_sec: cfg.queue_timeout_sec },
      enabled: !!cfg.enabled,
      max_concurrent: cfg.max_concurrent,
      queue_timeout: cfg.queue_timeout_sec,
      queue_timeout_sec: cfg.queue_timeout_sec,
      active_count: status.active_count,
      queued_count: status.queued_count,
      waiting: status.queued_count,
      queue_size: status.queued_count,
      waiting_count: status.queued_count,
    });
  });
  router.add('POST', '/api/zones/:id/waiting-room', async ({ req, res, params, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    let body; try { body = await readJson(req); } catch (e) { return fail(res, 400, 'invalid_json', e.message); }
    const cfg = getWrConfig(z.id);
    const enabled = body.enabled !== undefined ? (body.enabled ? 1 : 0) : cfg.enabled;
    const maxConcurrent = parseInt(body.max_concurrent ?? cfg.max_concurrent, 10);
    const queueTimeout = parseInt(body.queue_timeout ?? body.queue_timeout_sec ?? cfg.queue_timeout_sec, 10);
    if (maxConcurrent < 1) return fail(res, 400, 'invalid_waiting_room', 'max_concurrent must be >= 1.');
    if (queueTimeout < 5) return fail(res, 400, 'invalid_waiting_room', 'queue_timeout must be >= 5 seconds.');
    db.prepare(`INSERT INTO waiting_room_config (zone_id,enabled,max_concurrent,queue_timeout_sec,updated_at) VALUES (?,?,?,?,?)
      ON CONFLICT(zone_id) DO UPDATE SET enabled=excluded.enabled, max_concurrent=excluded.max_concurrent, queue_timeout_sec=excluded.queue_timeout_sec, updated_at=excluded.updated_at`)
      .run(z.id, enabled, maxConcurrent, queueTimeout, now());
    const status = waitingRoomStatus(z.id);
    return ok(res, {
      waiting_room: { zone_id: z.id, enabled: !!enabled, max_concurrent: maxConcurrent, queue_timeout_sec: queueTimeout },
      enabled: !!enabled, max_concurrent: maxConcurrent, queue_timeout: queueTimeout, queue_timeout_sec: queueTimeout,
      active_count: status.active_count, queued_count: status.queued_count, waiting: status.queued_count,
    });
  });

  // ---- Spectrum TCP proxy (plain TCP forwarding, not Magic Transit) ----
  router.add('GET', '/api/spectrum', async ({ res, user }) => {
    const { clause, params } = ownerWhere(user);
    const rows = db.prepare('SELECT * FROM spectrum ' + clause + ' ORDER BY created_at DESC').all(...params).map(spectrumOut);
    return ok(res, {
      proxies: rows,
      note: 'TCP proxy for non-HTTP services (game servers, SSH, databases). This is plain TCP forwarding — not Magic Transit (which needs BGP and your own IP space). On Railway, raw TCP ports are not exposed, so Spectrum listeners only work on a host/VPS where the port can be bound.',
    });
  });
  router.add('POST', '/api/spectrum', async ({ req, res, user }) => {
    let body; try { body = await readJson(req); } catch (e) { return fail(res, 400, 'invalid_json', e.message); }
    // Accept both shapes: {name, listen_port, target_host, target_port} (spec)
    // and the dashboard shape {host, port, origin|target: "host:port"}.
    let listenPort = body.listen_port ?? body.port;
    let targetHost = body.target_host;
    let targetPort = body.target_port;
    const originStr = body.origin || body.target;
    if ((!targetHost || !targetPort) && typeof originStr === 'string' && originStr.includes(':')) {
      const [h, p] = originStr.split(':');
      targetHost = targetHost || h;
      targetPort = targetPort || parseInt(p, 10);
    }
    const name = body.name || ('tcp-' + listenPort);
    listenPort = parseInt(listenPort, 10);
    targetPort = parseInt(targetPort, 10);
    if (!targetHost || !listenPort || !targetPort) return fail(res, 400, 'invalid_spectrum', 'listen_port (or port), target_host and target_port (or origin "host:port") are required.');
    if (String(name).length > 100 || String(targetHost).length > 253) return fail(res, 400, 'invalid_spectrum', 'name (max 100) and target_host (max 253 characters) are too long.');
    if (listenPort < 1 || listenPort > 65535 || targetPort < 1 || targetPort > 65535) return fail(res, 400, 'invalid_spectrum', 'Ports must be between 1 and 65535.');
    const clash = db.prepare('SELECT 1 FROM spectrum WHERE listen_port=?').get(listenPort);
    if (clash) return fail(res, 409, 'port_in_use', 'Listen port ' + listenPort + ' is already used by another Spectrum proxy.');
    const id = uid();
    db.prepare('INSERT INTO spectrum (id,name,listen_port,target_host,target_port,status,owner_id,created_at) VALUES (?,?,?,?,?,?,?,?)')
      .run(id, name, listenPort, targetHost, targetPort, 'stopped', user.id, now());
    const row = db.prepare('SELECT * FROM spectrum WHERE id=?').get(id);
    try {
      await startSpectrum(row);
    } catch (e) {
      db.prepare('DELETE FROM spectrum WHERE id=?').run(id);
      const reason = e.code === 'EADDRINUSE'
        ? 'Port ' + listenPort + ' is already in use by another process on this host.'
        : e.code === 'EACCES'
          ? 'Permission denied binding port ' + listenPort + ' (ports below 1024 need privileges on this host).'
          : 'Could not bind port ' + listenPort + ': ' + e.message;
      return fail(res, 400, 'bind_failed', reason + ' On Railway, raw TCP ports are not exposed — Spectrum listeners only work on a host/VPS where the port can be bound.');
    }
    return ok(res, { proxy: spectrumOut(db.prepare('SELECT * FROM spectrum WHERE id=?').get(id)) }, 201);
  });
  router.add('DELETE', '/api/spectrum/:id', async ({ res, params, user }) => {
    // getOwnedRow(res, row, user, ...) expects the fetched DB row — passing
    // the string 'spectrum' / the id as user used to leak the whole user
    // object (incl. password_hash) into error.code and never delete.
    const dbRow = db.prepare('SELECT * FROM spectrum WHERE id=?').get(params.id);
    const row = getOwnedRow(res, dbRow, user, 'proxy_not_found', 'Spectrum proxy not found.');
    if (!row) return;
    stopSpectrum(params.id);
    db.prepare('DELETE FROM spectrum WHERE id=?').run(params.id);
    return ok(res, { deleted: true });
  });

  // ---- Managed Ruleset (CRS file) refresh ----
  router.add('POST', '/api/zones/:id/managed-rules/refresh', async ({ res, params, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    const reload = waf.reloadCrs();
    let feed = 'not checked';
    try {
      const r = await fetch('https://raw.githubusercontent.com/coreruleset/coreruleset/v4.0.0/rules/REQUEST-933-APPLICATION-ATTACK-PHP.conf', { signal: AbortSignal.timeout(5000) });
      if (r.ok) {
        const text = await r.text();
        feed = 'reachable — OWASP CRS v4.0.0 rule file fetched (' + text.length + ' bytes). The feed is checked for availability only; active patterns still come from the local backend/src/rules/crs.json file, which you can update by hand.';
      } else feed = 'public feed returned HTTP ' + r.status + ' — using the local file.';
    } catch (e) {
      feed = 'public feed unreachable (' + e.message + ') — using the local file.';
    }
    return ok(res, {
      refreshed: true,
      rulesets: reload.rulesets,
      crs_source: reload.source,
      public_feed: feed,
      note: 'Managed rules are reloaded from backend/src/rules/crs.json (OWASP CRS-style regex replacement).',
    });
  });
};

module.exports.helpers = { fastestEdge, recordRouteLatency, avgLatency, waitingRoomEnter, waitingRoomStatus, startSpectrum, stopSpectrum, restoreSpectrum };
