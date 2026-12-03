// SB Cloud — zones, DNS, cache/redirect/transform/config rules, pools, email routing.
const { db, uid, now } = require('../lib/db');
const { ok, fail, readJson, isValidIPv4, isValidIPv6, matchPattern } = require('../lib/util');
const { fetchOrigin } = require('../lib/origin');
const { getTunnelStatus, tunnelRequest } = require('./tunnels');
const cacheLib = require('../lib/cache');
const { ownerWhere } = require('../lib/ownership');

const SSL_MODES = ['Off', 'Flexible', 'Full', 'Full Strict'];
const DNS_TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'SRV', 'CAA'];

// Ownership-enforced zone lookup (see backend/src/lib/ownership.js):
// another tenant's zone answers 404, never 403 (no existence leak).
const { getZoneOwned } = require('../lib/ownership');
function getZone(res, id, user) {
  return getZoneOwned(res, id, user);
}
function planOf(zone) {
  return db.prepare('SELECT * FROM plans WHERE id=?').get(zone.plan_id) || db.prepare('SELECT * FROM plans WHERE id=?').get('free');
}
function checkQuota(res, zone, kind, current) {
  const plan = planOf(zone);
  const limit = plan[kind];
  if (current >= limit) {
    fail(res, 402, 'plan_limit', `Plan ${plan.name} allows ${limit} ${kind.replace(/_/g, ' ')} (currently ${current}). Upgrade the zone plan to add more.`);
    return false;
  }
  return true;
}
function zoneOut(z) {
  return { ...z, bot_fight: !!z.bot_fight, under_attack: !!z.under_attack };
}

function validateDns(type, content, priority) {
  switch (type) {
    case 'A': if (!isValidIPv4(content)) return 'A record content must be a valid IPv4 address.'; break;
    case 'AAAA': if (!isValidIPv6(content)) return 'AAAA record content must be a valid IPv6 address.'; break;
    case 'CNAME': if (!/^[a-z0-9.-]+$/i.test(content) || !content.includes('.')) return 'CNAME content must be a valid hostname.'; break;
    case 'MX': {
      const parts = String(content).trim().split(/\s+/);
      if (parts.length !== 2 || !/^\d+$/.test(parts[0]) || !/^[a-z0-9.-]+$/i.test(parts[1])) return 'MX content must be "<priority> <mail hostname>", e.g. "10 mail.example.com".';
      break;
    }
    case 'TXT': if (!content) return 'TXT content must not be empty.'; break;
    case 'SRV': {
      const parts = String(content).trim().split(/\s+/);
      if (parts.length !== 4 || parts.slice(0, 3).some((p) => !/^\d+$/.test(p)) || !/^[a-z0-9.-]+$/i.test(parts[3]))
        return 'SRV content must be "<priority> <weight> <port> <target>", e.g. "10 5 5060 sip.example.com".';
      break;
    }
    case 'CAA': {
      if (!/^\d+\s+(issue|issuewild|iodef)\s+/.test(content.trim())) return 'CAA content must be "<flags> <tag> <value>", e.g. \'0 issue "letsencrypt.org"\'.';
      break;
    }
  }
  if (priority !== undefined && priority !== null && !/^\d+$/.test(String(priority))) return 'priority must be a number.';
  return null;
}

module.exports = (router) => {
  // ---- Zones ----
  router.add('GET', '/api/zones', async ({ res, user }) => {
    // Tenants list only their own zones; admins list all.
    const { clause, params } = ownerWhere(user);
    const zones = db.prepare('SELECT * FROM zones ' + clause + ' ORDER BY created_at DESC').all(...params).map(zoneOut);
    return ok(res, { zones });
  });
  router.add('POST', '/api/zones', async ({ req, res, user }) => {
    let body; try { body = await readJson(req); } catch (e) { return fail(res, 400, 'invalid_json', e.message); }
    const { domain, origin_host, origin_port = 80, origin_protocol = 'http', ssl_mode = 'Full', plan_id = 'free' } = body;
    if (!domain || !/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(domain)) return fail(res, 400, 'invalid_domain', 'A valid domain is required.');
    if (domain.length > 253) return fail(res, 400, 'invalid_domain', 'Domain must be at most 253 characters.');
    if (!origin_host || typeof origin_host !== 'string' || origin_host.length > 253) return fail(res, 400, 'invalid_origin', 'origin_host is required (max 253 characters).');
    if (!SSL_MODES.includes(ssl_mode)) return fail(res, 400, 'invalid_ssl_mode', 'ssl_mode must be one of: ' + SSL_MODES.join(', ') + '.');
    if (!['http', 'https', 'tunnel'].includes(origin_protocol)) return fail(res, 400, 'invalid_origin_protocol', 'origin_protocol must be http, https or tunnel.');
    // Tunnel origin: origin_host is the tunnel id (not a DNS name) and
    // origin_port is always 0 (unused — the agent dials in). The
    // parseInt(0) || 80 trap used to turn a tunnel port 0 into port 80;
    // tunnel is handled before any port parsing.
    let port;
    if (origin_protocol === 'tunnel') {
      if (!/^[a-z0-9][a-z0-9_-]{0,63}$/i.test(origin_host)) return fail(res, 400, 'invalid_origin', 'for tunnel origins, origin_host must be a tunnel id (1-64 chars, letters, digits, dash, underscore).');
      port = 0;
    } else {
      port = parseInt(origin_port, 10);
      if (Number.isNaN(port)) port = 80;
      if (port < 1 || port > 65535) return fail(res, 400, 'invalid_origin', 'origin_port must be between 1 and 65535.');
    }
    const plan = db.prepare('SELECT * FROM plans WHERE id=?').get(plan_id);
    if (!plan) return fail(res, 400, 'invalid_plan', 'Unknown plan. Use free, pro, or business.');
    const id = uid();
    try {
      db.prepare('INSERT INTO zones (id,domain,origin_host,origin_port,origin_protocol,ssl_mode,status,plan_id,owner_id,created_at) VALUES (?,?,?,?,?,?,?,?,?,?)')
        .run(id, domain.toLowerCase(), origin_host, port, origin_protocol, ssl_mode, 'Pending', plan_id, user.id, now());
    } catch { return fail(res, 409, 'domain_exists', 'A zone with this domain already exists.'); }
    db.prepare('INSERT INTO cache_settings (zone_id) VALUES (?)').run(id);
    return ok(res, { zone: zoneOut(db.prepare('SELECT * FROM zones WHERE id=?').get(id)) }, 201);
  });
  router.add('GET', '/api/zones/:id', async ({ res, params, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    return ok(res, { zone: zoneOut(z) });
  });
  router.add('PUT', '/api/zones/:id', async ({ req, res, params, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    let body; try { body = await readJson(req); } catch (e) { return fail(res, 400, 'invalid_json', e.message); }
    const fields = ['origin_host', 'origin_port', 'origin_protocol', 'ssl_mode', 'status', 'plan_id', 'bot_fight', 'under_attack'];
    const updates = [];
    const values = [];
    // The protocol the zone ends up with decides what a port 0 means:
    // valid only for tunnel origins, never for http/https.
    const endProtocol = body.origin_protocol !== undefined ? body.origin_protocol : z.origin_protocol;
    for (const f of fields) {
      if (body[f] === undefined) continue;
      if (f === 'ssl_mode' && !SSL_MODES.includes(body[f])) return fail(res, 400, 'invalid_ssl_mode', 'ssl_mode must be one of: ' + SSL_MODES.join(', ') + '.');
      if (f === 'plan_id' && !db.prepare('SELECT 1 FROM plans WHERE id=?').get(body[f])) return fail(res, 400, 'invalid_plan', 'Unknown plan.');
      if (f === 'origin_protocol' && !['http', 'https', 'tunnel'].includes(body[f])) return fail(res, 400, 'invalid_origin_protocol', 'origin_protocol must be http, https or tunnel.');
      if (f === 'origin_host' && endProtocol === 'tunnel' && !/^[a-z0-9][a-z0-9_-]{0,63}$/i.test(body[f])) return fail(res, 400, 'invalid_origin', 'for tunnel origins, origin_host must be a tunnel id (1-64 chars, letters, digits, dash, underscore).');
      if (f === 'origin_port') {
        const p = parseInt(body[f], 10);
        if (Number.isNaN(p)) return fail(res, 400, 'invalid_origin', 'origin_port must be a number.');
        if (p === 0 && endProtocol !== 'tunnel') return fail(res, 400, 'invalid_origin', 'origin_port 0 is only valid for tunnel origins.');
        if (p < 0 || p > 65535) return fail(res, 400, 'invalid_origin', 'origin_port must be between 0 and 65535.');
        updates.push(f + '=?');
        values.push(p);
        continue;
      }
      updates.push(f + '=?');
      values.push(f === 'bot_fight' || f === 'under_attack' ? (body[f] ? 1 : 0) : body[f]);
    }
    // Switching to tunnel without an explicit port forces origin_port 0;
    // switching away from tunnel keeps a stale port 0 only if the caller
    // said so — otherwise restore the default 80.
    if (body.origin_protocol === 'tunnel' && body.origin_port === undefined) {
      updates.push('origin_port=?');
      values.push(0);
    } else if (body.origin_protocol && body.origin_protocol !== 'tunnel' && body.origin_port === undefined && z.origin_port === 0) {
      updates.push('origin_port=?');
      values.push(80);
    }
    if (updates.length) db.prepare('UPDATE zones SET ' + updates.join(',') + ' WHERE id=?').run(...values, z.id);
    return ok(res, { zone: zoneOut(db.prepare('SELECT * FROM zones WHERE id=?').get(z.id)) });
  });
  router.add('DELETE', '/api/zones/:id', async ({ res, params, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    const tables = ['dns_records', 'custom_rules', 'ratelimits', 'ip_rules', 'cache_rules', 'redirect_rules', 'transform_rules', 'config_rules', 'email_routes'];
    for (const t of tables) db.prepare(`DELETE FROM ${t} WHERE zone_id=?`).run(z.id);
    db.prepare('DELETE FROM managed_rulesets WHERE zone_id=?').run(z.id);
    db.prepare('DELETE FROM cache_settings WHERE zone_id=?').run(z.id);
    db.prepare('DELETE FROM pools WHERE zone_id=?').run(z.id);
    db.prepare('DELETE FROM zones WHERE id=?').run(z.id);
    return ok(res, { deleted: true });
  });

  router.add('POST', '/api/zones/:id/test-origin', async ({ res, params, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    const start = Date.now();
    if (z.origin_protocol === 'tunnel') {
      // A tunnel zone has no TCP origin to dial: the check is answered
      // from the tunnel registry, with a real GET / through the tunnel
      // when an agent is connected (proves the agent + control answer).
      const st = getTunnelStatus(z.origin_host);
      if (!st.exists) return ok(res, { reachable: false, status: null, latency_ms: Date.now() - start, error: 'tunnel not found: ' + z.origin_host });
      try {
        const r = await tunnelRequest(z.origin_host, { method: 'GET', path: '/', headers: { Host: z.domain }, body: null, timeoutMs: 10000 });
        return ok(res, { reachable: true, status: r.status, latency_ms: Date.now() - start, bytes: r.body.length });
      } catch (e) {
        return ok(res, { reachable: false, status: null, latency_ms: Date.now() - start, error: e.message, code: e.code || 'tunnel_error' });
      }
    }
    try {
      const r = await fetchOrigin({ protocol: z.origin_protocol, host: z.origin_host, port: z.origin_port, path: '/', method: 'GET', headers: { Host: z.domain }, sslMode: z.ssl_mode, timeoutMs: 10000 });
      return ok(res, { reachable: true, status: r.status, latency_ms: Date.now() - start, bytes: r.body.length });
    } catch (e) {
      if (e.code === 'SSL_526') return ok(res, { reachable: false, status: 526, latency_ms: Date.now() - start, error: e.message });
      return ok(res, { reachable: false, status: null, latency_ms: Date.now() - start, error: e.message });
    }
  });

  // ---- DNS records ----
  router.add('GET', '/api/zones/:id/dns', async ({ res, params, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    const records = db.prepare('SELECT * FROM dns_records WHERE zone_id=? ORDER BY type, name').all(z.id)
      .map((r) => ({ ...r, proxied: !!r.proxied }));
    return ok(res, { records });
  });
  router.add('POST', '/api/zones/:id/dns', async ({ req, res, params, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    let body; try { body = await readJson(req); } catch (e) { return fail(res, 400, 'invalid_json', e.message); }
    const { type, name, content, ttl = 1, proxied = false, priority } = body;
    if (!DNS_TYPES.includes(type)) return fail(res, 400, 'invalid_type', 'type must be one of: ' + DNS_TYPES.join(', ') + '.');
    if (!name || !content) return fail(res, 400, 'invalid_record', 'name and content are required.');
    if (String(name).length > 253 || String(content).length > 1000) return fail(res, 400, 'invalid_record', 'name (max 253) and content (max 1000 characters) are too long.');
    const err = validateDns(type, content, priority);
    if (err) return fail(res, 400, 'invalid_record', err);
    if (type === 'CNAME' && (name === '@' || name === z.domain)) {
      return fail(res, 400, 'apex_cname_rejected', 'CNAME records are not allowed at the zone apex (root domain). SB Cloud rejects apex CNAMEs instead of flattening them: use an A/AAAA record at the apex, or put the CNAME on a subdomain (e.g. www).');
    }
    if (proxied && !['A', 'AAAA', 'CNAME'].includes(type)) return fail(res, 400, 'proxy_not_supported', 'Proxy toggle is only supported for A, AAAA and CNAME records.');
    const count = db.prepare('SELECT COUNT(*) c FROM dns_records WHERE zone_id=?').get(z.id).c;
    if (!checkQuota(res, z, 'dns_records', count)) return;
    const id = uid();
    db.prepare('INSERT INTO dns_records (id,zone_id,type,name,content,ttl,proxied,priority,created_at) VALUES (?,?,?,?,?,?,?,?,?)')
      .run(id, z.id, type, name, content, parseInt(ttl, 10) || 1, proxied ? 1 : 0, priority ?? null, now());
    return ok(res, { record: db.prepare('SELECT * FROM dns_records WHERE id=?').get(id) }, 201);
  });
  router.add('PUT', '/api/zones/:id/dns/:recordId', async ({ req, res, params, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    const rec = db.prepare('SELECT * FROM dns_records WHERE id=? AND zone_id=?').get(params.recordId, z.id);
    if (!rec) return fail(res, 404, 'record_not_found', 'DNS record not found.');
    let body; try { body = await readJson(req); } catch (e) { return fail(res, 400, 'invalid_json', e.message); }
    const type = body.type || rec.type;
    const content = body.content !== undefined ? body.content : rec.content;
    const name = body.name !== undefined ? body.name : rec.name;
    const err = validateDns(type, content, body.priority);
    if (err) return fail(res, 400, 'invalid_record', err);
    if (type === 'CNAME' && (name === '@' || name === z.domain)) return fail(res, 400, 'apex_cname_rejected', 'CNAME records are not allowed at the zone apex. Use an A/AAAA record at the apex or a CNAME on a subdomain.');
    const proxied = body.proxied !== undefined ? body.proxied : !!rec.proxied;
    if (proxied && !['A', 'AAAA', 'CNAME'].includes(type)) return fail(res, 400, 'proxy_not_supported', 'Proxy toggle is only supported for A, AAAA and CNAME records.');
    db.prepare('UPDATE dns_records SET type=?,name=?,content=?,ttl=?,proxied=?,priority=? WHERE id=?')
      .run(type, name, content, parseInt(body.ttl ?? rec.ttl, 10) || 1, proxied ? 1 : 0, body.priority ?? rec.priority ?? null, rec.id);
    return ok(res, { record: db.prepare('SELECT * FROM dns_records WHERE id=?').get(rec.id) });
  });
  router.add('DELETE', '/api/zones/:id/dns/:recordId', async ({ res, params, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    const info = db.prepare('DELETE FROM dns_records WHERE id=? AND zone_id=?').run(params.recordId, z.id);
    if (!info.changes) return fail(res, 404, 'record_not_found', 'DNS record not found.');
    return ok(res, { deleted: true });
  });
  router.add('GET', '/api/zones/:id/dns-check', async ({ res, params, query, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    const type = (query.type || 'A').toUpperCase();
    if (!DNS_TYPES.includes(type)) return fail(res, 400, 'invalid_type', 'type must be one of: ' + DNS_TYPES.join(', ') + '.');
    const name = query.name || z.domain;
    try {
      const url = 'https://dns.google/resolve?name=' + encodeURIComponent(name) + '&type=' + type;
      const r = await fetch(url, { signal: AbortSignal.timeout(8000) });
      const data = await r.json();
      return ok(res, { name, type, status: data.Status, answer: data.Answer || [], authority: data.Authority || [], resolver: 'dns.google (public resolver — live answer for this domain as the public internet sees it)' });
    } catch (e) {
      return fail(res, 502, 'resolver_unreachable', 'Public DNS resolver could not be reached: ' + e.message);
    }
  });

  // ---- Cache settings / rules / purge / stats ----
  const ruleTables = {
    'cache-rules': { table: 'cache_rules', fields: ['name', 'pattern', 'action', 'ttl_seconds'] },
    'redirect-rules': { table: 'redirect_rules', fields: ['name', 'pattern', 'target', 'status'] },
    'transform-rules': { table: 'transform_rules', fields: ['name', 'phase', 'header_name', 'header_value', 'operation'] },
    'config-rules': { table: 'config_rules', fields: ['name', 'pattern', 'ssl_mode', 'cache_level'] },
  };
  for (const [kind, cfg] of Object.entries(ruleTables)) {
    router.add('GET', `/api/zones/:id/${kind}`, async ({ res, params, user }) => {
      const z = getZone(res, params.id, user); if (!z) return;
      const rows = db.prepare(`SELECT * FROM ${cfg.table} WHERE zone_id=? ORDER BY created_at`).all(z.id);
      return ok(res, { [kind.replace('-', '_')]: rows });
    });
    router.add('POST', `/api/zones/:id/${kind}`, async ({ req, res, params, user }) => {
      const z = getZone(res, params.id, user); if (!z) return;
      let body; try { body = await readJson(req); } catch (e) { return fail(res, 400, 'invalid_json', e.message); }
      if (!body.name || !body[cfg.fields[1]]) return fail(res, 400, 'invalid_rule', 'name and ' + cfg.fields[1] + ' are required.');
      if (kind === 'redirect-rules' && ![301, 302].includes(parseInt(body.status, 10))) return fail(res, 400, 'invalid_status', 'Redirect status must be 301 or 302.');
      const id = uid();
      const cols = ['id', 'zone_id', ...cfg.fields, 'enabled', 'created_at'];
      const vals = [id, z.id, ...cfg.fields.map((f) => body[f] ?? null), body.enabled === false ? 0 : 1, now()];
      db.prepare(`INSERT INTO ${cfg.table} (${cols.join(',')}) VALUES (${cols.map(() => '?').join(',')})`).run(...vals);
      return ok(res, { rule: db.prepare(`SELECT * FROM ${cfg.table} WHERE id=?`).get(id) }, 201);
    });
    router.add('PUT', `/api/zones/:id/${kind}/:ruleId`, async ({ req, res, params, user }) => {
      const z = getZone(res, params.id, user); if (!z) return;
      let body; try { body = await readJson(req); } catch (e) { return fail(res, 400, 'invalid_json', e.message); }
      const updates = [], values = [];
      for (const f of [...cfg.fields, 'enabled']) {
        if (body[f] === undefined) continue;
        updates.push(f + '=?'); values.push(f === 'enabled' ? (body[f] ? 1 : 0) : body[f]);
      }
      if (!updates.length) return fail(res, 400, 'nothing_to_update', 'No updatable fields provided.');
      const info = db.prepare(`UPDATE ${cfg.table} SET ${updates.join(',')} WHERE id=? AND zone_id=?`).run(...values, params.ruleId, z.id);
      if (!info.changes) return fail(res, 404, 'rule_not_found', 'Rule not found.');
      return ok(res, { rule: db.prepare(`SELECT * FROM ${cfg.table} WHERE id=?`).get(params.ruleId) });
    });
    router.add('DELETE', `/api/zones/:id/${kind}/:ruleId`, async ({ res, params, user }) => {
      const z = getZone(res, params.id, user); if (!z) return;
      const info = db.prepare(`DELETE FROM ${cfg.table} WHERE id=? AND zone_id=?`).run(params.ruleId, z.id);
      if (!info.changes) return fail(res, 404, 'rule_not_found', 'Rule not found.');
      return ok(res, { deleted: true });
    });
  }

  router.add('GET', '/api/zones/:id/cache-settings', async ({ res, params, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    const s = db.prepare('SELECT * FROM cache_settings WHERE zone_id=?').get(z.id) || { zone_id: z.id, edge_ttl: 7200, browser_ttl: 14400, cache_level: 'standard' };
    return ok(res, { cache_settings: s });
  });
  router.add('PUT', '/api/zones/:id/cache-settings', async ({ req, res, params, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    let body; try { body = await readJson(req); } catch (e) { return fail(res, 400, 'invalid_json', e.message); }
    db.prepare(`INSERT INTO cache_settings (zone_id,edge_ttl,browser_ttl,cache_level) VALUES (?,?,?,?)
      ON CONFLICT(zone_id) DO UPDATE SET edge_ttl=excluded.edge_ttl, browser_ttl=excluded.browser_ttl, cache_level=excluded.cache_level`)
      .run(z.id, parseInt(body.edge_ttl ?? 7200, 10), parseInt(body.browser_ttl ?? 14400, 10), body.cache_level || 'standard');
    return ok(res, { cache_settings: db.prepare('SELECT * FROM cache_settings WHERE zone_id=?').get(z.id) });
  });
  router.add('POST', '/api/zones/:id/purge', async ({ req, res, params, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    let body = {};
    try { body = await readJson(req); } catch { body = {}; }
    if (body.everything) {
      const n = cacheLib.purgeAll();
      return ok(res, { purged: 'everything', files_removed: n });
    }
    const urls = body.urls || body.files || [];
    if (!urls.length) return fail(res, 400, 'invalid_purge', 'Provide urls (list) or everything: true.');
    const n = cacheLib.purgeByUrl(urls);
    // Also purge by exact cache key for this zone's host+path.
    for (const u of urls) {
      try {
        const parsed = new URL(u.startsWith('http') ? u : 'https://' + z.domain + u);
        cacheLib.del('GET', parsed.host, parsed.pathname + parsed.search);
      } catch {}
    }
    return ok(res, { purged: 'urls', urls, files_removed: n });
  });
  router.add('GET', '/api/zones/:id/cache-stats', async ({ res, params, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    const s = cacheLib.stats();
    const tiers = cacheLib.tierStats();
    const total = db.prepare("SELECT COUNT(*) c FROM request_logs WHERE zone_id=?").get(z.id).c;
    const hits = db.prepare("SELECT COUNT(*) c FROM request_logs WHERE zone_id=? AND cache_status='HIT'").get(z.id).c;
    const cachedBytes = db.prepare("SELECT COALESCE(SUM(bytes),0) b FROM request_logs WHERE zone_id=? AND cache_status='HIT'").get(z.id).b;
    return ok(res, { cache_stats: { cached_entries: s.entries, cached_bytes_disk: s.bytes, requests_total: total, requests_hit: hits, hit_ratio: total ? +(hits / total).toFixed(4) : 0, bytes_served_from_cache: cachedBytes, ...tiers, tiered_cache: { l1: 'memory (max ' + tiers.l1_max + ' entries)', l2: 'disk regional (data/cache/regional/)' } } });
  });

  // ---- Pools (load balancing) ----
  router.add('GET', '/api/zones/:id/pools', async ({ res, params, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    const pools = db.prepare('SELECT * FROM pools WHERE zone_id=? ORDER BY created_at').all(z.id);
    for (const p of pools) p.origins = db.prepare('SELECT * FROM pool_origins WHERE pool_id=? ORDER BY created_at').all(p.id);
    return ok(res, { pools });
  });
  router.add('POST', '/api/zones/:id/pools', async ({ req, res, params, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    let body; try { body = await readJson(req); } catch (e) { return fail(res, 400, 'invalid_json', e.message); }
    if (!body.name || !Array.isArray(body.origins) || !body.origins.length) return fail(res, 400, 'invalid_pool', 'name and a non-empty origins list are required.');
    const count = db.prepare('SELECT COUNT(*) c FROM pools WHERE zone_id=?').get(z.id).c;
    if (!checkQuota(res, z, 'pools', count)) return;
    const id = uid();
    db.prepare('INSERT INTO pools (id,zone_id,name,steering,enabled,check_interval,check_path,check_timeout,expected_status,created_at) VALUES (?,?,?,?,?,?,?,?,?,?)')
      .run(id, z.id, body.name, body.steering || 'round_robin', body.enabled === false ? 0 : 1, parseInt(body.check_interval ?? 60, 10), body.check_path || '/', parseInt(body.check_timeout ?? 5, 10), parseInt(body.expected_status ?? 200, 10), now());
    for (const o of body.origins) {
      db.prepare('INSERT INTO pool_origins (id,pool_id,host,port,protocol,weight,healthy,created_at) VALUES (?,?,?,?,?,?,?,?)')
        .run(uid(), id, o.host, parseInt(o.port ?? 80, 10), o.protocol || 'http', parseInt(o.weight ?? 1, 10), 1, now());
    }
    const pool = db.prepare('SELECT * FROM pools WHERE id=?').get(id);
    pool.origins = db.prepare('SELECT * FROM pool_origins WHERE pool_id=?').all(id);
    return ok(res, { pool }, 201);
  });
  router.add('PUT', '/api/zones/:id/pools/:poolId', async ({ req, res, params, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    let body; try { body = await readJson(req); } catch (e) { return fail(res, 400, 'invalid_json', e.message); }
    const updates = [], values = [];
    for (const f of ['name', 'steering', 'enabled', 'check_interval', 'check_path', 'check_timeout', 'expected_status']) {
      if (body[f] === undefined) continue;
      updates.push(f + '=?'); values.push(f === 'enabled' ? (body[f] ? 1 : 0) : body[f]);
    }
    if (updates.length) db.prepare('UPDATE pools SET ' + updates.join(',') + ' WHERE id=? AND zone_id=?').run(...values, params.poolId, z.id);
    const pool = db.prepare('SELECT * FROM pools WHERE id=? AND zone_id=?').get(params.poolId, z.id);
    if (!pool) return fail(res, 404, 'pool_not_found', 'Pool not found.');
    pool.origins = db.prepare('SELECT * FROM pool_origins WHERE pool_id=?').all(pool.id);
    return ok(res, { pool });
  });
  router.add('DELETE', '/api/zones/:id/pools/:poolId', async ({ res, params, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    db.prepare('DELETE FROM pool_origins WHERE pool_id=?').run(params.poolId);
    const info = db.prepare('DELETE FROM pools WHERE id=? AND zone_id=?').run(params.poolId, z.id);
    if (!info.changes) return fail(res, 404, 'pool_not_found', 'Pool not found.');
    return ok(res, { deleted: true });
  });

  // ---- Email routing ----
  router.add('GET', '/api/zones/:id/email-routing', async ({ res, params, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    return ok(res, { routes: db.prepare('SELECT * FROM email_routes WHERE zone_id=? ORDER BY created_at').all(z.id) });
  });
  router.add('POST', '/api/zones/:id/email-routing', async ({ req, res, params, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    let body; try { body = await readJson(req); } catch (e) { return fail(res, 400, 'invalid_json', e.message); }
    if (!body.address || !body.destination) return fail(res, 400, 'invalid_route', 'address and destination are required.');
    const id = uid();
    db.prepare('INSERT INTO email_routes (id,zone_id,address,destination,enabled,created_at) VALUES (?,?,?,?,?,?)')
      .run(id, z.id, body.address, body.destination, body.enabled === false ? 0 : 1, now());
    return ok(res, { route: db.prepare('SELECT * FROM email_routes WHERE id=?').get(id) }, 201);
  });
  router.add('DELETE', '/api/zones/:id/email-routing/:routeId', async ({ res, params, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    const info = db.prepare('DELETE FROM email_routes WHERE id=? AND zone_id=?').run(params.routeId, z.id);
    if (!info.changes) return fail(res, 404, 'route_not_found', 'Email route not found.');
    return ok(res, { deleted: true });
  });
  router.add('GET', '/api/zones/:id/email-routing/dns', async ({ res, params, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    // The inbound mail gateway host is a deployment fact, never a guess:
    // it must be set explicitly via INBOUND_MAIL_HOST. Until it is set,
    // the MX/SPF records are reported as not_configured with content null
    // — no placeholder (.example) is ever presented as a real record.
    const host = (process.env.INBOUND_MAIL_HOST || '').trim() || null;
    const configured = !!host;
    return ok(res, {
      zone: z.domain,
      inbound_mail_host: host,
      // SATU MX saja ke gateway inbound SB Cloud. Zoho harus tetap OFF
      // dari MX: mengaktifkan lagi MX Zoho (mx/mx2/mx3.zoho.com) akan
      // mencuri SEMUA mail masuk — forwarding ke Gmail maupun temp box
      // sama-sama berakhir di Zoho, bukan di SB Cloud.
      warning: 'Keep the domain MX pointed at the SB Cloud inbound gateway only. Re-enabling Zoho MX (mx.zoho.com) steals ALL inbound mail — Gmail forwarding and temp-box addresses alike will go to Zoho instead of SB Cloud.',
      required_records: [
        { type: 'MX', name: '@', content: configured ? '10 ' + host : null, status: configured ? 'configured' : 'not_configured', note: configured ? 'Point MX at the SB Cloud inbound mail gateway.' : 'INBOUND_MAIL_HOST is not set — set it to the real inbound mail gateway host (the server running the SB Cloud inbound SMTP listener, e.g. mail.' + z.domain + ') before using this record.' },
        { type: 'TXT', name: '@', content: configured ? 'v=spf1 a:' + host + ' ~all' : null, status: configured ? 'configured' : 'not_configured', note: configured ? 'SPF record authorising the inbound gateway to send forwarded mail.' : 'Depends on INBOUND_MAIL_HOST — set it first (see the MX record note).' },
        { type: 'TXT', name: '_dmarc', content: 'v=DMARC1; p=none; rua=mailto:dmarc@' + z.domain, status: 'configured', note: 'DMARC record.' },
      ],
      smtp_configured: !!(process.env.SMTP_HOST && process.env.SMTP_USER),
    });
  });
};
