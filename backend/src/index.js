// SB Cloud — main HTTP server: API + real reverse proxy + Pages + presigned objects.
// Proxy pipeline order (mandatory): ddos_l7 -> custom -> ratelimit -> managed -> bot.
// Then: Access check -> redirect -> cache rules -> transform -> config -> worker -> pool/origin -> cache -> log.
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { db, now, DATA_DIR } = require('./lib/db');
const { Router } = require('./lib/router');
const { ok, fail, readBody, matchPattern, ipHash } = require('./lib/util');
const { requireAuth, seedAdmin } = require('./lib/auth');
const { fetchOrigin } = require('./lib/origin');
const cacheLib = require('./lib/cache');
const waf = require('./lib/waf');
const acmeLib = require('./lib/acme');
const { startInboundSmtp } = require('./lib/inbound-smtp');
const features = require('./routes/features').helpers;
const { runWorker } = require('./lib/worker-runtime');
const { handleWsUpgrade } = require('./routes/do');
const tunnels = require('./routes/tunnels');
const pagesHelpers = require('./routes/pages').helpers;
const { verifyPresign } = require('./routes/storage').helpers;
const { setSecurityHeaders, applyCors, stripSecurityHeaders } = require('./lib/security-headers');

const PORT = parseInt(process.env.PORT || '3000', 10);

// ---- Router setup ----
const router = new Router();
require('./routes/auth')(router);
require('./routes/zones')(router);
require('./routes/tunnels')(router);
require('./routes/security')(router);
require('./routes/analytics')(router);
require('./routes/workers')(router);
require('./routes/pages')(router);
require('./routes/storage')(router);
require('./routes/do')(router);
require('./routes/misc')(router);
require('./routes/features')(router);

// ---- Pool health checks (real, per pool interval) ----
const poolLastCheck = new Map();
async function checkPools() {
  try {
    const pools = db.prepare('SELECT * FROM pools WHERE enabled=1').all();
    for (const pool of pools) {
      const last = poolLastCheck.get(pool.id) || 0;
      if (Date.now() - last < pool.check_interval * 1000) continue;
      poolLastCheck.set(pool.id, Date.now());
      const origins = db.prepare('SELECT * FROM pool_origins WHERE pool_id=?').all(pool.id);
      for (const o of origins) {
        let healthy = false, status = null, latencyMs = null;
        try {
          const t0 = Date.now();
          const r = await fetchOrigin({ protocol: o.protocol, host: o.host, port: o.port, path: pool.check_path || '/', method: 'GET', headers: {}, sslMode: 'Full', timeoutMs: (pool.check_timeout || 5) * 1000 });
          status = r.status;
          latencyMs = Date.now() - t0;
          healthy = r.status === (pool.expected_status || 200);
        } catch { healthy = false; }
        db.prepare('UPDATE pool_origins SET healthy=?, last_check=?, last_status=? WHERE id=?').run(healthy ? 1 : 0, now(), status, o.id);
        features.recordRouteLatency('pool:' + pool.id + ':' + o.host + ':' + o.port, latencyMs, status, healthy);
      }
    }
  } catch (e) { console.error('[pools] health check error', e.message); }
}
setInterval(checkPools, 10000).unref();
setImmediate(checkPools);

// ---- Round-robin state ----
const rrIndex = new Map();
function pickOrigin(pool) {
  const origins = db.prepare('SELECT * FROM pool_origins WHERE pool_id=? ORDER BY created_at').all(pool.id);
  const healthy = origins.filter((o) => o.healthy);
  const candidates = healthy.length ? healthy : origins;
  if (!candidates.length) return null;
  if (pool.steering === 'weighted') {
    const total = candidates.reduce((s, o) => s + (o.weight || 1), 0);
    let r = Math.random() * total;
    for (const o of candidates) { r -= (o.weight || 1); if (r <= 0) return o; }
    return candidates[candidates.length - 1];
  }
  const idx = (rrIndex.get(pool.id) || 0) % candidates.length;
  rrIndex.set(pool.id, idx + 1);
  return candidates[idx];
}

// ---- Helpers ----
function clientIp(req) {
  const xff = req.headers['x-forwarded-for'];
  const raw = (xff ? String(xff).split(',')[0].trim() : req.socket.remoteAddress) || '';
  return raw.replace(/^::ffff:/, '');
}
function logRequest(entry) {
  try {
    db.prepare(`INSERT INTO request_logs (ts,zone_id,host,path,method,status,bytes,cache_status,ip_hash,user_agent,rule_action,latency_ms,country,bot_score,edge_id)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
      entry.ts, entry.zone_id, entry.host, entry.path, entry.method, entry.status, entry.bytes,
      entry.cache_status, entry.ip_hash, (entry.user_agent || '').slice(0, 500), entry.rule_action || 'allow',
      entry.latency_ms, entry.country || 'XX', entry.bot_score ?? null, entry.edge_id || null);
  } catch (e) { console.error('[log] failed', e.message); }
}
function findZoneBySlug(slug) {
  let z = db.prepare('SELECT * FROM zones WHERE id=?').get(slug);
  if (z) return z;
  const domain = slug.replace(/-/g, '.');
  z = db.prepare('SELECT * FROM zones WHERE domain=?').get(domain);
  if (z) return z;
  // slug may contain dashes that were originally dashes in domain (rare); try suffix match
  const all = db.prepare('SELECT * FROM zones').all();
  return all.find((zone) => zone.domain.replace(/\./g, '-') === slug) || null;
}
function findZoneByHost(host) {
  const h = String(host || '').split(':')[0].toLowerCase();
  return db.prepare('SELECT * FROM zones WHERE domain=?').get(h) || null;
}
const CACHEABLE_EXTS = new Set(['css', 'js', 'mjs', 'png', 'jpg', 'jpeg', 'gif', 'webp', 'svg', 'ico', 'woff', 'woff2', 'ttf', 'otf', 'eot', 'mp4', 'webm', 'mp3', 'pdf', 'zip', 'xml', 'txt', 'avif', 'json'.length ? 'json' : '']);
CACHEABLE_EXTS.delete('json'); // html/json are NOT cached by default

function isCacheableExtension(pathname) {
  const ext = pathname.split('.').pop().toLowerCase();
  if (!ext || ext === pathname.toLowerCase()) return false;
  if (ext === 'html' || ext === 'htm' || ext === 'json') return false;
  return CACHEABLE_EXTS.has(ext);
}

function sendBlock(res, code, message) {
  const body = '<!doctype html><html><head><meta charset="utf-8"><title>SB Cloud</title></head><body><h1>' + code + '</h1><p>' + message + '</p><p>Blocked by SB Cloud.</p></body></html>';
  res.writeHead(code, { 'Content-Type': 'text/html', 'Content-Length': Buffer.byteLength(body) });
  res.end(body);
}

// ---- Proxy ----
async function handleProxy(req, res, zone, proxyPath) {
  const started = Date.now();
  const url = new URL(req.url, 'http://localhost');
  const decodeSafe = (s) => { try { return decodeURIComponent(s); } catch { return s; } };
  const pathname = decodeSafe(proxyPath || url.pathname);
  const query = decodeSafe(url.search);
  const ip = clientIp(req);
  const host = req.headers['host'] || zone.domain;
  const country = req.headers['cf-ipcountry'] || 'XX';
  const userAgent = req.headers['user-agent'] || '';
  const reqInfo = { path: pathname, query, method: req.method, host, ip, country, userAgent, headers: req.headers, cookie: req.headers['cookie'] || '' };
  reqInfo.hasClearance = waf.hasClearance(req);
  // Heuristic bot score 1-99 (99 = almost certainly human), stored in the log.
  reqInfo.botScore = waf.botScore99(reqInfo);
  const edge = features.fastestEdge();
  const edgeId = edge ? edge.id : null;
  const cfRay = crypto.randomBytes(8).toString('hex') + '-' + crypto.randomBytes(4).toString('hex');
  let ruleAction = 'allow';
  let cacheStatus = 'DYNAMIC';

  const finish = (status, bytes, action, cache) => {
    logRequest({ ts: now(), zone_id: zone.id, host, path: pathname, method: req.method, status, bytes, cache_status: cache || cacheStatus, ip_hash: ipHash(ip), user_agent: userAgent, rule_action: action || ruleAction, latency_ms: Date.now() - started, country, bot_score: reqInfo.botScore, edge_id: edgeId });
  };

  // 1) DDoS L7 (basic single-node burst detection) + temporary auto-bans.
  const ban = waf.isIpBanned(zone.id, ip);
  if (ban) {
    ruleAction = 'ddos_l7_block:auto-ban';
    finish(403, 0, ruleAction);
    res.setHeader('Retry-After', String(Math.max(1, Math.ceil((ban.expires_at - Date.now()) / 1000))));
    return sendBlock(res, 403, 'This IP is temporarily banned on this zone (auto-ban after repeated rate-limit / burst abuse). Try again shortly.');
  }
  const ddos = waf.ddosCheck(ip);
  if (ddos.blocked) {
    ruleAction = 'ddos_l7_block';
    finish(403, 0, ruleAction);
    res.setHeader('Retry-After', String(ddos.retryAfter || 60));
    return sendBlock(res, 403, 'Too many requests from this IP (basic single-node DDoS protection). Try again shortly.');
  }

  // Challenge solved: the challenge page redirects here with
  // ?sb_challenge=solved (or the X-SB-Challenge header from an older
  // cached page). Set the clearance cookie and continue; a query-param
  // solve redirects to the clean URL so the token never stays in the bar.
  const challengeSolved = req.headers['x-sb-challenge'] === 'solved' || url.searchParams.get('sb_challenge') === 'solved';
  if (challengeSolved && !reqInfo.hasClearance) {
    res.setHeader('Set-Cookie', waf.clearanceCookie());
    reqInfo.hasClearance = true;
    if (url.searchParams.get('sb_challenge') === 'solved') {
      url.searchParams.delete('sb_challenge');
      const clean = url.pathname + (url.searchParams.toString() ? '?' + url.searchParams.toString() : '');
      res.writeHead(302, { Location: clean });
      finish(302, 0, 'challenge_solved');
      return res.end();
    }
  }

  // IP Access Rules (Allow skips remaining WAF stages; Block/Challenge act immediately)
  const ipRules = db.prepare('SELECT * FROM ip_rules WHERE zone_id=?').all(zone.id);
  let ipAllow = false;
  for (const r of ipRules) {
    if (waf.cidrContains(r.value, ip)) {
      if (r.action === 'Allow') { ipAllow = true; break; }
      if (r.action === 'Block') {
        ruleAction = 'ip_block';
        finish(403, 0, ruleAction);
        return sendBlock(res, 403, 'Your IP is blocked by an IP Access Rule.');
      }
      if (r.action === 'Challenge' && !waf.hasClearance(req)) {
        ruleAction = 'ip_challenge';
        finish(403, 0, ruleAction);
        res.writeHead(403, { 'Content-Type': 'text/html' });
        return res.end(waf.challengePage('Please complete this browser check to continue.', req.url));
      }
    }
  }

  if (!ipAllow) {
    // 2) Custom rules
    const customs = db.prepare('SELECT * FROM custom_rules WHERE zone_id=? AND enabled=1 ORDER BY position, created_at').all(zone.id);
    let skipped = false;
    for (const rule of customs) {
      if (waf.evalCustomRule(rule, reqInfo)) {
        if (rule.action === 'Block') {
          ruleAction = 'custom_block:' + rule.name;
          finish(403, 0, ruleAction);
          return sendBlock(res, 403, 'Blocked by custom rule: ' + rule.name);
        }
        if (rule.action === 'Managed Challenge' && !waf.hasClearance(req)) {
          ruleAction = 'custom_challenge:' + rule.name;
          finish(403, 0, ruleAction);
          res.writeHead(403, { 'Content-Type': 'text/html' });
          return res.end(waf.challengePage('Blocked by custom rule: ' + rule.name, req.url));
        }
        if (rule.action === 'Log') { ruleAction = 'custom_log:' + rule.name; }
        if (rule.action === 'Skip') { skipped = true; break; }
      }
    }
    if (!skipped) {
      // 3) Rate limiting
      const rls = db.prepare('SELECT * FROM ratelimits WHERE zone_id=? AND enabled=1').all(zone.id);
      for (const rl of rls) {
        if (matchPattern(rl.path_pattern, pathname)) {
          const check = waf.rateCheck(rl.zone_id + ':' + rl.path_pattern + ':' + ip, rl.limit_count, rl.period_seconds);
          if (!check.allowed) {
            waf.recordRateLimitHit(rl.zone_id, ip);
            ruleAction = 'ratelimit:' + rl.name;
            finish(429, 0, ruleAction);
            res.writeHead(429, { 'Content-Type': 'application/json', 'Retry-After': String(rl.period_seconds) });
            return res.end(JSON.stringify({ ok: false, error: { code: 'rate_limited', message: 'Rate limit exceeded (' + rl.limit_count + ' requests per ' + rl.period_seconds + 's). Retry after ' + rl.period_seconds + ' seconds.' } }));
          }
        }
      }
      // 4) Managed rules (ModSecurity CRS-style replacements)
      const toggles = db.prepare('SELECT * FROM managed_rulesets WHERE zone_id=?').all(zone.id);
      const disabled = new Set(toggles.filter((t) => !t.enabled).map((t) => t.ruleset));
      const hits = waf.evalManaged(reqInfo).filter((h) => !disabled.has(h));
      if (hits.length) {
        ruleAction = 'managed_block:' + hits.join(',');
        finish(403, 0, ruleAction);
        return sendBlock(res, 403, 'Blocked by managed ruleset (' + hits.join(', ') + '). This is a ModSecurity CRS-style replacement, not the Cloudflare Managed Ruleset.');
      }
      // 5) Bot check
      const underAttack = !!zone.under_attack;
      const botFight = !!zone.bot_fight;
      if ((underAttack || (botFight && waf.botScore(reqInfo) >= 40)) && !waf.hasClearance(req)) {
        ruleAction = underAttack ? 'bot_under_attack' : 'bot_challenge';
        // JS challenge: a solved challenge sets the clearance cookie on the next request.
        // The challenge page fetches the same URL with X-SB-Challenge header; accept that as solved.
        if (req.headers['x-sb-challenge'] === 'solved') {
          res.setHeader('Set-Cookie', waf.clearanceCookie());
          // fall through to origin after setting clearance
        } else {
          finish(403, 0, ruleAction);
          res.writeHead(403, { 'Content-Type': 'text/html' });
          return res.end(waf.challengePage(underAttack ? 'This site is under attack. Please complete this browser check.' : 'Automated traffic detected (heuristic bot score). Please complete this browser check.', req.url));
        }
      }
    }
  }

  // Waiting Room: when concurrent visitors exceed max_concurrent, the
  // visitor joins a FIFO queue (503 waiting page + queue token cookie)
  // instead of overloading the origin. Admitted requests are counted
  // in-flight and released on response finish/close.
  if (!features.waitingRoomEnter(req, res, zone)) {
    finish(503, 0, 'waiting_room_queued', 'DYNAMIC');
    return;
  }

  // Zero Trust Access check (before origin)
  const accessApp = db.prepare('SELECT * FROM access_apps WHERE hostname=? AND ? LIKE path_prefix || \'%\'').get(host.split(':')[0].toLowerCase(), pathname)
    || db.prepare('SELECT * FROM access_apps WHERE hostname=?').all(host.split(':')[0].toLowerCase()).find((a) => pathname.startsWith(a.path_prefix));
  if (accessApp) {
    const user = requireAuth(req);
    const allowed = user && db.prepare('SELECT 1 FROM access_policies WHERE app_id=? AND email=?').get(accessApp.id, user.email);
    if (!allowed) {
      const next = encodeURIComponent(req.url);
      res.writeHead(302, { Location: '/access/login?next=' + next });
      finish(302, 0, 'access_redirect');
      return res.end();
    }
  }

  // Rules order: redirect -> cache rules -> transform -> config
  const redirects = db.prepare('SELECT * FROM redirect_rules WHERE zone_id=? AND enabled=1').all(zone.id);
  for (const r of redirects) {
    if (matchPattern(r.pattern, pathname)) {
      const target = r.target.replace(/\$1/g, pathname);
      res.writeHead(r.status, { Location: target });
      finish(r.status, 0, 'redirect', 'DYNAMIC');
      return res.end();
    }
  }
  const configs = db.prepare('SELECT * FROM config_rules WHERE zone_id=? AND enabled=1').all(zone.id);
  let sslMode = zone.ssl_mode;
  let cacheLevel = 'standard';
  for (const c of configs) {
    if (matchPattern(c.pattern, pathname)) {
      if (c.ssl_mode) sslMode = c.ssl_mode;
      if (c.cache_level) cacheLevel = c.cache_level;
    }
  }
  const cacheRules = db.prepare('SELECT * FROM cache_rules WHERE zone_id=? AND enabled=1').all(zone.id);
  let cacheBypass = false;
  let cacheTtlOverride = null;
  for (const cr of cacheRules) {
    if (matchPattern(cr.pattern, pathname)) {
      if (cr.action === 'bypass') cacheBypass = true;
      if (cr.ttl_seconds) cacheTtlOverride = cr.ttl_seconds;
    }
  }
  const transforms = db.prepare('SELECT * FROM transform_rules WHERE zone_id=? AND enabled=1').all(zone.id);
  const reqHeaders = { ...req.headers };
  delete reqHeaders['host'];
  delete reqHeaders['connection'];
  for (const t of transforms) {
    if (t.phase !== 'request') continue;
    const name = t.header_name.toLowerCase();
    if (t.operation === 'remove') delete reqHeaders[name];
    else if (t.operation === 'set') reqHeaders[name] = t.header_value || '';
  }

  // Workers run before origin. A worker only runs for zones owned by the
  // same account (or for any zone when the worker is owned by an admin);
  // legacy rows with no owner run as before (see SPEC.md).
  const adminIds = new Set(db.prepare("SELECT id FROM users WHERE role='admin'").all().map((r) => r.id));
  const workers = db.prepare('SELECT * FROM workers WHERE enabled=1').all();
  for (const w of workers) {
    if (w.owner_id && zone.owner_id && w.owner_id !== zone.owner_id && !adminIds.has(w.owner_id)) continue;
    const routes = JSON.parse(w.routes || '[]');
    for (const pattern of routes) {
      let routeHost, routePath;
      if (pattern.startsWith('/')) { routeHost = '*'; routePath = pattern; }
      else if (pattern.includes('/')) { routeHost = pattern.split('/')[0]; routePath = '/' + pattern.split('/').slice(1).join('/'); }
      else { routeHost = '*'; routePath = pattern; }
      const hostOk = routeHost === '*' || matchPattern(routeHost, host.split(':')[0]);
      const pathOk = matchPattern(routePath, pathname);
      if (hostOk && pathOk) {
        try {
          const body = req.method === 'GET' || req.method === 'HEAD' ? null : await readBody(req);
          const result = await runWorker(w, { method: req.method, url: 'https://' + host + pathname + query, headers: req.headers, body: body ? body.toString('utf8') : null });
          const out = Buffer.from(result.body || '');
          // A worker must not override the server's security headers.
          res.writeHead(result.status, { ...stripSecurityHeaders({ ...result.headers }), 'CF-Ray': cfRay, 'CF-Cache-Status': 'DYNAMIC' });
          finish(result.status, out.length, 'worker:' + w.name, 'DYNAMIC');
          return res.end(out);
        } catch (e) {
          finish(500, 0, 'worker_error:' + w.name, 'DYNAMIC');
          return fail(res, 500, 'worker_error', 'Worker ' + w.name + ' failed: ' + (e.message || e));
        }
      }
    }
  }

  // Cache lookup (GET only, by extension, unless bypassed)
  const cacheableExt = isCacheableExtension(pathname);
  // Tunnel origins are never cached: the control behind the tunnel is
  // dynamic (dashboard + API), and a cached tunnel response could go
  // stale after a PaaS redeploy with no purge on that side.
  const canCache = !cacheBypass && cacheLevel !== 'bypass' && cacheableExt && zone.origin_protocol !== 'tunnel';
  if (req.method === 'GET' && canCache) {
    const hit = cacheLib.get('GET', host, pathname + query);
    if (hit) {
      const headers = { ...stripSecurityHeaders({ ...hit.headers }), 'CF-Ray': cfRay, 'CF-Cache-Status': 'HIT', 'X-SB-Cache-Tier': hit.tier || 'l2' };
      delete headers['content-length'];
      res.writeHead(hit.status, headers);
      finish(hit.status, hit.body.length, ruleAction, 'HIT');
      return res.end(hit.body);
    }
  }

  // Origin selection: pool (if any enabled) else zone origin.
  // Try each pool candidate in order until one answers (failover on connection
  // errors); the health-check loop keeps the healthy flags fresh in between.
  const pools = db.prepare('SELECT * FROM pools WHERE zone_id=? AND enabled=1 ORDER BY created_at').all(zone.id);
  let candidates = [{ protocol: zone.origin_protocol, host: zone.origin_host, port: zone.origin_port }];
  if (pools.length) {
    const origins = db.prepare('SELECT * FROM pool_origins WHERE pool_id=? ORDER BY created_at').all(pools[0].id);
    const healthy = origins.filter((o) => o.healthy);
    const list = healthy.length ? healthy : origins;
    if (list.length) {
      // Rotate starting point round-robin / weighted for steering, keep order after it.
      const first = pickOrigin(pools[0]);
      const ordered = first ? [first, ...list.filter((o) => o.id !== first.id)] : list;
      candidates = ordered.map((o) => ({ protocol: o.protocol, host: o.host, port: o.port }));
    }
  }

  const body = (req.method === 'GET' || req.method === 'HEAD') ? null : await readBody(req);
  const fwdHeaders = { ...reqHeaders, 'CF-Connecting-IP': ip, 'X-Forwarded-For': ip };
  if (body && body.length && !fwdHeaders['content-length']) fwdHeaders['content-length'] = String(body.length);
  let originRes = null;
  let lastError = null;
  let usedOrigin = null;
  let originStarted = 0;
  if (zone.origin_protocol === 'tunnel') {
    // Tunnel origin: the request is forwarded over the agent's WebSocket
    // instead of a direct TCP connection to a host:port. Pools do not
    // apply to tunnel zones (the tunnel id is the origin). The zone's
    // public hostname is forwarded as Host so the control behind the
    // tunnel sees it (for /p/ proxy paths the incoming Host is the
    // SB Cloud host itself, which would be meaningless to the origin).
    fwdHeaders['Host'] = zone.domain;
    originStarted = Date.now();
    try {
      originRes = await tunnels.tunnelRequest(zone.origin_host, { method: req.method, path: pathname + query, headers: fwdHeaders, body, timeoutMs: 15000 });
      usedOrigin = { protocol: 'tunnel', host: zone.origin_host, port: 0 };
    } catch (e) {
      lastError = e;
    }
  } else {
    for (const origin of candidates) {
      fwdHeaders['Host'] = origin.host + (origin.port && ![80, 443].includes(origin.port) ? ':' + origin.port : '');
      try {
        originStarted = Date.now();
        originRes = await fetchOrigin({ protocol: sslMode === 'Flexible' ? 'http' : origin.protocol, host: origin.host, port: origin.port, path: pathname + query, method: req.method, headers: fwdHeaders, body, sslMode, timeoutMs: 15000 });
        usedOrigin = origin;
        break;
      } catch (e) {
        if (e.code === 'SSL_526') { lastError = e; break; } // cert failure is not a failover case
        lastError = e; // connection error: try the next candidate
      }
    }
  }
  if (usedOrigin) {
    const key = pools.length
      ? 'pool:' + pools[0].id + ':' + usedOrigin.host + ':' + usedOrigin.port
      : 'zone:' + zone.id;
    features.recordRouteLatency(key, Date.now() - originStarted, originRes.status, true);
  }
  if (!originRes) {
    const e = lastError || new Error('origin unreachable');
    if (e.code === 'SSL_526') {
      finish(526, 0, ruleAction, 'DYNAMIC');
      return sendBlock(res, 526, 'Invalid SSL certificate at origin (Full Strict mode). The origin certificate could not be validated.');
    }
    if (e.code === 'tunnel_timeout') {
      console.error('[tunnel] tunnel_timeout zone=' + zone.domain);
      finish(504, 0, ruleAction, 'DYNAMIC');
      return sendBlock(res, 504, 'Gateway timeout: the tunnel agent is connected but the origin did not answer within 15 seconds.');
    }
    if (e.code === 'tunnel_unavailable' || e.code === 'tunnel_closed') {
      console.error('[tunnel] ' + e.code + ' zone=' + zone.domain);
      finish(502, 0, ruleAction, 'DYNAMIC');
      return sendBlock(res, 502, 'Bad gateway: the tunnel agent for this zone is not connected.');
    }
    if (e.code === 'tunnel_overloaded') {
      console.error('[tunnel] tunnel_overloaded zone=' + zone.domain);
      finish(503, 0, ruleAction, 'DYNAMIC');
      return sendBlock(res, 503, 'Service unavailable: too many requests in flight on this tunnel (max 100). Try again shortly.');
    }
    finish(502, 0, ruleAction, 'DYNAMIC');
    return sendBlock(res, 502, 'Bad gateway: origin could not be reached (' + e.message + ').');
  }

  // Transform response headers
  const outHeaders = { ...originRes.headers };
  for (const t of transforms) {
    if (t.phase !== 'response') continue;
    const name = t.header_name.toLowerCase();
    if (t.operation === 'remove') delete outHeaders[name];
    else if (t.operation === 'set') outHeaders[name] = t.header_value || '';
  }
  // The origin must not override the server's security headers (a hostile
  // or misconfigured origin could otherwise weaken the site's CSP/HSTS).
  stripSecurityHeaders(outHeaders);
  const settings = db.prepare('SELECT * FROM cache_settings WHERE zone_id=?').get(zone.id);
  if (settings && settings.browser_ttl) {
    outHeaders['cache-control'] = 'public, max-age=' + settings.browser_ttl;
  }

  // Store in cache when eligible
  let status = 'MISS';
  if (req.method === 'GET' && canCache && cacheLib.isCacheable(req, originRes.headers, originRes.status)) {
    const ttl = cacheTtlOverride || settings?.edge_ttl || cacheLib.edgeTtlFor(originRes.status);
    if (ttl > 0) {
      cacheLib.put('GET', host, pathname + query, originRes.status, originRes.headers, originRes.body, ttl);
      // store url for purge-by-URL matching
      try {
        const key = cacheLib.cacheKey('GET', host, pathname + query);
        const metaPath = cacheLib.metaPath(key);
        const meta = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
        meta.url = 'https://' + host + pathname + query;
        meta.urlPath = pathname + query;
        fs.writeFileSync(metaPath, JSON.stringify(meta));
      } catch {}
    }
    status = 'MISS';
  } else if (!canCache) {
    status = cacheBypass ? 'BYPASS' : 'DYNAMIC';
  } else {
    status = 'MISS';
  }
  cacheStatus = status;
  outHeaders['CF-Ray'] = cfRay;
  outHeaders['CF-Cache-Status'] = status;
  delete outHeaders['content-length'];
  res.writeHead(originRes.status, outHeaders);
  finish(originRes.status, originRes.body.length, ruleAction, status);
  return res.end(originRes.body);
}

// ---- Pages serving ----
const MIME = { html: 'text/html', css: 'text/css', js: 'application/javascript', mjs: 'application/javascript', json: 'application/json', png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', gif: 'image/gif', svg: 'image/svg+xml', ico: 'image/x-icon', txt: 'text/plain', webp: 'image/webp', woff: 'font/woff', woff2: 'font/woff2', pdf: 'application/pdf', xml: 'application/xml' };
function servePage(req, res, pageName, subPath) {
  // User-published content runs on this origin: user-content CSP (the
  // publisher's own inline scripts are allowed — it is their page) and
  // the deployment's own _headers may not override security headers.
  setSecurityHeaders(res, { userContent: true });
  const page = db.prepare('SELECT * FROM pages WHERE name=?').get(pageName);
  if (!page) { res.writeHead(404, { 'Content-Type': 'text/plain' }); return res.end('Page not found.'); }
  const dep = db.prepare('SELECT * FROM page_deployments WHERE page_id=? ORDER BY created_at DESC LIMIT 1').get(page.id);
  if (!dep) { res.writeHead(404, { 'Content-Type': 'text/plain' }); return res.end('No deployments for this page yet.'); }
  const dir = pagesHelpers.deploymentDir(pageName, dep.id);
  // _redirects
  const redirects = pagesHelpers.parseRedirects(dir);
  for (const r of redirects) {
    if (matchPattern(r.from, subPath) || matchPattern(r.from, '/' + subPath)) {
      res.writeHead(r.status, { Location: r.to });
      return res.end();
    }
  }
  // Path containment: the resolved file must stay inside the deployment
  // directory (a crafted subPath like ../../data/sbcloud.db must not
  // escape), and a symlink inside the deployment must not point outside it.
  const dirResolved = path.resolve(dir);
  let filePath = path.resolve(dir, subPath || 'index.html');
  if (filePath !== dirResolved && !filePath.startsWith(dirResolved + path.sep)) { res.writeHead(404, { 'Content-Type': 'text/plain' }); return res.end('Not found.'); }
  if (fs.existsSync(filePath) && fs.statSync(filePath).isDirectory()) filePath = path.join(filePath, 'index.html');
  if (!fs.existsSync(filePath)) { res.writeHead(404, { 'Content-Type': 'text/plain' }); return res.end('Not found.'); }
  try {
    const real = fs.realpathSync(filePath);
    if (real !== dirResolved && !real.startsWith(dirResolved + path.sep)) { res.writeHead(404, { 'Content-Type': 'text/plain' }); return res.end('Not found.'); }
    filePath = real;
  } catch {}
  const ext = filePath.split('.').pop().toLowerCase();
  const headers = { 'Content-Type': MIME[ext] || 'application/octet-stream' };
  for (const h of pagesHelpers.parseHeaders(dir)) {
    if (matchPattern(h.path, '/' + subPath)) Object.assign(headers, h.headers);
  }
  stripSecurityHeaders(headers);
  const data = fs.readFileSync(filePath);
  res.writeHead(200, { ...headers, 'Content-Length': data.length });
  return res.end(data);
}

// ---- Access login page ----
function accessLoginPage(req, res) {
  // Inline <style> on this page: relaxed CSP (style only, no inline script).
  setSecurityHeaders(res, { relaxed: true });
  const url = new URL(req.url, 'http://localhost');
  const next = url.searchParams.get('next') || '/';
  const html = `<!doctype html><html><head><meta charset="utf-8"><title>SB Cloud Access — Sign in</title>
<style>body{font-family:system-ui,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;background:#111827;color:#f9fafb}form{background:#1f2937;padding:32px;border-radius:12px;width:320px}input{width:100%;padding:10px;margin:8px 0;border-radius:6px;border:1px solid #374151;background:#111827;color:#fff;box-sizing:border-box}button{width:100%;padding:10px;background:#f97316;border:0;border-radius:6px;color:#fff;font-weight:600;cursor:pointer}</style></head>
<body><form method="post" action="/api/auth/login?next=${encodeURIComponent(next)}"><h1>SB Cloud Access</h1><p>This application is protected. Sign in with an allowed email.</p><input name="email" type="email" placeholder="Email" required><input name="password" type="password" placeholder="Password" required><button type="submit">Sign in</button></form></body></html>`;
  res.writeHead(200, { 'Content-Type': 'text/html', 'Content-Length': Buffer.byteLength(html) });
  res.end(html);
}

// ---- Dashboard static files (served from /) ----
// Cache-busting untuk aset dashboard di balik CDN (mis. Cloudflare):
// origin sebelumnya tidak mengirim Cache-Control sama sekali, jadi CDN
// meng-cache /app.js berjam-jam (default 4 jam) dan redeploy tidak sampai
// ke browser sampai cache kedaluwarsa — halaman #/tunnels "tidak
// ditemukan" padahal backend sudah baru. Perbaikan:
//  - index.html disajikan dengan `Cache-Control: no-cache` (browser/CDN
//    selalu revalidasi), dan URL aset di dalamnya diberi query versi
//    ?v=<12 hex pertama sha256 isi file> yang berubah setiap isi file
//    berubah — URL baru = kunci cache baru di browser maupun CDN.
//  - /app.js dan /styles.css disajikan dengan `public, max-age=31536000,
//    immutable`: aman karena URL-nya berversi; file lama tidak pernah
//    disajikan untuk URL baru.
// Versi dihitung dari isi file (di-cache per mtime+size, jadi tetap benar
// bila file berubah tanpa restart proses).
const DASHBOARD_DIR = path.join(__dirname, '..', '..', 'dashboard');
const DASHBOARD_FILES = {
  '/': { file: 'index.html', type: 'text/html' },
  '/index.html': { file: 'index.html', type: 'text/html' },
  '/app.js': { file: 'app.js', type: 'application/javascript' },
  '/styles.css': { file: 'styles.css', type: 'text/css' },
};
const assetVersionCache = new Map(); // file -> {mtimeMs, size, version}
function assetVersion(file) {
  try {
    const filePath = path.join(DASHBOARD_DIR, file);
    const st = fs.statSync(filePath);
    const hit = assetVersionCache.get(file);
    if (hit && hit.mtimeMs === st.mtimeMs && hit.size === st.size) return hit.version;
    const version = crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex').slice(0, 12);
    assetVersionCache.set(file, { mtimeMs: st.mtimeMs, size: st.size, version });
    return version;
  } catch { return ''; }
}
function versionedAssetUrl(file) {
  const v = assetVersion(file);
  return v ? file + '?v=' + v : file;
}
function serveDashboard(req, res, pathname) {
  const entry = DASHBOARD_FILES[pathname];
  if (!entry || req.method !== 'GET') return false;
  const filePath = path.join(DASHBOARD_DIR, entry.file);
  if (!fs.existsSync(filePath)) return false;
  let data = fs.readFileSync(filePath);
  const headers = { 'Content-Type': entry.type, 'Content-Length': data.length };
  if (entry.file === 'index.html') {
    // Sisipkan URL aset berversi ke HTML yang disajikan (file di disk tetap
    // memakai URL polos — versi dihitung dari isi file saat ini).
    let html = data.toString('utf8');
    html = html.replace('src="app.js"', 'src="' + versionedAssetUrl('app.js') + '"');
    html = html.replace('href="styles.css"', 'href="' + versionedAssetUrl('styles.css') + '"');
    data = Buffer.from(html, 'utf8');
    headers['Content-Length'] = data.length;
    headers['Cache-Control'] = 'no-cache';
  } else {
    headers['Cache-Control'] = 'public, max-age=31536000, immutable';
  }
  res.writeHead(200, headers);
  res.end(data);
  return true;
}

// ---- Server ----
const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://localhost');
    const pathname = url.pathname;
    const host = (req.headers['host'] || '').split(':')[0].toLowerCase();

    // Security headers on every response + strict CORS (see
    // backend/src/lib/security-headers.js). Pages served later in this
    // handler may relax the CSP for their own content (see servePage).
    setSecurityHeaders(res);
    applyCors(req, res);
    if (req.method === 'OPTIONS' && pathname.startsWith('/api/')) {
      // CORS preflight: 204 with the CORS headers above (only present when
      // the Origin is allowlisted; otherwise the browser blocks the call).
      res.writeHead(204);
      return res.end();
    }

    // Tunnel zones own their hostname completely: when the Host matches a
    // tunnel zone, the request is proxied through the tunnel BEFORE any
    // SB Cloud built-in handler runs. Without this, /health would answer
    // SB Cloud's own health and /api/* would hit SB Cloud's API router
    // instead of the PaaS control behind the tunnel (the PaaS dashboard
    // and its /api/auth/status live behind the tunnel, and the tunnel
    // spec requires GET /health on the zone host to answer the PaaS
    // health JSON). Non-tunnel zones keep the existing precedence
    // (dashboard/API first). The ACME challenge path stays with SB
    // Cloud: a tunnel zone's own certificate still validates here.
    if (!pathname.startsWith('/.well-known/acme-challenge/')) {
      const tunnelZone = findZoneByHost(host);
      if (tunnelZone && tunnelZone.origin_protocol === 'tunnel') {
        return handleProxy(req, res, tunnelZone, null);
      }
    }

    if (pathname === '/health' || pathname === '/api/health') {
      return ok(res, { ok: true, service: 'sb-cloud', version: '0.1.0' });
    }
    // ACME HTTP-01 challenge: served for ANY host, before zone/host
    // matching, so Let's Encrypt / Pebble validation can reach it.
    // Tokens only exist while an order is pending (acme_challenges table).
    if (pathname.startsWith('/.well-known/acme-challenge/')) {
      const token = decodeURIComponent(pathname.slice('/.well-known/acme-challenge/'.length).split('/')[0] || '');
      const ch = token ? acmeLib.getChallenge(token) : null;
      if (!ch) return fail(res, 404, 'challenge_not_found', 'No pending ACME challenge for this token.');
      res.writeHead(200, { 'Content-Type': 'text/plain', 'Content-Length': Buffer.byteLength(ch.key_auth) });
      return res.end(ch.key_auth);
    }
    // Dashboard (/) takes precedence over the host-based proxy: opening
    // the server root in a browser shows the dashboard, not a zone.
    if (serveDashboard(req, res, pathname)) return;
    if (pathname === '/access/login' && req.method === 'GET') return accessLoginPage(req, res);
    if (pathname === '/access/login' && req.method === 'POST') {
      // handled by /api/auth/login with ?next redirect below
    }

    // Presigned object download: /o/:bucket/:key?token=...
    if (pathname.startsWith('/o/')) {
      const parts = pathname.slice(3).split('/');
      const bucketName = decodeURIComponent(parts[0]);
      const key = decodeURIComponent(parts.slice(1).join('/'));
      const token = url.searchParams.get('token');
      const bucket = db.prepare('SELECT * FROM buckets WHERE name=?').get(bucketName);
      if (!bucket) return fail(res, 404, 'bucket_not_found', 'Bucket not found.');
      if (!bucket.is_public) {
        const v = token ? verifyPresign(token) : null;
        if (!v || v.bucketId !== bucket.id || v.key !== key) return fail(res, 403, 'forbidden', 'This object requires a valid presigned token (or make the bucket public).');
      }
      const row = db.prepare('SELECT * FROM objects WHERE bucket_id=? AND key=?').get(bucket.id, key);
      if (!row) return fail(res, 404, 'object_not_found', 'Object not found.');
      const file = path.join(DATA_DIR, 'objects', row.id);
      if (!fs.existsSync(file)) return fail(res, 404, 'object_not_found', 'Object data missing on disk.');
      const data = fs.readFileSync(file);
      res.writeHead(200, { 'Content-Type': row.content_type || 'application/octet-stream', 'Content-Length': data.length, ETag: '"' + row.etag + '"' });
      return res.end(data);
    }

    // Pages: /sites/:name/* and custom domains
    if (pathname.startsWith('/sites/')) {
      const parts = pathname.slice(7).split('/');
      const name = decodeURIComponent(parts[0]);
      const sub = parts.slice(1).join('/') || 'index.html';
      return servePage(req, res, name, sub);
    }
    const pageDomain = db.prepare('SELECT * FROM page_domains WHERE domain=?').get(host);
    if (pageDomain && !pathname.startsWith('/api/') && !pathname.startsWith('/p/')) {
      const page = db.prepare('SELECT * FROM pages WHERE id=?').get(pageDomain.page_id);
      if (page) return servePage(req, res, page.name, pathname.slice(1) || 'index.html');
    }

    // Proxy: /p/:zoneSlug/*
    if (pathname.startsWith('/p/')) {
      const parts = pathname.slice(3).split('/');
      const slug = decodeURIComponent(parts[0]);
      const zone = findZoneBySlug(slug);
      if (!zone) return fail(res, 404, 'zone_not_found', 'Zone not found for proxy path: ' + slug);
      const proxyPath = '/' + parts.slice(1).join('/');
      return handleProxy(req, res, zone, proxyPath);
    }

    // Host-based proxy: Host matches a zone domain
    if (!pathname.startsWith('/api/')) {
      const zone = findZoneByHost(host);
      if (zone) return handleProxy(req, res, zone, null);
    }

    // API
    if (pathname.startsWith('/api/')) {
      const found = router.find(req.method, pathname);
      if (!found) return fail(res, 404, 'not_found', 'API route not found: ' + req.method + ' ' + pathname);
      if (found.route.auth) {
        const user = requireAuth(req);
        if (!user) return fail(res, 401, 'unauthorized', 'Authentication required. Send Authorization: Bearer <jwt> or the sbcloud_session cookie.');
        req.user = user;
      }
      const query = Object.fromEntries(url.searchParams.entries());
      try {
        await found.route.handler({ req, res, params: found.params, query, user: req.user });
      } catch (e) {
        console.error('[api] handler error', e && e.message ? e.message : String(e));
        if (!res.writableEnded) fail(res, 500, 'internal_error', process.env.NODE_ENV === 'production' ? 'Internal server error.' : (e.message || String(e)));
      }
      return;
    }

    // Root is the dashboard (served above); anything else unknown is 404.
    return fail(res, 404, 'not_found', 'Not found: ' + pathname);
  } catch (e) {
    console.error('[server] error', e && e.message ? e.message : String(e));
    if (!res.writableEnded) fail(res, 500, 'internal_error', process.env.NODE_ENV === 'production' ? 'Internal server error.' : (e.message || String(e)));
  }
});

server.on('upgrade', (req, socket, head) => {
  if (req.url.startsWith('/ws/do/')) {
    // Never let a WS handshake bug kill the whole process (an uncaught
    // throw here used to crash the server on the first DO room connect).
    try { handleWsUpgrade(req, socket, head); } catch (e) {
      console.error('[server] ws upgrade error', e && e.message ? e.message : String(e));
      try { socket.destroy(); } catch {}
    }
    return;
  }
  if (/^\/ws\/[A-Za-z0-9][A-Za-z0-9_-]*-tunnel(?:[/?]|$)/.test(req.url)) {
    // Tunnel agent relay: the agent dials in and authenticates with its
    // per-tunnel token (first WS message, never in the URL).
    try { tunnels.handleTunnelWsUpgrade(req, socket, head); } catch (e) {
      console.error('[server] tunnel ws upgrade error', e && e.message ? e.message : String(e));
      try { socket.destroy(); } catch {}
    }
    return;
  }
  socket.destroy();
});

seedAdmin();
features.restoreSpectrum();
if (process.env.EMAIL_INBOUND_PORT) {
  startInboundSmtp(parseInt(process.env.EMAIL_INBOUND_PORT, 10));
}
// ACME auto-renew: renew certificates expiring within 30 days. First
// check 10 minutes after boot, then every 6 hours (unref'd so it never
// keeps the process alive on its own).
setTimeout(() => { acmeLib.renewDueCertificates().catch((e) => console.error('[acme] auto-renew error', e.message)); }, 10 * 60 * 1000).unref();
setInterval(() => { acmeLib.renewDueCertificates().catch((e) => console.error('[acme] auto-renew error', e.message)); }, 6 * 3600 * 1000).unref();
setInterval(() => { try { acmeLib.pruneChallenges(); } catch {} }, 3600 * 1000).unref();
server.listen(PORT, () => {
  console.log(`[sb-cloud] listening on port ${PORT}`);
  console.log('[sb-cloud] health: http://localhost:' + PORT + '/health');
  console.log('[sb-cloud] DNS server runs separately: node src/dns-server.js (port 53, not exposed on Railway — see README)');
});
