// SB Cloud — WAF engine. Pipeline order (mandatory): ddos_l7 -> custom -> ratelimit -> managed -> bot.
// Managed rules are labelled ModSecurity CRS replacements (regex-based), NOT Cloudflare Managed Ruleset.
// Bot score is a heuristic (0-100), NOT a Cloudflare ML bot score.
const { db } = require('./db');
const { matchPattern, cidrContains } = require('./util');
const { getSigningSecret } = require('./auth');

// ---- Managed rulesets: OWASP ModSecurity CRS-style regex, read from
// backend/src/rules/crs.json (NOT hardcoded, NOT the Cloudflare Managed
// Ruleset). Reload with reloadCrs(). Falls back to the built-in copy if
// the file is missing or unparseable. ----
const fs = require('node:fs');
const path = require('node:path');
const CRS_PATH = path.join(__dirname, '..', 'rules', 'crs.json');
const FALLBACK_RULESETS = {
  sqli: {
    label: 'SQL Injection (CRS-style replacement)',
    patterns: [
      /(\bUNION\b.{0,20}\bSELECT\b)/i,
      /(\bOR\b\s+['"]?\d+['"]?\s*=\s*['"]?\d+)/i,
      /('|\")\s*OR\s+('|\")1('|\")\s*=\s*('|\")1/i,
      /(\bSELECT\b.{0,30}\bFROM\b)/i,
      /(\bDROP\b\s+\bTABLE\b)/i,
      /(--\s*$|\/\*.*\*\/)/,
      /(\bINSERT\b\s+\bINTO\b)/i,
      /(\bDELETE\b\s+\bFROM\b)/i,
      /(\bEXEC\b|\bEXECUTE\b)\s*\(/i,
    ],
  },
  xss: {
    label: 'Cross-Site Scripting (CRS-style replacement)',
    patterns: [/<script[\s>]/i, /javascript\s*:/i, /on\w+\s*=\s*["'][^"']*["']/i, /<img[^>]+onerror/i, /document\.cookie/i, /<iframe[\s>]/i],
  },
  traversal: {
    label: 'Path Traversal (CRS-style replacement)',
    patterns: [/\.\.\//, /\.\.\\/, /%2e%2e%2f/i, /%252e%252e/i, /\/etc\/passwd/, /\/proc\/self/],
  },
  rce: {
    label: 'Remote Code Execution (CRS-style replacement)',
    patterns: [/;\s*(cat|ls|id|whoami|wget|curl|bash|sh)\b/i, /\$\(\s*(cat|id|whoami)/, /`[^`]*`/, /\|\s*(cat|ls|id)\b/i, /__proto__|constructor\s*\[/i],
  },
};
let MANAGED_RULESETS = FALLBACK_RULESETS;
let crsSource = 'builtin-fallback';
function loadCrs() {
  try {
    const raw = JSON.parse(fs.readFileSync(CRS_PATH, 'utf8'));
    const out = {};
    for (const [id, rs] of Object.entries(raw.rulesets || {})) {
      out[id] = { label: rs.label || id, patterns: (rs.patterns || []).map((p) => new RegExp(p, 'i')) };
    }
    if (!Object.keys(out).length) throw new Error('no rulesets in crs.json');
    MANAGED_RULESETS = out;
    crsSource = 'file:backend/src/rules/crs.json (version ' + (raw.version || '?') + ')';
    return { ok: true, source: crsSource, rulesets: Object.keys(out) };
  } catch (e) {
    MANAGED_RULESETS = FALLBACK_RULESETS;
    crsSource = 'builtin-fallback (' + e.message + ')';
    return { ok: false, source: crsSource, rulesets: Object.keys(FALLBACK_RULESETS), error: e.message };
  }
}
loadCrs();
function reloadCrs() { return loadCrs(); }
function getManagedRulesets() { return MANAGED_RULESETS; }
function getCrsSource() { return crsSource; }

function evalManaged(reqInfo) {
  const hay = reqInfo.path + ' ' + reqInfo.query + ' ' + (reqInfo.userAgent || '') + ' ' + JSON.stringify(reqInfo.headers || {});
  const hits = [];
  for (const [name, rs] of Object.entries(MANAGED_RULESETS)) {
    for (const re of rs.patterns) {
      if (re.test(hay)) { hits.push(name); break; }
    }
  }
  return hits;
}

// ---- Custom rules ----
function evalCustomRule(rule, reqInfo) {
  // bot_score field: numeric heuristic score 1-99 (99 = almost certainly human).
  if (rule.field === 'bot_score') {
    const score = typeof reqInfo.botScore === 'number' ? reqInfo.botScore : 99;
    const target = parseFloat(rule.value);
    if (Number.isNaN(target)) return false;
    switch (rule.operator) {
      case '<': return score < target;
      case '>': return score > target;
      case '=': return score === target;
      case 'contains': return String(score).includes(rule.value);
      case 'equals': return score === target;
      default: return false;
    }
  }
  let actual;
  switch (rule.field) {
    case 'path': actual = reqInfo.path; break;
    case 'method': actual = reqInfo.method; break;
    case 'host': actual = reqInfo.host; break;
    case 'user_agent': actual = reqInfo.userAgent || ''; break;
    case 'ip': actual = reqInfo.ip; break;
    case 'country': actual = reqInfo.country || 'XX'; break;
    case 'query': actual = reqInfo.query || ''; break;
    default:
      if (rule.field.startsWith('header:')) actual = reqInfo.headers[(rule.field.slice(7)).toLowerCase()] || '';
      else if (rule.field.startsWith('cookie:')) {
        const name = rule.field.slice(7);
        const m = (reqInfo.cookie || '').match(new RegExp('(?:^|;\\s*)' + name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '=([^;]*)'));
        actual = m ? decodeURIComponent(m[1]) : '';
      } else actual = '';
  }
  actual = String(actual);
  switch (rule.operator) {
    case 'contains': return actual.includes(rule.value);
    case 'equals': return actual === rule.value;
    case 'starts_with': return actual.startsWith(rule.value);
    case 'regex': try { return new RegExp(rule.value).test(actual); } catch { return false; }
    default: return false;
  }
}

// ---- Rate limiting (sliding window, in-memory) ----
const rateWindows = new Map(); // key -> [timestamps]
function rateCheck(key, limit, periodSec) {
  const nowTs = Date.now();
  const arr = (rateWindows.get(key) || []).filter((t) => t > nowTs - periodSec * 1000);
  arr.push(nowTs);
  rateWindows.set(key, arr);
  return { allowed: arr.length <= limit, count: arr.length };
}

// ---- DDoS L7 burst detection (basic, single-node) ----
const ddosWindows = new Map(); // ip -> [timestamps]
const ddosBlockedUntil = new Map(); // ip -> timestamp
const DDOS_BURST = 100; // requests
const DDOS_WINDOW_SEC = 10;
const DDOS_BLOCK_SEC = 60;
function ddosCheck(ip) {
  const nowTs = Date.now();
  const until = ddosBlockedUntil.get(ip) || 0;
  if (until > nowTs) return { blocked: true, retryAfter: Math.ceil((until - nowTs) / 1000) };
  const arr = (ddosWindows.get(ip) || []).filter((t) => t > nowTs - DDOS_WINDOW_SEC * 1000);
  arr.push(nowTs);
  ddosWindows.set(ip, arr);
  if (arr.length > DDOS_BURST) {
    ddosBlockedUntil.set(ip, nowTs + DDOS_BLOCK_SEC * 1000);
    return { blocked: true, retryAfter: DDOS_BLOCK_SEC, burst: true };
  }
  return { blocked: false };
}

// ---- Bot heuristic score (0-100, higher = more bot-like). Label: heuristic. ----
const KNOWN_BOT_UA = [/bot/i, /crawler/i, /spider/i, /scraper/i, /headless/i, /phantomjs/i, /selenium/i, /puppeteer/i, /curl/i, /wget/i, /python-requests/i, /httpclient/i];
function botScore(reqInfo) {
  let score = 0;
  const ua = reqInfo.userAgent || '';
  if (!ua) score += 40;
  else if (KNOWN_BOT_UA.some((re) => re.test(ua))) score += 50;
  if (/headless/i.test(ua)) score += 20;
  if (!reqInfo.headers['accept-language']) score += 10;
  if (!reqInfo.headers['accept']) score += 10;
  return Math.min(100, score);
}

// ---- Bot Score 1-99 (heuristic SB Cloud; 99 = almost certainly human,
// 1 = almost certainly a bot). NOT a machine-learning score. Factors:
// User-Agent, missing headers, IP reputation list, request burst speed,
// and whether the visitor passed a JS challenge / proof-of-work. ----
function requestBurstCount(ip, windowSec = 10) {
  const nowTs = Date.now();
  const arr = (ddosWindows.get(ip) || []).filter((t) => t > nowTs - windowSec * 1000);
  return arr.length;
}
function ipInReputation(ip) {
  try {
    return !!db.prepare('SELECT 1 FROM ip_reputation WHERE ip=?').get(ip);
  } catch { return false; }
}
function botScore99(reqInfo) {
  let score = 90;
  const ua = reqInfo.userAgent || '';
  if (!ua) score -= 40;
  else if (KNOWN_BOT_UA.some((re) => re.test(ua))) score -= 50;
  if (/headless/i.test(ua)) score -= 20;
  if (!reqInfo.headers['accept-language']) score -= 10;
  if (!reqInfo.headers['accept']) score -= 10;
  if (!reqInfo.headers['accept-encoding']) score -= 5;
  if (ipInReputation(reqInfo.ip)) score -= 30;
  if (requestBurstCount(reqInfo.ip) > 10) score -= 20;
  if (reqInfo.hasClearance) score += 15;
  return Math.max(1, Math.min(99, score));
}

// ---- Auto-ban: an IP that hits a rate limit 3 times in 10 minutes is
// temporarily banned for this zone (stored in DB, enforced in ddos_l7). ----
function recordRateLimitHit(zoneId, ip) {
  try {
    db.prepare('INSERT INTO rate_limit_hits (zone_id,ip,ts) VALUES (?,?,?)').run(zoneId, ip, Date.now());
    db.prepare('DELETE FROM rate_limit_hits WHERE ts < ?').run(Date.now() - 10 * 60 * 1000);
    const n = db.prepare('SELECT COUNT(*) c FROM rate_limit_hits WHERE zone_id=? AND ip=? AND ts>=?').get(zoneId, ip, Date.now() - 10 * 60 * 1000).c;
    if (n >= 3) {
      recordAutoBan(zoneId, ip, 'rate-limit hit 3 times in 10 minutes');
      return true;
    }
  } catch (e) { console.error('[waf] recordRateLimitHit failed', e.message); }
  return false;
}
function recordAutoBan(zoneId, ip, reason) {
  try {
    const existing = db.prepare('SELECT 1 FROM ip_bans WHERE zone_id=? AND ip=? AND expires_at>?').get(zoneId, ip, Date.now());
    if (existing) return false;
    const { randomBytes } = require('node:crypto');
    db.prepare('INSERT INTO ip_bans (id,zone_id,ip,reason,created_at,expires_at) VALUES (?,?,?,?,?,?)')
      .run(randomBytes(12).toString('hex'), zoneId, ip, reason, Date.now(), Date.now() + 10 * 60 * 1000);
    return true;
  } catch (e) { console.error('[waf] recordAutoBan failed', e.message); return false; }
}
function isIpBanned(zoneId, ip) {
  try {
    const row = db.prepare('SELECT * FROM ip_bans WHERE zone_id=? AND ip=? AND expires_at>?').get(zoneId, ip, Date.now());
    return row || null;
  } catch { return null; }
}
function hasClearance(req) {
  const cookie = req.headers['cookie'] || '';
  const m = cookie.match(/(?:^|;\s*)sbcloud_clearance=([^;]+)/);
  if (!m) return false;
  // clearance token = HMAC-free simple signed value: base64(ts).sig where sig = sha256(ts + secret-ish)
  try {
    const [ts, sig] = decodeURIComponent(m[1]).split('.');
    if (!ts || !sig) return false;
    if (Date.now() - parseInt(ts, 10) > 4 * 3600 * 1000) return false;
    const crypto = require('node:crypto');
    // Clearance is HMAC-signed with the JWT signing secret (never a
    // hard-coded fallback — a known fallback lets anyone forge clearance).
    const expect = crypto.createHash('sha256').update(ts + ':' + getSigningSecret()).digest('hex').slice(0, 32);
    return sig === expect;
  } catch { return false; }
}
function clearanceCookie() {
  const crypto = require('node:crypto');
  const ts = String(Date.now());
  const sig = crypto.createHash('sha256').update(ts + ':' + getSigningSecret()).digest('hex').slice(0, 32);
  return `sbcloud_clearance=${encodeURIComponent(ts + '.' + sig)}; Path=/; Max-Age=14400; HttpOnly; SameSite=Lax`;
}
function challengePage(reason, url) {
  // No inline script on purpose: the check is solved by a plain redirect
  // (?sb_challenge=solved, which sets the clearance cookie server-side),
  // so this page works under the relaxed CSP (style only, script 'none')
  // and even with JavaScript disabled. The reason comes from rule names
  // (user-configured) and the URL from the request, so both are escaped.
  const esc = (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  const solvedUrl = (url || '/') + ((url || '').includes('?') ? '&' : '?') + 'sb_challenge=solved';
  const html = `<!doctype html><html><head><meta charset="utf-8"><title>Checking your browser — SB Cloud</title>
<meta http-equiv="refresh" content="2;url=${esc(solvedUrl)}">
<style>body{font-family:system-ui,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;background:#111827;color:#f9fafb}main{max-width:480px;text-align:center;padding:24px}.spinner{width:32px;height:32px;border:3px solid #374151;border-top-color:#f97316;border-radius:50%;margin:0 auto 16px;animation:spin 1s linear infinite}@keyframes spin{to{transform:rotate(360deg)}}a{color:#f97316}</style></head>
<body><main><div class="spinner"></div><h1>Checking your browser</h1><p>${esc(reason)}</p><p>This check protects the site from automated abuse. It should take a few seconds.</p><p><a href="${esc(solvedUrl)}">Continue</a></p></main></body></html>`;
  return html;
}

module.exports = {
  MANAGED_RULESETS, getManagedRulesets, reloadCrs, getCrsSource, evalManaged, evalCustomRule, rateCheck, ddosCheck, botScore, botScore99,
  requestBurstCount, ipInReputation, recordRateLimitHit, recordAutoBan, isIpBanned,
  hasClearance, clearanceCookie, challengePage, matchPattern, cidrContains,
  DDOS_BURST, DDOS_WINDOW_SEC, DDOS_BLOCK_SEC,
};
