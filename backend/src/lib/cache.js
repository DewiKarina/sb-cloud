// SB Cloud — tiered cache: L1 memory (max 100 entries) + L2 disk regional
// (data/cache/regional/). Lookup checks L1 first, then L2; on MISS the
// entry is stored in both. Key = method+host+path+query.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { DATA_DIR } = require('./db');

const CACHE_DIR = path.join(DATA_DIR, 'cache');
const REGIONAL_DIR = path.join(CACHE_DIR, 'regional');
fs.mkdirSync(REGIONAL_DIR, { recursive: true });

const L1_MAX = 100;
const l1 = new Map(); // key -> { status, headers, body, expiresAt, storedAt, size }
const tierCounters = { hits_l1: 0, hits_l2: 0, misses: 0 };
function l1Set(key, entry) {
  if (l1.has(key)) l1.delete(key); // refresh LRU position
  l1.set(key, entry);
  while (l1.size > L1_MAX) {
    const oldest = l1.keys().next().value;
    l1.delete(oldest);
  }
}

function cacheKey(method, host, url) {
  return crypto.createHash('sha256').update(method + '|' + host + '|' + url).digest('hex');
}
function cachePath(key) { return path.join(REGIONAL_DIR, key + '.json'); }
function metaPath(key) { return path.join(REGIONAL_DIR, key + '.meta.json'); }

function edgeTtlFor(status) {
  if ([200, 206, 301].includes(status)) return 120 * 60;
  if ([302, 303].includes(status)) return 20 * 60;
  if ([404, 410].includes(status)) return 3 * 60;
  return 0;
}

function isCacheable(req, resHeaders, status) {
  if (req.method !== 'GET') return false;
  const cc = String(resHeaders['cache-control'] || resHeaders['Cache-Control'] || '').toLowerCase();
  if (cc.includes('private') || cc.includes('no-store') || cc.includes('no-cache') || /(^|,)max-age=0(,|$)/.test(cc)) return false;
  if (resHeaders['set-cookie'] || resHeaders['Set-Cookie']) return false;
  if (status >= 500) return false;
  return true;
}

function get(method, host, url) {
  const key = cacheKey(method, host, url);
  // L1 memory first
  const mem = l1.get(key);
  if (mem) {
    if (mem.expiresAt < Date.now()) { l1.delete(key); del(method, host, url); tierCounters.misses++; return null; }
    l1.delete(key); l1.set(key, mem); // LRU touch
    tierCounters.hits_l1++;
    return { ...mem, tier: 'l1' };
  }
  // L2 disk regional
  try {
    const meta = JSON.parse(fs.readFileSync(metaPath(key), 'utf8'));
    if (meta.expiresAt < Date.now()) { del(method, host, url); tierCounters.misses++; return null; }
    const body = fs.readFileSync(cachePath(key));
    const entry = { ...meta, body };
    l1Set(key, { status: meta.status, headers: meta.headers, body, expiresAt: meta.expiresAt, storedAt: meta.storedAt, size: body.length });
    tierCounters.hits_l2++;
    return { ...entry, tier: 'l2' };
  } catch { tierCounters.misses++; return null; }
}
function put(method, host, url, status, headers, body, ttlSeconds) {
  const key = cacheKey(method, host, url);
  const meta = { status, headers, expiresAt: Date.now() + ttlSeconds * 1000, storedAt: Date.now(), size: body.length };
  l1Set(key, { ...meta, body });
  try {
    fs.writeFileSync(cachePath(key), body);
    fs.writeFileSync(metaPath(key), JSON.stringify(meta));
  } catch (e) { console.warn('[cache] write failed', e.message); }
}
function del(method, host, url) {
  const key = cacheKey(method, host, url);
  l1.delete(key);
  try { fs.unlinkSync(cachePath(key)); } catch {}
  try { fs.unlinkSync(metaPath(key)); } catch {}
}
function purgeAll() {
  l1.clear();
  let n = 0;
  for (const dir of [CACHE_DIR, REGIONAL_DIR]) {
    try {
      for (const f of fs.readdirSync(dir)) {
        if (f === 'regional') continue;
        try { fs.unlinkSync(path.join(dir, f)); n++; } catch {}
      }
    } catch {}
  }
  return n;
}
function purgeByUrl(urls) {
  // urls: list of full URLs or paths; match by stored meta url field when present.
  let n = 0;
  for (const f of fs.readdirSync(REGIONAL_DIR)) {
    if (!f.endsWith('.meta.json')) continue;
    try {
      const meta = JSON.parse(fs.readFileSync(path.join(REGIONAL_DIR, f), 'utf8'));
      if (urls.some((u) => meta.url === u || meta.urlPath === u || (meta.url || '').endsWith(u))) {
        fs.unlinkSync(path.join(REGIONAL_DIR, f));
        fs.unlinkSync(path.join(REGIONAL_DIR, f.replace('.meta.json', '.json')));
        n++;
      }
    } catch {}
  }
  // Also drop matching L1 entries (key unknown here — clear entries whose
  // stored meta url matched is not tracked in L1, so drop the whole L1
  // only when at least one L2 file was purged; cheap and correct).
  if (n > 0) l1.clear();
  return n;
}
function stats() {
  let files = 0, bytes = 0;
  try {
    for (const f of fs.readdirSync(REGIONAL_DIR)) {
      if (f.endsWith('.json') && !f.endsWith('.meta.json')) {
        files++;
        try { bytes += fs.statSync(path.join(REGIONAL_DIR, f)).size; } catch {}
      }
    }
  } catch {}
  return { entries: files, bytes };
}
function tierStats() {
  const total = tierCounters.hits_l1 + tierCounters.hits_l2 + tierCounters.misses;
  return {
    hits_l1: tierCounters.hits_l1,
    hits_l2: tierCounters.hits_l2,
    misses: tierCounters.misses,
    hit_ratio: total ? +((tierCounters.hits_l1 + tierCounters.hits_l2) / total).toFixed(4) : 0,
    l1_entries: l1.size, l1_max: L1_MAX,
  };
}

module.exports = { CACHE_DIR, REGIONAL_DIR, cacheKey, metaPath, edgeTtlFor, isCacheable, get, put, del, purgeAll, purgeByUrl, stats, tierStats };
