// SB Cloud — analytics + log explorer, all from real request_logs.
const { db } = require('../lib/db');
const { ok, fail } = require('../lib/util');

// Ownership-enforced zone lookup (see backend/src/lib/ownership.js):
// another tenant's zone answers 404, never 403 (no existence leak).
const { getZoneOwned } = require('../lib/ownership');
function getZone(res, id, user) {
  return getZoneOwned(res, id, user);
}
function rangeMs(range) {
  if (range === '7d') return 7 * 24 * 3600 * 1000;
  if (range === '30d') return 30 * 24 * 3600 * 1000;
  return 24 * 3600 * 1000;
}
function percentile(sorted, p) {
  if (!sorted.length) return 0;
  const idx = Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length));
  return sorted[idx];
}

module.exports = (router) => {
  router.add('GET', '/api/zones/:id/analytics', async ({ res, params, query, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    const range = query.range || '24h';
    const since = Date.now() - rangeMs(range);
    const rows = db.prepare('SELECT * FROM request_logs WHERE zone_id=? AND ts>=?').all(z.id, since);
    const total = rows.length;
    const hits = rows.filter((r) => r.cache_status === 'HIT').length;
    const cachedBytes = rows.filter((r) => r.cache_status === 'HIT').reduce((s, r) => s + (r.bytes || 0), 0);
    const uncachedBytes = rows.filter((r) => r.cache_status !== 'HIT').reduce((s, r) => s + (r.bytes || 0), 0);
    const threats = {};
    for (const r of rows) {
      if (r.rule_action && r.rule_action !== 'allow' && r.rule_action !== 'log') {
        threats[r.rule_action] = (threats[r.rule_action] || 0) + 1;
      }
    }
    const statusCodes = {};
    for (const r of rows) statusCodes[r.status] = (statusCodes[r.status] || 0) + 1;
    const lat = rows.map((r) => r.latency_ms || 0).sort((a, b) => a - b);
    const pathCounts = {};
    for (const r of rows) pathCounts[r.path] = (pathCounts[r.path] || 0) + 1;
    const topPaths = Object.entries(pathCounts).sort((a, b) => b[1] - a[1]).slice(0, 10).map(([path, count]) => ({ path, count }));
    const countryCounts = {};
    for (const r of rows) countryCounts[r.country || 'XX'] = (countryCounts[r.country || 'XX'] || 0) + 1;
    const topCountries = Object.entries(countryCounts).sort((a, b) => b[1] - a[1]).slice(0, 10).map(([country, count]) => ({ country, count }));
    return ok(res, {
      analytics: {
        zone_id: z.id, range, requests: total,
        bandwidth: { cached_bytes: cachedBytes, uncached_bytes: uncachedBytes, total_bytes: cachedBytes + uncachedBytes },
        cache_hit_ratio: total ? +(hits / total).toFixed(4) : 0,
        threats_by_action: threats,
        status_codes: statusCodes,
        origin_latency_ms: { p50: percentile(lat, 50), p95: percentile(lat, 95) },
        top_paths: topPaths,
        top_countries: topCountries,
      },
    });
  });

  router.add('GET', '/api/zones/:id/logs', async ({ res, params, query, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    const page = Math.max(1, parseInt(query.page || '1', 10));
    const perPage = Math.min(100, Math.max(1, parseInt(query.per_page || '50', 10)));
    const conditions = ['zone_id=?'];
    const values = [z.id];
    if (query.path) { conditions.push('path LIKE ?'); values.push('%' + query.path + '%'); }
    if (query.status) { conditions.push('status=?'); values.push(parseInt(query.status, 10)); }
    if (query.ip) { conditions.push('ip_hash=?'); values.push(query.ip); }
    if (query.method) { conditions.push('method=?'); values.push(query.method.toUpperCase()); }
    const where = 'WHERE ' + conditions.join(' AND ');
    const total = db.prepare(`SELECT COUNT(*) c FROM request_logs ${where}`).get(...values).c;
    const logs = db.prepare(`SELECT * FROM request_logs ${where} ORDER BY ts DESC LIMIT ? OFFSET ?`).all(...values, perPage, (page - 1) * perPage);
    return ok(res, { logs, pagination: { page, per_page: perPage, total, pages: Math.ceil(total / perPage) } });
  });
};
