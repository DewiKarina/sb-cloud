// SB Cloud — security routes: custom rules, managed rulesets, rate limits, IP access rules.
const { db, uid, now } = require('../lib/db');
const { ok, fail, readJson } = require('../lib/util');
const waf = require('../lib/waf');

// Ownership-enforced zone lookup (see backend/src/lib/ownership.js):
// another tenant's zone answers 404, never 403 (no existence leak).
const { getZoneOwned } = require('../lib/ownership');
function getZone(res, id, user) {
  return getZoneOwned(res, id, user);
}
const ACTIONS = ['Block', 'Managed Challenge', 'Log', 'Skip'];
const FIELDS = ['path', 'method', 'host', 'user_agent', 'ip', 'country', 'query', 'header', 'cookie', 'bot_score'];
const OPERATORS = ['contains', 'equals', 'starts_with', 'regex', '<', '>', '='];
const NUMERIC_OPERATORS = ['<', '>', '='];

module.exports = (router) => {
  // ---- Custom rules ----
  router.add('GET', '/api/zones/:id/rules', async ({ res, params, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    return ok(res, { rules: db.prepare('SELECT * FROM custom_rules WHERE zone_id=? ORDER BY position, created_at').all(z.id) });
  });
  router.add('POST', '/api/zones/:id/rules', async ({ req, res, params, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    let body; try { body = await readJson(req); } catch (e) { return fail(res, 400, 'invalid_json', e.message); }
    const { name, field, operator, value, action = 'Block' } = body;
    if (!name || !field || !operator || value === undefined) return fail(res, 400, 'invalid_rule', 'name, field, operator and value are required.');
    const baseField = field.startsWith('header:') || field.startsWith('cookie:') ? field.split(':')[0] : field;
    if (!FIELDS.includes(baseField)) return fail(res, 400, 'invalid_field', 'field must be one of: path, method, host, user_agent, ip, country, query, bot_score, header:<name>, cookie:<name>.');
    if (!OPERATORS.includes(operator)) return fail(res, 400, 'invalid_operator', 'operator must be one of: ' + OPERATORS.join(', ') + '.');
    if (baseField === 'bot_score' && !NUMERIC_OPERATORS.includes(operator)) return fail(res, 400, 'invalid_operator', 'bot_score uses a numeric operator: <, >, or = (heuristic score 1-99, 99 = almost certainly human).');
    if (baseField !== 'bot_score' && NUMERIC_OPERATORS.includes(operator)) return fail(res, 400, 'invalid_operator', 'Numeric operators <, >, = are only supported for the bot_score field.');
    if (baseField === 'bot_score' && Number.isNaN(parseFloat(value))) return fail(res, 400, 'invalid_rule', 'bot_score value must be a number (1-99).');
    if (!ACTIONS.includes(action)) return fail(res, 400, 'invalid_action', 'action must be one of: ' + ACTIONS.join(', ') + '.');
    if (operator === 'regex') { try { new RegExp(value); } catch { return fail(res, 400, 'invalid_regex', 'value is not a valid regular expression.'); } }
    const plan = db.prepare('SELECT * FROM plans WHERE id=?').get(z.plan_id);
    const count = db.prepare('SELECT COUNT(*) c FROM custom_rules WHERE zone_id=?').get(z.id).c;
    if (count >= plan.waf_rules) return fail(res, 402, 'plan_limit', `Plan ${plan.name} allows ${plan.waf_rules} WAF rules.`);
    const id = uid();
    db.prepare('INSERT INTO custom_rules (id,zone_id,name,field,operator,value,action,enabled,position,created_at) VALUES (?,?,?,?,?,?,?,?,?,?)')
      .run(id, z.id, name, field, operator, value, action, body.enabled === false ? 0 : 1, parseInt(body.position ?? 0, 10), now());
    return ok(res, { rule: db.prepare('SELECT * FROM custom_rules WHERE id=?').get(id) }, 201);
  });
  router.add('PUT', '/api/zones/:id/rules/:ruleId', async ({ req, res, params, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    let body; try { body = await readJson(req); } catch (e) { return fail(res, 400, 'invalid_json', e.message); }
    const updates = [], values = [];
    for (const f of ['name', 'field', 'operator', 'value', 'action', 'enabled', 'position']) {
      if (body[f] === undefined) continue;
      updates.push(f + '=?'); values.push(f === 'enabled' ? (body[f] ? 1 : 0) : body[f]);
    }
    if (!updates.length) return fail(res, 400, 'nothing_to_update', 'No updatable fields provided.');
    const info = db.prepare('UPDATE custom_rules SET ' + updates.join(',') + ' WHERE id=? AND zone_id=?').run(...values, params.ruleId, z.id);
    if (!info.changes) return fail(res, 404, 'rule_not_found', 'Rule not found.');
    return ok(res, { rule: db.prepare('SELECT * FROM custom_rules WHERE id=?').get(params.ruleId) });
  });
  router.add('DELETE', '/api/zones/:id/rules/:ruleId', async ({ res, params, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    const info = db.prepare('DELETE FROM custom_rules WHERE id=? AND zone_id=?').run(params.ruleId, z.id);
    if (!info.changes) return fail(res, 404, 'rule_not_found', 'Rule not found.');
    return ok(res, { deleted: true });
  });

  // ---- Managed rulesets (labelled CRS replacements, read from backend/src/rules/crs.json) ----
  router.add('GET', '/api/zones/:id/managed-rules', async ({ res, params, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    const toggles = db.prepare('SELECT * FROM managed_rulesets WHERE zone_id=?').all(z.id);
    const map = Object.fromEntries(toggles.map((t) => [t.ruleset, !!t.enabled]));
    const rulesets = Object.entries(waf.getManagedRulesets()).map(([id, rs]) => ({
      id, label: rs.label, enabled: map[id] !== undefined ? map[id] : true,
      note: 'ModSecurity CRS-style regex replacement for the Cloudflare Managed Ruleset, loaded from backend/src/rules/crs.json. Not a Cloudflare product.',
    }));
    return ok(res, { managed_rules: rulesets });
  });
  router.add('PUT', '/api/zones/:id/managed-rules/:ruleset', async ({ req, res, params, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    if (!waf.getManagedRulesets()[params.ruleset]) return fail(res, 404, 'ruleset_not_found', 'Unknown managed ruleset: ' + params.ruleset);
    let body; try { body = await readJson(req); } catch (e) { return fail(res, 400, 'invalid_json', e.message); }
    db.prepare(`INSERT INTO managed_rulesets (zone_id,ruleset,enabled) VALUES (?,?,?)
      ON CONFLICT(zone_id,ruleset) DO UPDATE SET enabled=excluded.enabled`)
      .run(z.id, params.ruleset, body.enabled === false ? 0 : 1);
    return ok(res, { ruleset: params.ruleset, enabled: body.enabled !== false });
  });

  // ---- Rate limits ----
  router.add('GET', '/api/zones/:id/ratelimits', async ({ res, params, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    return ok(res, { ratelimits: db.prepare('SELECT * FROM ratelimits WHERE zone_id=? ORDER BY created_at').all(z.id) });
  });
  router.add('POST', '/api/zones/:id/ratelimits', async ({ req, res, params, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    let body; try { body = await readJson(req); } catch (e) { return fail(res, 400, 'invalid_json', e.message); }
    const { name, path_pattern = '*', limit_count = 10, period_seconds = 60, action = 'Block' } = body;
    if (!name) return fail(res, 400, 'invalid_ratelimit', 'name is required.');
    if (parseInt(limit_count, 10) < 1 || parseInt(period_seconds, 10) < 1) return fail(res, 400, 'invalid_ratelimit', 'limit_count and period_seconds must be >= 1.');
    const id = uid();
    db.prepare('INSERT INTO ratelimits (id,zone_id,name,path_pattern,limit_count,period_seconds,action,enabled,created_at) VALUES (?,?,?,?,?,?,?,?,?)')
      .run(id, z.id, name, path_pattern, parseInt(limit_count, 10), parseInt(period_seconds, 10), action, body.enabled === false ? 0 : 1, now());
    return ok(res, { ratelimit: db.prepare('SELECT * FROM ratelimits WHERE id=?').get(id) }, 201);
  });
  router.add('PUT', '/api/zones/:id/ratelimits/:rlId', async ({ req, res, params, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    let body; try { body = await readJson(req); } catch (e) { return fail(res, 400, 'invalid_json', e.message); }
    const updates = [], values = [];
    for (const f of ['name', 'path_pattern', 'limit_count', 'period_seconds', 'action', 'enabled']) {
      if (body[f] === undefined) continue;
      updates.push(f + '=?'); values.push(f === 'enabled' ? (body[f] ? 1 : 0) : body[f]);
    }
    if (!updates.length) return fail(res, 400, 'nothing_to_update', 'No updatable fields provided.');
    const info = db.prepare('UPDATE ratelimits SET ' + updates.join(',') + ' WHERE id=? AND zone_id=?').run(...values, params.rlId, z.id);
    if (!info.changes) return fail(res, 404, 'ratelimit_not_found', 'Rate limit not found.');
    return ok(res, { ratelimit: db.prepare('SELECT * FROM ratelimits WHERE id=?').get(params.rlId) });
  });
  router.add('DELETE', '/api/zones/:id/ratelimits/:rlId', async ({ res, params, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    const info = db.prepare('DELETE FROM ratelimits WHERE id=? AND zone_id=?').run(params.rlId, z.id);
    if (!info.changes) return fail(res, 404, 'ratelimit_not_found', 'Rate limit not found.');
    return ok(res, { deleted: true });
  });

  // ---- IP access rules ----
  router.add('GET', '/api/zones/:id/ip-rules', async ({ res, params, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    return ok(res, { ip_rules: db.prepare('SELECT * FROM ip_rules WHERE zone_id=? ORDER BY created_at').all(z.id) });
  });
  router.add('POST', '/api/zones/:id/ip-rules', async ({ req, res, params, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    let body; try { body = await readJson(req); } catch (e) { return fail(res, 400, 'invalid_json', e.message); }
    const { value, action = 'Block', note = '' } = body;
    if (!value) return fail(res, 400, 'invalid_ip_rule', 'value (IP or CIDR) is required.');
    const base = value.split('/')[0];
    const net = require('node:net');
    if (net.isIP(base) === 0) return fail(res, 400, 'invalid_ip_rule', 'value must be a valid IPv4/IPv6 address or CIDR range.');
    if (!['Block', 'Challenge', 'Allow'].includes(action)) return fail(res, 400, 'invalid_action', 'action must be Block, Challenge, or Allow.');
    const id = uid();
    db.prepare('INSERT INTO ip_rules (id,zone_id,value,action,note,created_at) VALUES (?,?,?,?,?,?)')
      .run(id, z.id, value, action, note, now());
    return ok(res, { ip_rule: db.prepare('SELECT * FROM ip_rules WHERE id=?').get(id) }, 201);
  });
  router.add('PUT', '/api/zones/:id/ip-rules/:ruleId', async ({ req, res, params, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    const rec = db.prepare('SELECT * FROM ip_rules WHERE id=? AND zone_id=?').get(params.ruleId, z.id);
    if (!rec) return fail(res, 404, 'ip_rule_not_found', 'IP rule not found.');
    let body; try { body = await readJson(req); } catch (e) { return fail(res, 400, 'invalid_json', e.message); }
    const value = body.value !== undefined ? body.value : rec.value;
    const action = body.action !== undefined ? body.action : rec.action;
    const note = body.note !== undefined ? body.note : rec.note;
    if (!value) return fail(res, 400, 'invalid_ip_rule', 'value (IP or CIDR) is required.');
    const base = String(value).split('/')[0];
    const net = require('node:net');
    if (net.isIP(base) === 0) return fail(res, 400, 'invalid_ip_rule', 'value must be a valid IPv4/IPv6 address or CIDR range.');
    if (!['Block', 'Challenge', 'Allow'].includes(action)) return fail(res, 400, 'invalid_action', 'action must be Block, Challenge, or Allow.');
    db.prepare('UPDATE ip_rules SET value=?, action=?, note=? WHERE id=?')
      .run(value, action, note, params.ruleId);
    return ok(res, { ip_rule: db.prepare('SELECT * FROM ip_rules WHERE id=?').get(params.ruleId) });
  });
  router.add('DELETE', '/api/zones/:id/ip-rules/:ruleId', async ({ res, params, user }) => {
    const z = getZone(res, params.id, user); if (!z) return;
    const info = db.prepare('DELETE FROM ip_rules WHERE id=? AND zone_id=?').run(params.ruleId, z.id);
    if (!info.changes) return fail(res, 404, 'ip_rule_not_found', 'IP rule not found.');
    return ok(res, { deleted: true });
  });
};
