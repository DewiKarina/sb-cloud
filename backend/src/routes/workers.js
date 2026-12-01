// SB Cloud — Workers: CRUD, versions + rollback, execution logs, cron triggers.
const { db, uid, now } = require('../lib/db');
const { ok, fail, readJson } = require('../lib/util');
const { runWorker, logWorker, validateWorkerScript, checkWorkerBindings } = require('../lib/worker-runtime');
const { getOwnedRow, ownerWhere, isAdmin } = require('../lib/ownership');

// Ownership-aware worker lookup by id or name. Another tenant's worker
// answers 404, never 403 (no existence leak). Legacy rows with no owner
// are admin-only (fail closed).
function getWorkerOwned(res, idOrName, user) {
  const w = db.prepare('SELECT * FROM workers WHERE id=? OR name=?').get(idOrName, idOrName);
  if (!w) { fail(res, 404, 'worker_not_found', 'Worker not found.'); return null; }
  if (!isAdmin(user) && w.owner_id !== user.id) { fail(res, 404, 'worker_not_found', 'Worker not found.'); return null; }
  return w;
}

function cronMatches(expr, date) {
  // Supports "* * * * *" and "*/N * * * *" (minute field only, others must be *).
  const parts = String(expr).trim().split(/\s+/);
  if (parts.length !== 5) return false;
  const [min, hour, dom, month, dow] = parts;
  const check = (field, value) => {
    if (field === '*') return true;
    if (field.startsWith('*/')) {
      const n = parseInt(field.slice(2), 10);
      return n > 0 && value % n === 0;
    }
    return parseInt(field, 10) === value;
  };
  return check(min, date.getMinutes()) && check(hour, date.getHours())
    && check(dom, date.getDate()) && check(month, date.getMonth() + 1) && check(dow, date.getDay());
}

// Cron checker: runs every 30s; a worker with cron "* * * * *" fires each minute.
let lastCronMinute = -1;
setInterval(() => {
  try {
    const d = new Date();
    if (d.getMinutes() === lastCronMinute) return;
    lastCronMinute = d.getMinutes();
    const workers = db.prepare("SELECT * FROM workers WHERE cron IS NOT NULL AND cron != '' AND enabled=1").all();
    for (const w of workers) {
      if (cronMatches(w.cron, d)) {
        logWorker(w.id, 'info', 'cron trigger fired: ' + w.cron);
        runWorker(w, { method: 'GET', url: 'cron://' + w.name, headers: {}, body: null }, 'cron')
          .then((r) => logWorker(w.id, 'info', 'cron finished with status ' + r.status))
          .catch((e) => logWorker(w.id, 'error', 'cron failed: ' + (e.message || e)));
      }
    }
  } catch (e) { console.error('[workers] cron checker error', e.message); }
}, 30000).unref();

module.exports = (router) => {
  router.add('GET', '/api/workers', async ({ res, user }) => {
    // Tenants list only their own workers; admins list all.
    const { clause, params } = ownerWhere(user);
    const workers = db.prepare('SELECT id,name,routes,bindings,cpu_ms,cron,enabled,version,created_at,updated_at FROM workers ' + clause + ' ORDER BY created_at DESC').all(...params)
      .map((w) => ({ ...w, routes: JSON.parse(w.routes || '[]'), bindings: JSON.parse(w.bindings || '{}'), enabled: !!w.enabled }));
    return ok(res, { workers });
  });
  router.add('POST', '/api/workers', async ({ req, res, user }) => {
    let body; try { body = await readJson(req); } catch (e) { return fail(res, 400, 'invalid_json', e.message); }
    const { name, script, routes = [], bindings = {}, cpu_ms = 50, cron = null } = body;
    if (!name || !/^[a-z0-9-]+$/i.test(name)) return fail(res, 400, 'invalid_name', 'Worker name must be alphanumeric/dashes.');
    if (String(name).length > 64) return fail(res, 400, 'invalid_name', 'Worker name must be at most 64 characters.');
    if (!script || typeof script !== 'string') return fail(res, 400, 'invalid_script', 'script (JavaScript source) is required.');
    const scriptErr = validateWorkerScript(script);
    if (scriptErr) return fail(res, 400, 'invalid_script', scriptErr);
    const bindErr = checkWorkerBindings(bindings, user);
    if (bindErr) return fail(res, 400, 'invalid_bindings', bindErr);
    if (cron && cron.trim().split(/\s+/).length !== 5) return fail(res, 400, 'invalid_cron', 'cron must be a 5-field expression, e.g. "* * * * *".');
    const id = uid();
    try {
      db.prepare('INSERT INTO workers (id,name,script,routes,bindings,cpu_ms,cron,enabled,version,owner_id,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)')
        .run(id, name, script, JSON.stringify(routes), JSON.stringify(bindings), Math.min(parseInt(cpu_ms, 10) || 50, 1000), cron, 1, 1, user.id, now(), now());
    } catch { return fail(res, 409, 'name_exists', 'A worker with this name already exists.'); }
    db.prepare('INSERT INTO worker_versions (worker_id,version,script,created_at) VALUES (?,?,?,?)').run(id, 1, script, now());
    return ok(res, { worker: { id, name, version: 1 } }, 201);
  });
  router.add('GET', '/api/workers/:id', async ({ res, params, user }) => {
    const w = getWorkerOwned(res, params.id, user);
    if (!w) return;
    return ok(res, { worker: { ...w, routes: JSON.parse(w.routes || '[]'), bindings: JSON.parse(w.bindings || '{}'), enabled: !!w.enabled } });
  });
  router.add('PUT', '/api/workers/:id', async ({ req, res, params, user }) => {
    const w = getWorkerOwned(res, params.id, user);
    if (!w) return;
    let body; try { body = await readJson(req); } catch (e) { return fail(res, 400, 'invalid_json', e.message); }
    const newVersion = w.version + 1;
    const script = body.script !== undefined ? body.script : w.script;
    if (body.script !== undefined) {
      const scriptErr = validateWorkerScript(script);
      if (scriptErr) return fail(res, 400, 'invalid_script', scriptErr);
    }
    if (body.bindings !== undefined) {
      const bindErr = checkWorkerBindings(body.bindings, user);
      if (bindErr) return fail(res, 400, 'invalid_bindings', bindErr);
    }
    db.prepare('UPDATE workers SET script=?, routes=?, bindings=?, cpu_ms=?, cron=?, enabled=?, version=?, updated_at=? WHERE id=?')
      .run(script, JSON.stringify(body.routes ?? JSON.parse(w.routes || '[]')), JSON.stringify(body.bindings ?? JSON.parse(w.bindings || '{}')),
        Math.min(parseInt(body.cpu_ms ?? w.cpu_ms, 10) || 50, 1000), body.cron !== undefined ? body.cron : w.cron,
        body.enabled === undefined ? w.enabled : (body.enabled ? 1 : 0), newVersion, now(), w.id);
    db.prepare('INSERT INTO worker_versions (worker_id,version,script,created_at) VALUES (?,?,?,?)').run(w.id, newVersion, script, now());
    return ok(res, { worker: { id: w.id, name: w.name, version: newVersion } });
  });
  router.add('DELETE', '/api/workers/:id', async ({ res, params, user }) => {
    const w = getWorkerOwned(res, params.id, user);
    if (!w) return;
    db.prepare('DELETE FROM worker_versions WHERE worker_id=?').run(w.id);
    db.prepare('DELETE FROM worker_logs WHERE worker_id=?').run(w.id);
    db.prepare('DELETE FROM workers WHERE id=?').run(w.id);
    return ok(res, { deleted: true });
  });
  router.add('GET', '/api/workers/:id/versions', async ({ res, params, user }) => {
    const w = getWorkerOwned(res, params.id, user);
    if (!w) return;
    return ok(res, { versions: db.prepare('SELECT version, created_at FROM worker_versions WHERE worker_id=? ORDER BY version DESC').all(w.id) });
  });
  router.add('POST', '/api/workers/:id/rollback/:version', async ({ res, params, user }) => {
    const w = getWorkerOwned(res, params.id, user);
    if (!w) return;
    const v = db.prepare('SELECT * FROM worker_versions WHERE worker_id=? AND version=?').get(w.id, parseInt(params.version, 10));
    if (!v) return fail(res, 404, 'version_not_found', 'Worker version not found.');
    const newVersion = w.version + 1;
    db.prepare('UPDATE workers SET script=?, version=?, updated_at=? WHERE id=?').run(v.script, newVersion, now(), w.id);
    db.prepare('INSERT INTO worker_versions (worker_id,version,script,created_at) VALUES (?,?,?,?)').run(w.id, newVersion, v.script, now());
    return ok(res, { worker: { id: w.id, name: w.name, version: newVersion, rolled_back_to: v.version } });
  });
  router.add('GET', '/api/workers/:id/logs', async ({ res, params, query, user }) => {
    const w = getWorkerOwned(res, params.id, user);
    if (!w) return;
    const limit = Math.min(200, parseInt(query.limit || '100', 10));
    return ok(res, { logs: db.prepare('SELECT * FROM worker_logs WHERE worker_id=? ORDER BY ts DESC LIMIT ?').all(w.id, limit) });
  });
  router.add('POST', '/api/workers/:id/test', async ({ req, res, params, user }) => {
    const w = getWorkerOwned(res, params.id, user);
    if (!w) return;
    let body = {};
    try { body = await readJson(req); } catch { body = {}; }
    try {
      const result = await runWorker(w, { method: body.method || 'GET', url: body.url || ('https://worker/' + w.name), headers: body.headers || {}, body: body.body || null });
      return ok(res, { result: { status: result.status, headers: result.headers, body: result.body } });
    } catch (e) {
      return fail(res, 500, 'worker_error', e.message || String(e));
    }
  });
};
