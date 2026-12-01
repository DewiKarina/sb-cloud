// SB Cloud — R2-like object storage (local, labelled S3-compatible local storage),
// KV, D1, Queues.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');
const { db, uid, now, DATA_DIR } = require('../lib/db');
const { ok, fail, readJson, readBody, parseMultipart, sha256 } = require('../lib/util');
const { getSigningSecret } = require('../lib/auth');
const { checkSql, checkSqlMulti } = require('../lib/sql-guard');
const { getOwnedRow, ownerWhere, isAdmin } = require('../lib/ownership');

// Ownership-aware lookup by id or name for buckets / kv_namespaces /
// d1_databases / queues. Another tenant's row answers 404; legacy
// NULL-owner rows are admin-only (fail closed). Table is always a
// hard-coded literal at the call site.
function getNamedOwned(res, table, idOrName, user, notFoundCode) {
  const row = db.prepare('SELECT * FROM ' + table + ' WHERE id=? OR name=?').get(idOrName, idOrName);
  if (!row) { fail(res, 404, notFoundCode, 'Not found.'); return null; }
  if (!isAdmin(user) && row.owner_id !== user.id) { fail(res, 404, notFoundCode, 'Not found.'); return null; }
  return row;
}

const OBJECTS_DIR = path.join(DATA_DIR, 'objects');
const D1_DIR = path.join(DATA_DIR, 'd1');
fs.mkdirSync(OBJECTS_DIR, { recursive: true });
fs.mkdirSync(D1_DIR, { recursive: true });

function presignToken(bucketId, key, expiresAt) {
  const payload = bucketId + ':' + key + ':' + expiresAt;
  // HMAC with the JWT signing secret (never a hard-coded fallback — a
  // known fallback lets anyone forge presigned download URLs).
  const sig = crypto.createHmac('sha256', getSigningSecret()).update(payload).digest('hex');
  return Buffer.from(payload + ':' + sig).toString('base64url');
}
function verifyPresign(token) {
  try {
    const decoded = Buffer.from(token, 'base64url').toString('utf8');
    const parts = decoded.split(':');
    const sig = parts.pop();
    const payload = parts.join(':');
    const expect = crypto.createHmac('sha256', getSigningSecret()).update(payload).digest('hex');
    if (sig !== expect) return null;
    const [bucketId, key, expiresAt] = parts;
    if (Date.now() > parseInt(expiresAt, 10)) return null;
    return { bucketId, key };
  } catch { return null; }
}

module.exports = (router) => {
  // ---- Buckets ----
  router.add('GET', '/api/buckets', async ({ res, user }) => {
    const { clause, params } = ownerWhere(user);
    return ok(res, { buckets: db.prepare('SELECT * FROM buckets ' + clause + ' ORDER BY created_at DESC').all(...params).map((b) => ({ ...b, is_public: !!b.is_public })) });
  });
  router.add('POST', '/api/buckets', async ({ req, res, user }) => {
    let body; try { body = await readJson(req); } catch (e) { return fail(res, 400, 'invalid_json', e.message); }
    if (!body.name || !/^[a-z0-9.-]+$/.test(body.name)) return fail(res, 400, 'invalid_name', 'Bucket name must be lowercase alphanumeric, dots or dashes.');
    const id = uid();
    try {
      db.prepare('INSERT INTO buckets (id,name,is_public,owner_id,created_at) VALUES (?,?,?,?,?)').run(id, body.name, body.is_public ? 1 : 0, user.id, now());
    } catch { return fail(res, 409, 'name_exists', 'A bucket with this name already exists.'); }
    return ok(res, { bucket: db.prepare('SELECT * FROM buckets WHERE id=?').get(id) }, 201);
  });
  router.add('DELETE', '/api/buckets/:id', async ({ res, params, user }) => {
    const b = getNamedOwned(res, 'buckets', params.id, user, 'bucket_not_found');
    if (!b) return;
    const objs = db.prepare('SELECT id FROM objects WHERE bucket_id=?').all(b.id);
    for (const o of objs) { try { fs.unlinkSync(path.join(OBJECTS_DIR, o.id)); } catch {} }
    db.prepare('DELETE FROM objects WHERE bucket_id=?').run(b.id);
    db.prepare('DELETE FROM buckets WHERE id=?').run(b.id);
    return ok(res, { deleted: true });
  });
  router.add('PUT', '/api/buckets/:id', async ({ req, res, params, user }) => {
    const b = getNamedOwned(res, 'buckets', params.id, user, 'bucket_not_found');
    if (!b) return;
    let body; try { body = await readJson(req); } catch (e) { return fail(res, 400, 'invalid_json', e.message); }
    db.prepare('UPDATE buckets SET is_public=? WHERE id=?').run(body.is_public ? 1 : 0, b.id);
    return ok(res, { bucket: db.prepare('SELECT * FROM buckets WHERE id=?').get(b.id) });
  });

  // ---- Objects ----
  const getBucket = (res, id, user) => getNamedOwned(res, 'buckets', id, user, 'bucket_not_found');
  router.add('GET', '/api/buckets/:id/objects', async ({ res, params, query, user }) => {
    const b = getBucket(res, params.id, user); if (!b) return;
    const prefix = query.prefix || '';
    const rows = db.prepare('SELECT id,bucket_id,key,content_type,size,etag,created_at FROM objects WHERE bucket_id=? AND key LIKE ? ORDER BY key')
      .all(b.id, prefix + '%');
    return ok(res, { objects: rows });
  });
  router.add('POST', '/api/buckets/:id/objects', async ({ req, res, params, user }) => {
    const b = getBucket(res, params.id, user); if (!b) return;
    const ct = req.headers['content-type'] || '';
    let key, data, contentType = 'application/octet-stream';
    if (ct.includes('multipart/form-data')) {
      const buf = await readBody(req, 100 * 1024 * 1024);
      const parsed = parseMultipart(req, buf);
      const file = parsed.files[0];
      if (!file) return fail(res, 400, 'no_file', 'Upload a file field.');
      key = parsed.fields.key || file.filename;
      data = file.data; contentType = file.contentType;
    } else {
      let body; try { body = await readJson(req); } catch (e) { return fail(res, 400, 'invalid_json', e.message); }
      if (!body.key || body.content === undefined) return fail(res, 400, 'invalid_object', 'key and content are required.');
      key = body.key;
      data = body.encoding === 'base64' ? Buffer.from(body.content, 'base64') : Buffer.from(String(body.content));
      contentType = body.content_type || 'application/octet-stream';
    }
    if (key.includes('..')) return fail(res, 400, 'invalid_key', 'Object key must not contain "..".');
    const existing = db.prepare('SELECT id FROM objects WHERE bucket_id=? AND key=?').get(b.id, key);
    const oid = existing ? existing.id : uid();
    fs.writeFileSync(path.join(OBJECTS_DIR, oid), data);
    const etag = crypto.createHash('md5').update(data).digest('hex');
    db.prepare(`INSERT INTO objects (id,bucket_id,key,content_type,size,etag,created_at) VALUES (?,?,?,?,?,?,?)
      ON CONFLICT(bucket_id,key) DO UPDATE SET content_type=excluded.content_type, size=excluded.size, etag=excluded.etag`)
      .run(oid, b.id, key, contentType, data.length, etag, now());
    return ok(res, { object: { id: oid, bucket_id: b.id, key, content_type: contentType, size: data.length, etag } }, 201);
  });
  router.add('GET', '/api/buckets/:id/objects/:key', async ({ res, params, user }) => {
    const b = getBucket(res, params.id, user); if (!b) return;
    const row = db.prepare('SELECT * FROM objects WHERE bucket_id=? AND key=?').get(b.id, params.key);
    if (!row) return fail(res, 404, 'object_not_found', 'Object not found.');
    const file = path.join(OBJECTS_DIR, row.id);
    if (!fs.existsSync(file)) return fail(res, 404, 'object_not_found', 'Object data missing on disk.');
    const data = fs.readFileSync(file);
    res.writeHead(200, { 'Content-Type': row.content_type || 'application/octet-stream', 'Content-Length': data.length, ETag: '"' + row.etag + '"' });
    res.end(data);
  });
  router.add('DELETE', '/api/buckets/:id/objects/:key', async ({ res, params, user }) => {
    const b = getBucket(res, params.id, user); if (!b) return;
    const row = db.prepare('SELECT * FROM objects WHERE bucket_id=? AND key=?').get(b.id, params.key);
    if (!row) return fail(res, 404, 'object_not_found', 'Object not found.');
    try { fs.unlinkSync(path.join(OBJECTS_DIR, row.id)); } catch {}
    db.prepare('DELETE FROM objects WHERE id=?').run(row.id);
    return ok(res, { deleted: true });
  });
  router.add('GET', '/api/buckets/:id/objects/:key/presign', async ({ res, params, query, user }) => {
    const b = getBucket(res, params.id, user); if (!b) return;
    const row = db.prepare('SELECT * FROM objects WHERE bucket_id=? AND key=?').get(b.id, params.key);
    if (!row) return fail(res, 404, 'object_not_found', 'Object not found.');
    const expiresIn = Math.min(parseInt(query.expires_in || '3600', 10), 7 * 24 * 3600);
    const expiresAt = Date.now() + expiresIn * 1000;
    const token = presignToken(b.id, params.key, expiresAt);
    return ok(res, { url: `/o/${encodeURIComponent(b.name)}/${encodeURIComponent(params.key)}?token=${token}`, expires_at: expiresAt, expires_in: expiresIn });
  });

  // ---- KV namespaces ----
  router.add('GET', '/api/kv-namespaces', async ({ res, user }) => {
    const { clause, params } = ownerWhere(user);
    return ok(res, { namespaces: db.prepare('SELECT * FROM kv_namespaces ' + clause + ' ORDER BY created_at DESC').all(...params) });
  });
  router.add('POST', '/api/kv-namespaces', async ({ req, res, user }) => {
    let body; try { body = await readJson(req); } catch (e) { return fail(res, 400, 'invalid_json', e.message); }
    if (!body.name) return fail(res, 400, 'invalid_name', 'name is required.');
    const id = uid();
    try { db.prepare('INSERT INTO kv_namespaces (id,name,owner_id,created_at) VALUES (?,?,?,?)').run(id, body.name, user.id, now()); }
    catch { return fail(res, 409, 'name_exists', 'A KV namespace with this name already exists.'); }
    return ok(res, { namespace: db.prepare('SELECT * FROM kv_namespaces WHERE id=?').get(id) }, 201);
  });
  router.add('DELETE', '/api/kv-namespaces/:id', async ({ res, params, user }) => {
    const ns = getNamedOwned(res, 'kv_namespaces', params.id, user, 'namespace_not_found');
    if (!ns) return;
    db.prepare('DELETE FROM kv WHERE namespace_id=?').run(ns.id);
    db.prepare('DELETE FROM kv_namespaces WHERE id=?').run(ns.id);
    return ok(res, { deleted: true });
  });

  // ---- KV keys ----
  const getNs = (res, id, user) => getNamedOwned(res, 'kv_namespaces', id, user, 'namespace_not_found');
  router.add('GET', '/api/kv/:namespace', async ({ res, params, query, user }) => {
    const ns = getNs(res, params.namespace, user); if (!ns) return;
    const prefix = query.prefix || '';
    const rows = db.prepare('SELECT key, value, expires_at FROM kv WHERE namespace_id=? AND key LIKE ? AND (expires_at IS NULL OR expires_at>?) ORDER BY key')
      .all(ns.id, prefix + '%', now());
    return ok(res, { keys: rows });
  });
  router.add('PUT', '/api/kv/:namespace/:key', async ({ req, res, params, user }) => {
    const ns = getNs(res, params.namespace, user); if (!ns) return;
    let body; try { body = await readJson(req); } catch (e) { return fail(res, 400, 'invalid_json', e.message); }
    if (body.value === undefined) return fail(res, 400, 'invalid_value', 'value is required.');
    const exp = body.ttl ? now() + parseInt(body.ttl, 10) * 1000 : null;
    db.prepare(`INSERT INTO kv (id,namespace_id,key,value,expires_at,created_at) VALUES (?,?,?,?,?,?)
      ON CONFLICT(namespace_id,key) DO UPDATE SET value=excluded.value, expires_at=excluded.expires_at`)
      .run(uid(), ns.id, params.key, String(body.value), exp, now());
    return ok(res, { key: params.key, value: String(body.value), expires_at: exp });
  });
  router.add('GET', '/api/kv/:namespace/:key', async ({ res, params, user }) => {
    const ns = getNs(res, params.namespace, user); if (!ns) return;
    const row = db.prepare('SELECT * FROM kv WHERE namespace_id=? AND key=?').get(ns.id, params.key);
    if (!row || (row.expires_at && row.expires_at < now())) return fail(res, 404, 'key_not_found', 'Key not found or expired.');
    return ok(res, { key: row.key, value: row.value, expires_at: row.expires_at });
  });
  router.add('DELETE', '/api/kv/:namespace/:key', async ({ res, params, user }) => {
    const ns = getNs(res, params.namespace, user); if (!ns) return;
    const info = db.prepare('DELETE FROM kv WHERE namespace_id=? AND key=?').run(ns.id, params.key);
    if (!info.changes) return fail(res, 404, 'key_not_found', 'Key not found.');
    return ok(res, { deleted: true });
  });

  // ---- D1 ----
  router.add('GET', '/api/d1', async ({ res, user }) => {
    const { clause, params } = ownerWhere(user);
    return ok(res, { databases: db.prepare('SELECT * FROM d1_databases ' + clause + ' ORDER BY created_at DESC').all(...params) });
  });
  router.add('POST', '/api/d1', async ({ req, res, user }) => {
    let body; try { body = await readJson(req); } catch (e) { return fail(res, 400, 'invalid_json', e.message); }
    if (!body.name || !/^[a-z0-9_-]+$/i.test(body.name)) return fail(res, 400, 'invalid_name', 'Database name must be alphanumeric, dashes or underscores.');
    const id = uid();
    try { db.prepare('INSERT INTO d1_databases (id,name,owner_id,created_at) VALUES (?,?,?,?)').run(id, body.name, user.id, now()); }
    catch { return fail(res, 409, 'name_exists', 'A D1 database with this name already exists.'); }
    const d = new DatabaseSync(path.join(D1_DIR, id + '.db'));
    d.exec('CREATE TABLE IF NOT EXISTS _meta (k TEXT PRIMARY KEY, v TEXT)');
    d.close();
    return ok(res, { database: db.prepare('SELECT * FROM d1_databases WHERE id=?').get(id) }, 201);
  });
  router.add('DELETE', '/api/d1/:id', async ({ res, params, user }) => {
    const d1db = getNamedOwned(res, 'd1_databases', params.id, user, 'database_not_found');
    if (!d1db) return;
    try { fs.unlinkSync(path.join(D1_DIR, d1db.id + '.db')); } catch {}
    db.prepare('DELETE FROM d1_databases WHERE id=?').run(d1db.id);
    return ok(res, { deleted: true });
  });
  router.add('POST', '/api/d1/:id/query', async ({ req, res, params, user }) => {
    const d1db = getNamedOwned(res, 'd1_databases', params.id, user, 'database_not_found');
    if (!d1db) return;
    let body; try { body = await readJson(req); } catch (e) { return fail(res, 400, 'invalid_json', e.message); }
    const sql = body.sql;
    if (!sql || typeof sql !== 'string') return fail(res, 400, 'invalid_sql', 'sql is required.');
    if (body.params !== undefined && !Array.isArray(body.params)) return fail(res, 400, 'invalid_params', 'params must be an array.');
    // SQL console guard (see backend/src/lib/sql-guard.js): one statement
    // only; DROP TABLE / DROP DATABASE / DELETE without WHERE / TRUNCATE /
    // ALTER / PRAGMA / ATTACH / DETACH / VACUUM / system tables blocked.
    const guardReason = checkSql(sql);
    if (guardReason) return fail(res, 400, 'sql_blocked', 'This statement is blocked by the SQL console guard: ' + guardReason);
    const d = new DatabaseSync(path.join(D1_DIR, d1db.id + '.db'));
    try {
      const stmt = d.prepare(sql);
      if (/^\s*select/i.test(sql)) {
        const rows = stmt.all(...(body.params || [])).slice(0, 1000);
        return ok(res, { rows, row_count: rows.length, limited_to: 1000 });
      }
      const info = stmt.run(...(body.params || []));
      return ok(res, { changes: info.changes, last_insert_rowid: Number(info.lastInsertRowid) });
    } catch (e) {
      return fail(res, 400, 'sql_error', e.message);
    } finally { d.close(); }
  });
  router.add('GET', '/api/d1/:id/export', async ({ res, params, user }) => {
    const d1db = getNamedOwned(res, 'd1_databases', params.id, user, 'database_not_found');
    if (!d1db) return;
    const file = path.join(D1_DIR, d1db.id + '.db');
    if (!fs.existsSync(file)) return fail(res, 404, 'database_not_found', 'Database file missing.');
    const data = fs.readFileSync(file);
    res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Disposition': `attachment; filename="${d1db.name}.db"`, 'Content-Length': data.length });
    res.end(data);
  });
  router.add('POST', '/api/d1/:id/import', async ({ req, res, params, user }) => {
    const d1db = getNamedOwned(res, 'd1_databases', params.id, user, 'database_not_found');
    if (!d1db) return;
    const ct = req.headers['content-type'] || '';
    const file = path.join(D1_DIR, d1db.id + '.db');
    if (ct.includes('multipart/form-data')) {
      const buf = await readBody(req, 50 * 1024 * 1024);
      const parsed = parseMultipart(req, buf);
      const f = parsed.files[0];
      if (!f) return fail(res, 400, 'no_file', 'Upload a .db file.');
      fs.writeFileSync(file, f.data);
      return ok(res, { imported: true, bytes: f.data.length });
    }
    let body; try { body = await readJson(req); } catch (e) { return fail(res, 400, 'invalid_json', e.message); }
    if (!body.sql) return fail(res, 400, 'invalid_sql', 'sql is required (or upload a .db file as multipart).');
    // Import may contain several statements; every one is guard-checked.
    const importGuard = checkSqlMulti(body.sql);
    if (importGuard) return fail(res, 400, 'sql_blocked', 'Blocked statement in import: ' + importGuard);
    const d = new DatabaseSync(file);
    try { d.exec(body.sql); } catch (e) { return fail(res, 400, 'sql_error', e.message); } finally { d.close(); }
    return ok(res, { imported: true });
  });

  // ---- Queues ----
  router.add('GET', '/api/queues', async ({ res, user }) => {
    const { clause, params } = ownerWhere(user);
    const queues = db.prepare('SELECT * FROM queues ' + clause + ' ORDER BY created_at DESC').all(...params);
    for (const q of queues) {
      q.pending = db.prepare("SELECT COUNT(*) c FROM queue_messages WHERE queue_id=? AND status='pending'").get(q.id).c;
      q.dead_letter = db.prepare('SELECT COUNT(*) c FROM dlq_messages WHERE queue_id=?').get(q.id).c;
    }
    return ok(res, { queues });
  });
  router.add('POST', '/api/queues', async ({ req, res, user }) => {
    let body; try { body = await readJson(req); } catch (e) { return fail(res, 400, 'invalid_json', e.message); }
    if (!body.name) return fail(res, 400, 'invalid_name', 'name is required.');
    if (body.consumer_worker_id) {
      const w = db.prepare('SELECT * FROM workers WHERE id=? OR name=?').get(body.consumer_worker_id, body.consumer_worker_id);
      if (!w || (!isAdmin(user) && w.owner_id !== user.id)) return fail(res, 404, 'worker_not_found', 'Consumer worker not found.');
      body.consumer_worker_id = w.id;
    }
    const id = uid();
    try {
      db.prepare('INSERT INTO queues (id,name,consumer_worker_id,owner_id,created_at) VALUES (?,?,?,?,?)').run(id, body.name, body.consumer_worker_id || null, user.id, now());
    } catch { return fail(res, 409, 'name_exists', 'A queue with this name already exists.'); }
    return ok(res, { queue: db.prepare('SELECT * FROM queues WHERE id=?').get(id) }, 201);
  });
  router.add('DELETE', '/api/queues/:id', async ({ res, params, user }) => {
    const q = getNamedOwned(res, 'queues', params.id, user, 'queue_not_found');
    if (!q) return;
    db.prepare('DELETE FROM queue_messages WHERE queue_id=?').run(q.id);
    db.prepare('DELETE FROM dlq_messages WHERE queue_id=?').run(q.id);
    db.prepare('DELETE FROM queues WHERE id=?').run(q.id);
    return ok(res, { deleted: true });
  });
  router.add('POST', '/api/queues/:id/send', async ({ req, res, params, user }) => {
    const q = getNamedOwned(res, 'queues', params.id, user, 'queue_not_found');
    if (!q) return;
    let body; try { body = await readJson(req); } catch (e) { return fail(res, 400, 'invalid_json', e.message); }
    const message = body.message !== undefined ? body.message : body;
    const id = uid();
    db.prepare('INSERT INTO queue_messages (id,queue_id,body,attempts,status,next_attempt_at,created_at) VALUES (?,?,?,?,?,?,?)')
      .run(id, q.id, JSON.stringify(message), 0, 'pending', now(), now());
    setImmediate(() => { try { require('../lib/queues').processQueue(q.id); } catch {} });
    return ok(res, { message: { id, queue_id: q.id, body: message } }, 201);
  });
  router.add('GET', '/api/queues/:id/dlq', async ({ res, params, user }) => {
    const q = getNamedOwned(res, 'queues', params.id, user, 'queue_not_found');
    if (!q) return;
    const rows = db.prepare('SELECT * FROM dlq_messages WHERE queue_id=? ORDER BY created_at DESC LIMIT 100').all(q.id)
      .map((r) => ({ ...r, body: JSON.parse(r.body) }));
    return ok(res, { dead_letter: rows });
  });
};

module.exports.helpers = { verifyPresign, OBJECTS_DIR };
