// SB Cloud — Durable Objects: one in-memory actor per (class, id), serialized
// requests (a queue per actor, one request at a time), SQLite state per object,
// and a simple WebSocket room: GET /ws/do/:class/:id broadcasts to the room.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');
const { db, uid, now, DATA_DIR } = require('../lib/db');
const { ok, fail, readJson, readBody } = require('../lib/util');
const { verifyJwt } = require('../lib/auth');
const { isAdmin } = require('../lib/ownership');

// Durable Object ownership (table do_objects in the main DB): the first
// caller to touch a (class, id) owns it; later callers from another
// account get 404. A state file on disk with no registry row is a legacy
// object from before ownership existed — admin-only (fail closed).
function checkDoOwner(res, cls, id, user) {
  const row = db.prepare('SELECT owner_id FROM do_objects WHERE class=? AND id=?').get(cls, id);
  if (row) {
    if (isAdmin(user) || row.owner_id === user.id) return true;
    fail(res, 404, 'do_not_found', 'Durable Object not found.');
    return false;
  }
  if (fs.existsSync(doDbPath(cls, id))) {
    if (!isAdmin(user)) { fail(res, 404, 'do_not_found', 'Durable Object not found.'); return false; }
    db.prepare('INSERT OR IGNORE INTO do_objects (class,id,owner_id,created_at) VALUES (?,?,?,?)').run(cls, id, user.id, now());
    return true;
  }
  db.prepare('INSERT INTO do_objects (class,id,owner_id,created_at) VALUES (?,?,?,?)').run(cls, id, user.id, now());
  return true;
}
function validDoName(s) { return typeof s === 'string' && /^[a-zA-Z0-9._-]{1,64}$/.test(s); }

const DO_DIR = path.join(DATA_DIR, 'do');
fs.mkdirSync(DO_DIR, { recursive: true });

const actors = new Map(); // key -> { queue: [], busy: bool }
const rooms = new Map(); // key -> Set of ws sockets

function actorKey(cls, id) { return cls + ':' + id; }
function doDbPath(cls, id) {
  const safe = (cls + '-' + id).replace(/[^a-zA-Z0-9._-]/g, '_');
  return path.join(DO_DIR, safe + '.db');
}
function openDoDb(cls, id) {
  const d = new DatabaseSync(doDbPath(cls, id));
  d.exec('CREATE TABLE IF NOT EXISTS state (k TEXT PRIMARY KEY, v TEXT); CREATE TABLE IF NOT EXISTS log (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, method TEXT, path TEXT, status INTEGER)');
  return d;
}

function enqueueActor(key, fn) {
  let actor = actors.get(key);
  if (!actor) { actor = { queue: [], busy: false }; actors.set(key, actor); }
  return new Promise((resolve, reject) => {
    actor.queue.push({ fn, resolve, reject });
    pumpActor(actor);
  });
}
async function pumpActor(actor) {
  if (actor.busy) return;
  const item = actor.queue.shift();
  if (!item) return;
  actor.busy = true;
  try { item.resolve(await item.fn()); } catch (e) { item.reject(e); }
  finally { actor.busy = false; pumpActor(actor); }
}

// Minimal WebSocket frame handling (text frames only, no masking from server).
function wsAcceptKey(key) {
  return crypto.createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
}
function wsEncode(text) {
  const payload = Buffer.from(text, 'utf8');
  let header;
  if (payload.length < 126) { header = Buffer.from([0x81, payload.length]); }
  else if (payload.length < 65536) { header = Buffer.alloc(4); header[0] = 0x81; header[1] = 126; header.writeUInt16BE(payload.length, 2); }
  else { header = Buffer.alloc(10); header[0] = 0x81; header[1] = 127; header.writeBigUInt64BE(BigInt(payload.length), 2); }
  return Buffer.concat([header, payload]);
}
function wsDecode(buf) {
  // Returns { frames: [strings], rest: Buffer }. Handles masked client frames.
  const frames = [];
  let offset = 0;
  while (offset + 2 <= buf.length) {
    const b0 = buf[offset], b1 = buf[offset + 1];
    const op = b0 & 0x0f;
    let len = b1 & 0x7f;
    let pos = offset + 2;
    if (len === 126) { if (pos + 2 > buf.length) break; len = buf.readUInt16BE(pos); pos += 2; }
    else if (len === 127) { if (pos + 8 > buf.length) break; len = Number(buf.readBigUInt64BE(pos)); pos += 8; }
    const masked = (b1 & 0x80) !== 0;
    let mask;
    if (masked) { if (pos + 4 > buf.length) break; mask = buf.slice(pos, pos + 4); pos += 4; }
    if (pos + len > buf.length) break;
    let payload = buf.slice(pos, pos + len);
    if (masked) { payload = Buffer.from(payload); for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i % 4]; }
    if (op === 1) frames.push(payload.toString('utf8'));
    if (op === 8) frames.push(null); // close
    offset = pos + len;
  }
  return { frames, rest: buf.slice(offset) };
}
function handleWsUpgrade(req, socket, head) {
  const m = req.url.match(/^\/ws\/do\/([^/]+)\/([^/?]+)/);
  if (!m) { socket.destroy(); return; }
  // The WebSocket handshake carries no Authorization header from browsers,
  // so the token comes from ?token= or the sbcloud_session cookie. Without
  // a valid token the room never opens (previously anyone could join any
  // room and read its broadcasts).
  let token = null;
  try { token = new URL(req.url, 'http://localhost').searchParams.get('token'); } catch {}
  if (!token) {
    const cookie = String(req.headers.cookie || '');
    const mm = cookie.match(/(?:^|;\s*)sbcloud_session=([^;]+)/);
    if (mm) token = decodeURIComponent(mm[1]);
  }
  // The JWT payload carries `sub` (user id), not `id` — resolve it to the
  // DB user row exactly like requireAuth does. Using the raw payload here
  // made user.id undefined, which crashed the whole process on the first
  // WS connect (SQLite cannot bind undefined).
  const payload = token ? verifyJwt(token) : null;
  const user = payload ? db.prepare('SELECT * FROM users WHERE id = ?').get(payload.sub) : null;
  if (!user) {
    socket.write('HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\n\r\n{"ok":false,"error":{"code":"unauthorized","message":"A valid JWT (?token= or sbcloud_session cookie) is required for Durable Object rooms."}}');
    socket.destroy();
    return;
  }
  const cls = decodeURIComponent(m[1]), oid = decodeURIComponent(m[2]);
  if (!validDoName(cls) || !validDoName(oid)) { socket.destroy(); return; }
  // Ownership check reuses the REST registry; a denied room answers 404
  // in the HTTP upgrade response so the room name is not confirmed.
  const row = db.prepare('SELECT owner_id FROM do_objects WHERE class=? AND id=?').get(cls, oid);
  if (row && !isAdmin(user) && row.owner_id !== user.id) {
    socket.write('HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\n\r\n{"ok":false,"error":{"code":"do_not_found","message":"Durable Object not found."}}');
    socket.destroy();
    return;
  }
  if (!row && !fs.existsSync(doDbPath(cls, oid))) {
    db.prepare('INSERT INTO do_objects (class,id,owner_id,created_at) VALUES (?,?,?,?)').run(cls, oid, user.id, now());
  }
  if (!row && fs.existsSync(doDbPath(cls, oid)) && !isAdmin(user)) {
    socket.write('HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\n\r\n{"ok":false,"error":{"code":"do_not_found","message":"Durable Object not found."}}');
    socket.destroy();
    return;
  }
  const key = actorKey(cls, oid);
  const accept = wsAcceptKey(req.headers['sec-websocket-key'] || '');
  socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ' + accept + '\r\n\r\n');
  let room = rooms.get(key);
  if (!room) { room = new Set(); rooms.set(key, room); }
  room.add(socket);
  socket.write(wsEncode(JSON.stringify({ type: 'connected', room: key, peers: room.size })));
  let buf = Buffer.concat([head || Buffer.alloc(0)]);
  socket.on('data', (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    const { frames, rest } = wsDecode(buf);
    buf = rest;
    for (const frame of frames) {
      if (frame === null) { socket.end(); return; }
      // Broadcast to everyone else in the room.
      for (const peer of room) {
        if (peer !== socket && !peer.destroyed) { try { peer.write(wsEncode(frame)); } catch {} }
      }
    }
  });
  socket.on('close', () => { room.delete(socket); if (!room.size) rooms.delete(key); });
  socket.on('error', () => { room.delete(socket); });
}

module.exports = (router) => {
  // REST: GET/POST/PUT/DELETE /api/do/:class/:id with optional ?key= for state get/set.
  const doHandler = async ({ req, res, params, query, user }) => {
    const cls = params.class, id = params.id;
    if (!validDoName(cls) || !validDoName(id)) return fail(res, 400, 'invalid_do', 'class and id must be 1-64 chars of letters, digits, dot, dash or underscore.');
    if (!checkDoOwner(res, cls, id, user)) return;
    const key = actorKey(cls, id);
    try {
      const result = await enqueueActor(key, async () => {
        const d = openDoDb(cls, id);
        try {
          let body = null;
          if (req.method === 'POST' || req.method === 'PUT') {
            const buf = await readBody(req);
            try { body = buf.length ? JSON.parse(buf.toString('utf8')) : {}; }
            catch { throw Object.assign(new Error('Request body must be valid JSON.'), { status: 400 }); }
          }
          const method = req.method;
          if (method === 'GET' && query.key) {
            const row = d.prepare('SELECT v FROM state WHERE k=?').get(query.key);
            return { status: 200, data: { key: query.key, value: row ? JSON.parse(row.v) : null } };
          }
          if (method === 'GET') {
            const rows = d.prepare('SELECT k, v FROM state').all();
            return { status: 200, data: { object: { class: cls, id }, state: Object.fromEntries(rows.map((r) => [r.k, JSON.parse(r.v)])) } };
          }
          if (method === 'POST' || method === 'PUT') {
            if (!body || typeof body !== 'object') throw Object.assign(new Error('JSON body with key/value required'), { status: 400 });
            const k = body.key, v = body.value;
            if (!k || typeof k !== 'string' || k.length > 128) throw Object.assign(new Error('key is required (string, max 128 characters).'), { status: 400 });
            if (JSON.stringify(v).length > 1000000) throw Object.assign(new Error('value is too large (max 1 MB of JSON).'), { status: 400 });
            d.prepare('INSERT INTO state (k,v) VALUES (?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v').run(k, JSON.stringify(v));
            d.prepare('INSERT INTO log (ts,method,path,status) VALUES (?,?,?,?)').run(now(), method, '/' + cls + '/' + id, 200);
            return { status: 200, data: { key: k, value: v } };
          }
          if (method === 'DELETE') {
            if (query.key) d.prepare('DELETE FROM state WHERE k=?').run(query.key);
            else d.prepare('DELETE FROM state').run();
            return { status: 200, data: { deleted: true } };
          }
          throw Object.assign(new Error('method not supported'), { status: 405 });
        } finally { d.close(); }
      });
      return ok(res, result.data, result.status);
    } catch (e) {
      return fail(res, e.status || 500, 'do_error', e.message || String(e));
    }
  };
  router.add('GET', '/api/do/:class/:id', doHandler);
  router.add('POST', '/api/do/:class/:id', doHandler);
  router.add('PUT', '/api/do/:class/:id', doHandler);
  router.add('DELETE', '/api/do/:class/:id', doHandler);
};

module.exports.handleWsUpgrade = handleWsUpgrade;
module.exports.rooms = rooms;
