// SB Cloud — tunnel origins: a PaaS agent (or any agent) connects outbound
// over a WebSocket and becomes the origin for a zone whose origin_protocol
// is "tunnel". The relay never dials out: the agent dials in, authenticates
// with a per-tunnel token, and the relay multiplexes HTTP request/response
// pairs over that one connection (correlation ids).
//
// Wire protocol (also documented in platform/tunnel-agent/README.md of the
// sb-paas repo — the agent and this relay implement the two sides of it):
//   agent -> relay (first message, text JSON):
//     {"type":"auth","id":"paas","token":"<64 hex chars>"}
//   relay -> agent (text JSON):
//     {"type":"auth-ok","tunnel":"paas"}
//     {"type":"auth-error","error":"unknown_tunnel"|"invalid_token"|"id_mismatch"}
//   relay -> agent (request): text JSON header, then (only when bodyLen > 0)
//   exactly one binary frame carrying the raw request body:
//     {"type":"request","id":"<corr>","method":"GET","path":"/login?x=1",
//      "headers":[["host","paas.sbmedia.my.id"],["accept","text/html"]],
//      "bodyLen":0}
//   agent -> relay (response): text JSON header, then (only when bodyLen > 0)
//   exactly one binary frame carrying the raw response body:
//     {"type":"response","id":"<corr>","status":200,
//      "headers":[["content-type","text/html"]],"bodyLen":123}
//   Headers are [name, value] pairs so repeated headers (set-cookie)
//   survive the trip. Ping/pong and close are plain WebSocket frames
//   (RFC 6455). A request/response whose bodyLen is 0 has no body frame.
//
// Limits (from DAFTAR-KEBUTUHAN-TUNNEL): one HTTP body <= 20 MB, one WS
// message <= 22 MB, 15 s per request, max 100 requests in flight per
// tunnel, one live connection per tunnel id (a new connection replaces the
// old one, logged as `replaced`).
//
// The token is stored only as a SHA-256 hash and is never written to a log,
// a response, or an error message. The full token is returned exactly once,
// by POST /api/tunnels (and by rotate) — after that only its hash exists.
const crypto = require('node:crypto');
const { db, now } = require('../lib/db');
const { ok, fail, readJson, sha256 } = require('../lib/util');
const { requireAdmin } = require('../lib/ownership');

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const MAX_WS_MESSAGE = 22 * 1024 * 1024; // one WS message, per the tunnel spec
const MAX_BODY = 20 * 1024 * 1024; // one HTTP body, per the tunnel spec
const MAX_INFLIGHT = 100; // requests in flight per tunnel
const REQUEST_TIMEOUT_MS = 15000; // per request, per the tunnel spec
const AUTH_TIMEOUT_MS = 10000; // agent must authenticate shortly after connect
const TUNNEL_ID_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/i;

// Hop-by-hop headers are never forwarded across the tunnel in either
// direction; the relay and the agent each manage their own connection.
const HOP_HEADERS = new Set(['connection', 'keep-alive', 'transfer-encoding', 'upgrade', 'proxy-connection', 'te', 'trailer']);

function tunnelError(code, message) {
  const e = new Error(message);
  e.code = code;
  return e;
}
function validTunnelId(id) {
  return typeof id === 'string' && TUNNEL_ID_RE.test(id);
}

// ---- Minimal RFC 6455 framing (server side, following routes/do.js) ----
// Server frames are never masked; client frames must be unmasked by us.
// The decoder reassembles fragmented messages and answers pings.
function wsAcceptKey(key) {
  return crypto.createHash('sha1').update(key + WS_GUID).digest('base64');
}
function wsEncodeFrame(opcode, payload) {
  const len = payload.length;
  let header;
  if (len < 126) { header = Buffer.from([0x80 | opcode, len]); }
  else if (len < 65536) { header = Buffer.alloc(4); header[0] = 0x80 | opcode; header[1] = 126; header.writeUInt16BE(len, 2); }
  else { header = Buffer.alloc(10); header[0] = 0x80 | opcode; header[1] = 127; header.writeBigUInt64BE(BigInt(len), 2); }
  return Buffer.concat([header, payload]);
}
function wsEncodeText(text) { return wsEncodeFrame(0x1, Buffer.from(text, 'utf8')); }
function wsEncodeBinary(buf) { return wsEncodeFrame(0x2, buf); }

class WsDecoder {
  constructor() { this.buf = Buffer.alloc(0); this.frags = []; this.fragOpcode = 0; this.fragLen = 0; }
  // Feed a chunk; returns { messages: [{opcode, payload}], pings: [Buffer],
  // closed: bool, tooBig: bool, protocolError: bool }.
  feed(chunk) {
    this.buf = Buffer.concat([this.buf, chunk]);
    const out = { messages: [], pings: [], closed: false, tooBig: false, protocolError: false };
    for (;;) {
      if (this.buf.length < 2) break;
      const b0 = this.buf[0], b1 = this.buf[1];
      const fin = (b0 & 0x80) !== 0;
      const op = b0 & 0x0f;
      let len = b1 & 0x7f;
      let pos = 2;
      if (len === 126) { if (this.buf.length < pos + 2) break; len = this.buf.readUInt16BE(pos); pos += 2; }
      else if (len === 127) {
        if (this.buf.length < pos + 8) break;
        const big = this.buf.readBigUInt64BE(pos);
        if (big > BigInt(MAX_WS_MESSAGE)) { out.tooBig = true; return out; }
        len = Number(big); pos += 8;
      }
      if (len > MAX_WS_MESSAGE || this.fragLen + len > MAX_WS_MESSAGE) { out.tooBig = true; return out; }
      const masked = (b1 & 0x80) !== 0;
      let mask = null;
      if (masked) { if (this.buf.length < pos + 4) break; mask = this.buf.subarray(pos, pos + 4); pos += 4; }
      if (this.buf.length < pos + len) break;
      let payload = this.buf.subarray(pos, pos + len);
      if (masked) { payload = Buffer.from(payload); for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i % 4]; }
      this.buf = this.buf.subarray(pos + len);
      if (op === 0x9) { out.pings.push(Buffer.from(payload)); continue; } // ping
      if (op === 0xA) continue; // pong: ignore
      if (op === 0x8) { out.closed = true; break; } // close
      if (op === 0x0) { // continuation
        if (!this.frags.length) continue; // stray continuation: ignore
        this.frags.push(payload); this.fragLen += payload.length;
        if (fin) {
          const full = Buffer.concat(this.frags);
          const opc = this.fragOpcode;
          this.frags = []; this.fragOpcode = 0; this.fragLen = 0;
          out.messages.push({ opcode: opc, payload: full });
        }
        continue;
      }
      if (op === 0x1 || op === 0x2) {
        if (!fin) { this.frags = [payload]; this.fragOpcode = op; this.fragLen = payload.length; continue; }
        out.messages.push({ opcode: op, payload: Buffer.from(payload) });
        continue;
      }
      out.protocolError = true; return out; // unknown opcode
    }
    return out;
  }
}

// Headers cross the tunnel as [name, value] pairs (repeated headers such
// as set-cookie survive); hop-by-hop headers are dropped on both sides.
function headersToPairs(headers) {
  const pairs = [];
  for (const [k, v] of Object.entries(headers || {})) {
    const name = String(k).toLowerCase();
    if (HOP_HEADERS.has(name)) continue;
    if (Array.isArray(v)) for (const item of v) pairs.push([name, String(item)]);
    else if (v !== undefined) pairs.push([name, String(v)]);
  }
  return pairs;
}
function headersFromPairs(pairs) {
  const out = {};
  if (!Array.isArray(pairs)) return out;
  for (const pair of pairs) {
    if (!Array.isArray(pair) || pair.length !== 2) continue;
    const name = String(pair[0]).toLowerCase();
    const value = String(pair[1]);
    if (HOP_HEADERS.has(name) || name === 'content-length') continue;
    if (out[name] === undefined) out[name] = value;
    else if (Array.isArray(out[name])) out[name].push(value);
    else out[name] = [out[name], value];
  }
  return out;
}

// ---- In-memory tunnel registry (one process, one replica — see the
// tunnel needs list: the registry is per-process by design) ----
const registry = new Map(); // tunnel id -> connection

// Keep relay -> agent connections alive through idle timeouts on the path
// (Railway etc.): ping every 30 s; the agent's WebSocket answers pong
// automatically. A dead socket is reaped on write failure or close.
setInterval(() => {
  for (const conn of registry.values()) {
    if (!conn.authed || conn.socket.destroyed) continue;
    if (!sendFrame(conn, wsEncodeFrame(0x9, Buffer.alloc(0)))) {
      try { conn.socket.destroy(); } catch {}
    }
  }
}, 30000).unref();

function getTunnelStatus(id) {
  const row = db.prepare('SELECT * FROM tunnels WHERE id=?').get(id);
  if (!row) return { exists: false, connected: false };
  const conn = registry.get(id);
  return {
    exists: true,
    connected: !!(conn && conn.authed && !conn.socket.destroyed),
    created_at: row.created_at, updated_at: row.updated_at,
  };
}
function isTunnelConnected(id) { return getTunnelStatus(id).connected; }

function dropTunnelConnection(id) {
  const conn = registry.get(id);
  if (conn) { try { conn.socket.destroy(); } catch {} }
}

function rejectPending(conn, err) {
  for (const [, p] of conn.pending) { clearTimeout(p.timer); p.reject(err); }
  conn.pending.clear();
  if (conn.awaitingBody) {
    clearTimeout(conn.awaitingBody.timer);
    conn.awaitingBody.reject(err);
    conn.awaitingBody = null;
  }
}
function cleanupConn(conn) {
  if (conn.authTimer) { clearTimeout(conn.authTimer); conn.authTimer = null; }
  if (registry.get(conn.id) === conn) registry.delete(conn.id);
  if (conn.authed) console.log('[tunnel] ' + conn.id + ' disconnected');
  rejectPending(conn, tunnelError('tunnel_closed', 'tunnel connection closed'));
}
function registerTunnel(conn) {
  const old = registry.get(conn.id);
  if (old && old !== conn) {
    // One tunnel id = one live connection: the new agent takes over.
    console.log('[tunnel] ' + conn.id + ' connection replaced');
    try { old.socket.destroy(); } catch {}
  }
  registry.set(conn.id, conn);
}
function sendFrame(conn, frame) {
  if (conn.socket.destroyed) return false;
  try { conn.socket.write(frame); return true; } catch { return false; }
}
function sendAuthError(conn, error) {
  sendFrame(conn, wsEncodeText(JSON.stringify({ type: 'auth-error', error })));
  try { conn.socket.end(); } catch {}
  setTimeout(() => { try { conn.socket.destroy(); } catch {} }, 500).unref?.();
}

// Forward one HTTP request over the tunnel and wait for the response.
// Resolves { status, headers, body } or rejects with a tunnel_* error:
// tunnel_unavailable (no agent connected), tunnel_timeout (agent connected
// but silent for REQUEST_TIMEOUT_MS), tunnel_overloaded (>100 in flight),
// tunnel_closed (connection dropped mid-flight).
function tunnelRequest(tunnelId, { method, path, headers, body, timeoutMs = REQUEST_TIMEOUT_MS }) {
  const conn = registry.get(tunnelId);
  if (!conn || !conn.authed || conn.socket.destroyed) {
    return Promise.reject(tunnelError('tunnel_unavailable', 'tunnel agent is not connected'));
  }
  if (conn.pending.size >= MAX_INFLIGHT) {
    return Promise.reject(tunnelError('tunnel_overloaded', 'too many requests in flight on this tunnel'));
  }
  const id = crypto.randomBytes(12).toString('hex');
  const bodyBuf = body && body.length ? Buffer.from(body) : null;
  const pairs = headersToPairs(headers).filter(([n]) => n !== 'content-length');
  if (bodyBuf) pairs.push(['content-length', String(bodyBuf.length)]);
  const header = { type: 'request', id, method, path, headers: pairs, bodyLen: bodyBuf ? bodyBuf.length : 0 };
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      conn.pending.delete(id);
      if (conn.awaitingBody && conn.awaitingBody.id === id) conn.awaitingBody = null;
      reject(tunnelError('tunnel_timeout', 'tunnel agent did not answer within ' + Math.round(timeoutMs / 1000) + 's'));
    }, timeoutMs);
    if (timer.unref) timer.unref();
    conn.pending.set(id, { resolve, reject, timer });
    if (!sendFrame(conn, wsEncodeText(JSON.stringify(header))) || (bodyBuf && !sendFrame(conn, wsEncodeBinary(bodyBuf)))) {
      clearTimeout(timer);
      conn.pending.delete(id);
      reject(tunnelError('tunnel_closed', 'tunnel connection write failed'));
    }
  });
}

function onTunnelMessage(conn, opcode, payload) {
  // ---- Before auth: the first message must be the auth envelope. ----
  if (!conn.authed) {
    if (opcode !== 1) { try { conn.socket.destroy(); } catch {} return; }
    let msg = null;
    try { msg = JSON.parse(payload.toString('utf8')); } catch { /* fall through to auth-error */ }
    if (!msg || msg.type !== 'auth' || typeof msg.id !== 'string' || typeof msg.token !== 'string') {
      sendAuthError(conn, 'invalid_token');
      return;
    }
    if (msg.id !== conn.id) { sendAuthError(conn, 'id_mismatch'); return; }
    const row = db.prepare('SELECT * FROM tunnels WHERE id=?').get(conn.id);
    if (!row) { sendAuthError(conn, 'unknown_tunnel'); return; }
    // Constant-time compare of the SHA-256 hashes (the token itself is
    // never stored and never logged).
    const a = Buffer.from(sha256(msg.token));
    const b = Buffer.from(row.token_hash);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      sendAuthError(conn, 'invalid_token');
      return;
    }
    conn.authed = true;
    if (conn.authTimer) { clearTimeout(conn.authTimer); conn.authTimer = null; }
    registerTunnel(conn);
    sendFrame(conn, wsEncodeText(JSON.stringify({ type: 'auth-ok', tunnel: conn.id })));
    console.log('[tunnel] ' + conn.id + ' connected');
    return;
  }
  // ---- After auth: response headers (text) + optional body (binary). ----
  if (conn.awaitingBody) {
    if (opcode !== 2) {
      // The agent owes a body frame; anything else is a protocol violation.
      console.error('[tunnel] ' + conn.id + ' protocol error: expected binary body frame');
      try { conn.socket.destroy(); } catch {}
      return;
    }
    const aw = conn.awaitingBody;
    conn.awaitingBody = null;
    if (payload.length !== aw.bodyLen) {
      clearTimeout(aw.timer);
      aw.reject(tunnelError('tunnel_bad_response', 'agent sent a body of ' + payload.length + ' bytes, expected ' + aw.bodyLen));
      return;
    }
    clearTimeout(aw.timer);
    aw.resolve({ status: aw.status, headers: headersFromPairs(aw.headers), body: Buffer.from(payload) });
    return;
  }
  if (opcode === 1) {
    let msg = null;
    try { msg = JSON.parse(payload.toString('utf8')); } catch { /* malformed: ignore */ }
    if (!msg || msg.type !== 'response' || typeof msg.id !== 'string') return; // unknown message: ignore
    const p = conn.pending.get(msg.id);
    if (!p) return; // late response for an already-timed-out request: ignore
    const bodyLen = msg.bodyLen || 0;
    if (typeof msg.status !== 'number' || msg.status < 100 || msg.status > 599 || bodyLen < 0 || bodyLen > MAX_BODY) {
      conn.pending.delete(msg.id);
      clearTimeout(p.timer);
      p.reject(tunnelError('tunnel_bad_response', 'agent sent an invalid response'));
      return;
    }
    if (bodyLen === 0) {
      conn.pending.delete(msg.id);
      clearTimeout(p.timer);
      p.resolve({ status: msg.status, headers: headersFromPairs(msg.headers), body: Buffer.alloc(0) });
    } else {
      conn.pending.delete(msg.id);
      conn.awaitingBody = { id: msg.id, status: msg.status, headers: msg.headers, bodyLen, resolve: p.resolve, reject: p.reject, timer: p.timer };
    }
    return;
  }
  // A stray binary frame outside a response body: ignore.
}

function handleTunnelWsUpgrade(req, socket, head) {
  const urlPath = (req.url || '').split('?')[0];
  const m = urlPath.match(/^\/ws\/([A-Za-z0-9][A-Za-z0-9_-]*)-tunnel$/);
  if (!m) { socket.destroy(); return; }
  const tunnelId = m[1];
  const key = req.headers['sec-websocket-key'];
  if (!key) { socket.destroy(); return; }
  socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ' + wsAcceptKey(key) + '\r\n\r\n');
  const conn = { id: tunnelId, socket, decoder: new WsDecoder(), pending: new Map(), awaitingBody: null, authed: false, authTimer: null };
  conn.authTimer = setTimeout(() => {
    if (!conn.authed) { try { socket.destroy(); } catch {} }
  }, AUTH_TIMEOUT_MS);
  if (conn.authTimer.unref) conn.authTimer.unref();
  const pump = (chunk) => {
    let out;
    try { out = conn.decoder.feed(chunk); } catch { try { socket.destroy(); } catch {} return; }
    if (out.tooBig || out.protocolError) { try { socket.destroy(); } catch {} return; }
    for (const ping of out.pings) sendFrame(conn, wsEncodeFrame(0xA, ping));
    for (const msg of out.messages) {
      try { onTunnelMessage(conn, msg.opcode, msg.payload); } catch (e) {
        console.error('[server] tunnel ws upgrade error', e && e.message ? e.message : String(e));
      }
      if (socket.destroyed) return;
    }
    if (out.closed) { try { socket.end(); } catch {} }
  };
  if (head && head.length) pump(head);
  socket.on('data', pump);
  socket.on('close', () => cleanupConn(conn));
  socket.on('error', () => cleanupConn(conn));
}

// ---- REST: /api/tunnels (admin only; the router already enforces JWT) ----
function tunnelOut(id, row) {
  const st = getTunnelStatus(id);
  return { id, connected: st.connected, created_at: row.created_at, updated_at: row.updated_at };
}

module.exports = (router) => {
  router.add('POST', '/api/tunnels', async ({ req, res, user }) => {
    if (!requireAdmin(res, user)) return;
    let body; try { body = await readJson(req); } catch (e) { return fail(res, 400, 'invalid_json', e.message); }
    if (!validTunnelId(body.id)) return fail(res, 400, 'invalid_tunnel', 'id is required: 1-64 chars, letters, digits, dash, underscore, starting with a letter or digit.');
    if (db.prepare('SELECT 1 FROM tunnels WHERE id=?').get(body.id)) return fail(res, 409, 'tunnel_exists', 'A tunnel with this id already exists.');
    // The full token is returned exactly once, here. Only its SHA-256
    // hash is stored; the token itself is never logged or stored.
    const token = crypto.randomBytes(32).toString('hex');
    const ts = now();
    db.prepare('INSERT INTO tunnels (id,token_hash,created_at,updated_at) VALUES (?,?,?,?)').run(body.id, sha256(token), ts, ts);
    return ok(res, { tunnel: { id: body.id, connected: false, created_at: ts, updated_at: ts }, token }, 201);
  });
  router.add('GET', '/api/tunnels', async ({ res, user }) => {
    if (!requireAdmin(res, user)) return;
    const rows = db.prepare('SELECT * FROM tunnels ORDER BY created_at').all();
    return ok(res, { tunnels: rows.map((r) => tunnelOut(r.id, r)) });
  });
  router.add('GET', '/api/tunnels/:id', async ({ res, params, user }) => {
    if (!requireAdmin(res, user)) return;
    const row = db.prepare('SELECT * FROM tunnels WHERE id=?').get(params.id);
    if (!row) return fail(res, 404, 'tunnel_not_found', 'Tunnel not found.');
    return ok(res, { tunnel: tunnelOut(params.id, row) });
  });
  router.add('POST', '/api/tunnels/:id/rotate', async ({ res, params, user }) => {
    if (!requireAdmin(res, user)) return;
    const row = db.prepare('SELECT * FROM tunnels WHERE id=?').get(params.id);
    if (!row) return fail(res, 404, 'tunnel_not_found', 'Tunnel not found.');
    // The old token dies immediately and the live connection is dropped;
    // the operator restarts the agent with the new token.
    const token = crypto.randomBytes(32).toString('hex');
    const ts = now();
    db.prepare('UPDATE tunnels SET token_hash=?, updated_at=? WHERE id=?').run(sha256(token), ts, params.id);
    dropTunnelConnection(params.id);
    return ok(res, { tunnel: { id: params.id, connected: false, created_at: row.created_at, updated_at: ts }, token });
  });
  router.add('DELETE', '/api/tunnels/:id', async ({ res, params, user }) => {
    if (!requireAdmin(res, user)) return;
    const row = db.prepare('SELECT * FROM tunnels WHERE id=?').get(params.id);
    if (!row) return fail(res, 404, 'tunnel_not_found', 'Tunnel not found.');
    dropTunnelConnection(params.id);
    db.prepare('DELETE FROM tunnels WHERE id=?').run(params.id);
    return ok(res, { deleted: true });
  });
};

module.exports.handleTunnelWsUpgrade = handleTunnelWsUpgrade;
module.exports.tunnelRequest = tunnelRequest;
module.exports.getTunnelStatus = getTunnelStatus;
module.exports.isTunnelConnected = isTunnelConnected;
module.exports.dropTunnelConnection = dropTunnelConnection;
module.exports.TUNNEL_LIMITS = { MAX_WS_MESSAGE, MAX_BODY, MAX_INFLIGHT, REQUEST_TIMEOUT_MS, AUTH_TIMEOUT_MS };
