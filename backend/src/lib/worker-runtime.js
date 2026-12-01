// SB Cloud — Worker runtime: Node vm sandbox with CPU timeout.
// Uses Node's vm module (isolated-vm is optional; vm + timeout is the fallback
// and is what ships here — no native dependency required).
//
// Sandbox rules (see SPEC.md "Worker sandbox"):
// - No require/process/Buffer/child_process/eval/Function/WebAssembly:
//   enforced by a static scan at create/update time (validateWorkerScript)
//   AND by the context itself (codeGeneration strings+wasm disabled, and
//   those globals are simply absent from the sandbox).
// - No host fetch: workers get a guarded fetch that only allows http(s),
//   resolves the host and rejects private/reserved IPs at connect time
//   (lookup callback — no DNS-rebinding TOCTOU), follows at most 5
//   redirects, re-validating each hop, and caps bodies at 10 MB.
// - CPU timeout: the handler is invoked through vm.Script with a timeout
//   (so a sync while(true){} in the handler is cut off), and the awaited
//   promise races a wall-clock timer. A sync loop inside a setTimeout
//   callback is also run through vm.Script with a timeout; a sync loop in
//   an async continuation (.then/await after the race) cannot be
//   interrupted by vm — that is a documented residual risk.
// - D1 bindings go through the same SQL console guard as the API.
// - Bindings may only point at resources the worker owner owns
//   (checkWorkerBindings, enforced at create/update time).
const vm = require('node:vm');
const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const dns = require('node:dns');
const { db, uid, now, DATA_DIR } = require('./db');
const { checkSql } = require('./sql-guard');
const { isAdmin } = require('./ownership');

function logWorker(workerId, level, message) {
  try {
    db.prepare('INSERT INTO worker_logs (worker_id, ts, level, message) VALUES (?,?,?,?)')
      .run(workerId, now(), level, String(message).slice(0, 4000));
  } catch {}
}

class SbResponse {
  constructor(body = '', init = {}) {
    this.body = typeof body === 'string' ? body : JSON.stringify(body);
    this.status = init.status || 200;
    this.headers = init.headers || {};
  }
  async text() { return this.body; }
  async json() { return JSON.parse(this.body); }
}

// ---- Static script validation (create/update time) ----
const BLOCKED_PATTERNS = [
  [/\brequire\s*\(/, 'require() is not available in Workers'],
  [/\bprocess\b/, 'process is not available in Workers'],
  [/\bchild_process\b/, 'child_process is not available in Workers'],
  [/\beval\s*\(/, 'eval() is not available in Workers'],
  [/\bFunction\s*\(/, 'Function() is not available in Workers'],
  [/\bWebAssembly\b/, 'WebAssembly is not available in Workers'],
  [/\bBuffer\b/, 'Buffer is not available in Workers (use TextEncoder/TextDecoder)'],
  [/\bsetInterval\b/, 'setInterval is not available in Workers (use cron triggers)'],
  [/__proto__/, '__proto__ access is blocked in Workers'],
  [/\.constructor\b/, '.constructor access is blocked in Workers'],
];
// Returns an error string, or null when the script is allowed.
function validateWorkerScript(script) {
  if (typeof script !== 'string') return 'script must be a string.';
  if (script.length > 200000) return 'script is too long (max 200000 characters).';
  for (const [re, msg] of BLOCKED_PATTERNS) {
    if (re.test(script)) return msg + '.';
  }
  // Fail fast on a syntax error: a script that cannot even parse can
  // never run, so creating it with 201 and failing only at first
  // invocation would hide the problem from the author.
  try { new vm.Script(script, { filename: 'worker.js' }); } catch (e) {
    return 'script has a syntax error: ' + (e && e.message ? e.message : String(e));
  }
  return null;
}

// ---- Binding ownership (create/update time) ----
// A worker may only bind resources its owner owns (or any resource when
// the caller is an admin). Legacy NULL-owner resources are admin-only.
// A binding may point at its target by the dashboard's generic `id`
// ({ type:'kv', id }) or by the per-type key (namespace_id, database_id,
// bucket_id, queue_id). A missing/unknown id is a 400 error string —
// never a throw (binding undefined into SQLite used to surface as 500).
function bindingTargetId(b) {
  if (!b || typeof b !== 'object') return undefined;
  return b.id || b.namespace_id || b.database_id || b.bucket_id || b.queue_id;
}
function checkWorkerBindings(bindings, user) {
  if (bindings === undefined || bindings === null) return null;
  if (typeof bindings !== 'object' || Array.isArray(bindings)) return 'bindings must be an object.';
  for (const [name, b] of Object.entries(bindings)) {
    if (!/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(name)) return 'binding name "' + name + '" is not a valid identifier.';
    if (!b || typeof b !== 'object') return 'binding "' + name + '" must be an object.';
    const targetId = bindingTargetId(b);
    if (!targetId) return 'binding "' + name + '" is missing its target id.';
    let row = null;
    if (b.type === 'kv') row = db.prepare('SELECT owner_id FROM kv_namespaces WHERE id=?').get(targetId);
    else if (b.type === 'd1') row = db.prepare('SELECT owner_id FROM d1_databases WHERE id=?').get(targetId);
    else if (b.type === 'r2') row = db.prepare('SELECT owner_id FROM buckets WHERE id=?').get(targetId);
    else if (b.type === 'queue') row = db.prepare('SELECT owner_id FROM queues WHERE id=?').get(targetId);
    else return 'binding "' + name + '": unknown type "' + b.type + '" (kv, d1, r2, queue).';
    if (!row) return 'binding "' + name + '" refers to a resource that does not exist.';
    if (!isAdmin(user) && row.owner_id !== user.id) return 'binding "' + name + '" refers to a resource owned by another account.';
  }
  return null;
}

// ---- Guarded fetch (SSRF guard) ----
function isPrivateIp(ip) {
  if (net.isIP(ip) === 4) {
    const [a, b] = ip.split('.').map(Number);
    if (a === 10) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 127) return true;
    if (a === 0) return true;
    if (a === 169 && b === 254) return true; // link-local + cloud metadata
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    return false;
  }
  if (net.isIP(ip) === 6) {
    const low = ip.toLowerCase();
    if (low === '::1' || low === '::') return true;
    if (low.startsWith('fe8') || low.startsWith('fe9') || low.startsWith('fea') || low.startsWith('feb')) return true; // fe80::/10
    if (low.startsWith('fc') || low.startsWith('fd')) return true; // fc00::/7 unique local
    const m = low.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (m) return isPrivateIp(m[1]); // IPv4-mapped IPv6
    return false;
  }
  return true; // unparseable: fail closed
}

const FETCH_MAX_REDIRECTS = 5;
const FETCH_MAX_BODY = 10 * 1024 * 1024;
const FETCH_TIMEOUT_MS = 10000;

function guardedFetch(url, init = {}, depth = 0) {
  return new Promise((resolve, reject) => {
    let u;
    try { u = new URL(String(url)); } catch { return reject(new Error('fetch: invalid URL')); }
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return reject(new Error('fetch: only http(s) URLs are allowed'));
    if (u.hostname === 'localhost' || u.hostname.endsWith('.localhost')) return reject(new Error('fetch: localhost is blocked'));
    // Literal IPs never go through the DNS lookup below (Node connects
    // directly), so check them up front — otherwise fetch('http://127.0.0.1/')
    // and fetch('http://169.254.169.254/') would bypass the SSRF guard.
    if (net.isIP(u.hostname) !== 0 && isPrivateIp(u.hostname)) return reject(new Error('fetch: blocked — target is a private/reserved IP (' + u.hostname + ')'));
    // IP literals are validated HERE, not in the lookup callback: Node
    // skips a custom `lookup` entirely for IP-literal hosts and connects
    // directly, so without this check fetch('http://169.254.169.254/…')
    // (cloud metadata) or fetch('http://127.0.0.1:…/') would sail past
    // the SSRF guard below.
    if (net.isIP(u.hostname) && isPrivateIp(u.hostname)) return reject(new Error('fetch: target IP ' + u.hostname + ' is blocked (private/reserved address)'));
    const lib = u.protocol === 'https:' ? https : http;
    const headers = {};
    if (init.headers) {
      if (init.headers instanceof Headers || typeof init.headers.entries === 'function') {
        for (const [k, v] of init.headers.entries()) headers[k] = v;
      } else if (typeof init.headers === 'object') Object.assign(headers, init.headers);
    }
    const req = lib.request(u, {
      method: init.method || 'GET',
      headers,
      // The lookup callback runs at connect time, so the IP that is
      // actually connected to is the IP that was validated (no
      // lookup-then-fetch DNS rebinding gap).
      lookup: (host, opts, cb) => {
        dns.lookup(host, { all: true, verbatim: true }, (err, addrs) => {
          if (err) return cb(err);
          for (const a of addrs) {
            if (isPrivateIp(a.address)) return cb(new Error('fetch: blocked — target resolves to a private/reserved IP (' + a.address + ')'));
          }
          cb(null, addrs[0].address, addrs[0].family);
        });
      },
    }, (res) => {
      if ([301, 302, 303, 307, 308].includes(res.statusCode) && res.headers.location) {
        res.resume();
        if (depth >= FETCH_MAX_REDIRECTS) return reject(new Error('fetch: too many redirects'));
        let next;
        try { next = new URL(res.headers.location, u).toString(); } catch { return reject(new Error('fetch: invalid redirect URL')); }
        // Redirects re-validate the new target from scratch.
        return resolve(guardedFetch(next, init, depth + 1));
      }
      const chunks = [];
      let size = 0;
      res.on('data', (c) => {
        size += c.length;
        if (size > FETCH_MAX_BODY) { req.destroy(new Error('fetch: response body exceeds 10 MB')); return; }
        chunks.push(c);
      });
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        resolve(new SbResponse(text, { status: res.statusCode, headers: { ...res.headers } }));
      });
      res.on('error', reject);
    });
    req.on('error', reject);
    req.setTimeout(FETCH_TIMEOUT_MS, () => req.destroy(new Error('fetch: timed out after 10s')));
    if (init.body !== undefined && init.body !== null) req.write(init.body);
    req.end();
  });
}

function makeBindings(worker, bindings) {
  const env = {};
  // KV binding: { type:'kv', namespace_id }
  for (const [name, b] of Object.entries(bindings || {})) {
    if (b.type === 'kv') {
      const nsId = bindingTargetId(b);
      env[name] = {
        get: async (key) => {
          if (typeof key !== 'string' || key.length > 512) throw new Error('KV key must be a string of at most 512 characters');
          const row = db.prepare('SELECT value, expires_at FROM kv WHERE namespace_id=? AND key=?').get(nsId, key);
          if (!row) return null;
          if (row.expires_at && row.expires_at < now()) { db.prepare('DELETE FROM kv WHERE namespace_id=? AND key=?').run(nsId, key); return null; }
          return row.value;
        },
        put: async (key, value, opts = {}) => {
          if (typeof key !== 'string' || key.length > 512) throw new Error('KV key must be a string of at most 512 characters');
          const v = String(value);
          if (v.length > 1024 * 1024) throw new Error('KV value is too large (max 1 MB)');
          const exp = opts.expirationTtl ? now() + opts.expirationTtl * 1000 : null;
          db.prepare(`INSERT INTO kv (id,namespace_id,key,value,expires_at,created_at) VALUES (?,?,?,?,?,?)
            ON CONFLICT(namespace_id,key) DO UPDATE SET value=excluded.value, expires_at=excluded.expires_at`)
            .run(uid(), nsId, key, v, exp, now());
        },
        delete: async (key) => { db.prepare('DELETE FROM kv WHERE namespace_id=? AND key=?').run(nsId, key); },
        list: async (prefix = '') => {
          const rows = db.prepare('SELECT key FROM kv WHERE namespace_id=? AND key LIKE ?').all(nsId, prefix + '%');
          return rows.map((r) => r.key);
        },
      };
    } else if (b.type === 'd1') {
      const d1db = db.prepare('SELECT * FROM d1_databases WHERE id=?').get(bindingTargetId(b));
      env[name] = {
        query: async (sql, params = []) => {
          if (!d1db) throw new Error('D1 database not found');
          if (!Array.isArray(params)) throw new Error('D1 params must be an array');
          // Same SQL console guard as the API: destructive statements
          // (DROP TABLE, DELETE without WHERE, ...) are blocked.
          const reason = checkSql(sql);
          if (reason) throw new Error('D1 binding blocked statement: ' + reason);
          const { DatabaseSync } = require('node:sqlite');
          const file = path.join(DATA_DIR, 'd1', d1db.id + '.db');
          const d = new DatabaseSync(file);
          try {
            const stmt = d.prepare(sql);
            if (/^\s*select/i.test(sql)) return stmt.all(...params);
            const info = stmt.run(...params);
            return { changes: info.changes, lastInsertRowid: Number(info.lastInsertRowid) };
          } finally { d.close(); }
        },
      };
    } else if (b.type === 'r2') {
      const bucketId = bindingTargetId(b);
      env[name] = {
        get: async (key) => {
          const row = db.prepare('SELECT * FROM objects WHERE bucket_id=? AND key=?').get(bucketId, key);
          if (!row) return null;
          const file = path.join(DATA_DIR, 'objects', row.id);
          return fs.existsSync(file) ? fs.readFileSync(file) : null;
        },
        put: async (key, value) => {
          const buf = Buffer.isBuffer(value) ? value : Buffer.from(String(value));
          if (buf.length > 10 * 1024 * 1024) throw new Error('R2 object is too large (max 10 MB)');
          const id = uid();
          const dir = path.join(DATA_DIR, 'objects');
          fs.mkdirSync(dir, { recursive: true });
          const existing = db.prepare('SELECT id FROM objects WHERE bucket_id=? AND key=?').get(bucketId, key);
          const oid = existing ? existing.id : id;
          fs.writeFileSync(path.join(dir, oid), buf);
          db.prepare(`INSERT INTO objects (id,bucket_id,key,content_type,size,etag,created_at) VALUES (?,?,?,?,?,?,?)
            ON CONFLICT(bucket_id,key) DO UPDATE SET size=excluded.size, etag=excluded.etag`)
            .run(oid, bucketId, key, 'application/octet-stream', buf.length, require('node:crypto').createHash('md5').update(buf).digest('hex'), now());
        },
      };
    } else if (b.type === 'queue') {
      env[name] = {
        send: async (msg) => {
          const q = db.prepare('SELECT * FROM queues WHERE id=?').get(bindingTargetId(b));
          if (!q) throw new Error('queue not found');
          const body = JSON.stringify(msg);
          if (body.length > 1024 * 1024) throw new Error('queue message is too large (max 1 MB)');
          db.prepare('INSERT INTO queue_messages (id,queue_id,body,attempts,status,next_attempt_at,created_at) VALUES (?,?,?,?,?,?,?)')
            .run(uid(), q.id, body, 0, 'pending', now(), now());
          // deliver async via queue processor
          setImmediate(() => { try { require('./queues').processQueue(q.id); } catch {} });
        },
      };
    }
  }
  return env;
}

// Run a worker script. req: { method, url, headers, body }. Returns { status, headers, body }.
async function runWorker(worker, req, trigger = 'fetch') {
  const bindings = JSON.parse(worker.bindings || '{}');
  const env = makeBindings(worker, bindings);
  const logs = [];
  const pushLog = (level, msg) => {
    if (logs.length < 100) logs.push(String(msg).slice(0, 1000));
    logWorker(worker.id, level, msg);
  };
  const cpuMs = Math.min(worker.cpu_ms || 50, 1000);
  let ctx;
  // Sandboxed setTimeout: at most 10 live timers, delay capped at 10s,
  // and the callback itself runs through vm.Script with a CPU timeout, so
  // a sync loop inside a timer callback is cut off too. (setInterval is
  // deliberately not provided; cron triggers cover scheduling.)
  const timers = new Map();
  let timerSeq = 0;
  function sandboxSetTimeout(fn, ms, ...args) {
    if (typeof fn !== 'function') throw new Error('setTimeout callback must be a function');
    if (timers.size >= 10) throw new Error('worker timer limit reached (max 10)');
    const delay = Math.min(Math.max(Number(ms) || 0, 0), 10000);
    const id = ++timerSeq;
    const t = setTimeout(() => {
      timers.delete(id);
      try {
        ctx.__sbTimerFn = fn;
        ctx.__sbTimerArgs = args;
        new vm.Script('__sbTimerFn(...__sbTimerArgs)', { filename: worker.name + ':timer' }).runInContext(ctx, { timeout: cpuMs });
      } catch (e) { pushLog('error', 'timer callback failed: ' + (e && e.message ? e.message : String(e))); }
      finally { ctx.__sbTimerFn = undefined; ctx.__sbTimerArgs = undefined; }
    }, delay);
    if (t.unref) t.unref();
    timers.set(id, t);
    return id;
  }
  function sandboxClearTimeout(id) {
    const t = timers.get(id);
    if (t) { clearTimeout(t); timers.delete(id); }
  }
  const sandbox = {
    console: { log: (...a) => pushLog('info', a.map(String).join(' ')) },
    Response: SbResponse,
    Request: class { constructor(url, init = {}) { this.url = url; this.method = init.method || 'GET'; this.headers = init.headers || {}; this.body = init.body || null; } },
    fetch: (url, init) => guardedFetch(url, init),
    setTimeout: sandboxSetTimeout,
    clearTimeout: sandboxClearTimeout,
    URL, JSON, Math, Date, TextEncoder, TextDecoder,
    env,
  };
  sandbox.__sbRealFetch = sandbox.fetch;
  sandbox.globalThis = sandbox;
  // codeGeneration strings:false blocks eval()/new Function()/WebAssembly
  // inside the worker even if a host object were smuggled in.
  ctx = vm.createContext(sandbox, { codeGeneration: { strings: false, wasm: false } });
  try {
    const wrapped = `
      var __sbFetch = __sbRealFetch;
      var __exports = {};
      var module = { exports: __exports };
      var exports = __exports;
      ${worker.script}
      var __handler = (fetch !== __sbFetch && typeof fetch === 'function') ? fetch : (module.exports && module.exports.fetch) || (exports && exports.fetch);
      fetch = __sbFetch;
      __handler;
    `;
    const script = new vm.Script(wrapped, { filename: worker.name + '.js' });
    const handler = script.runInContext(ctx, { timeout: cpuMs });
    if (typeof handler !== 'function') throw new Error('worker must export a fetch(request, env) handler');
    const request = { method: req.method, url: req.url, headers: req.headers || {}, body: req.body || null };
    // Invoke the handler through vm.Script (not a direct host call) so a
    // synchronous while(true){} inside it is cut off by the vm timeout.
    ctx.__sbRequest = request;
    let resultPromise;
    try {
      resultPromise = new vm.Script('__handler(__sbRequest, env)', { filename: worker.name + ':fetch' }).runInContext(ctx, { timeout: cpuMs });
    } finally { ctx.__sbRequest = undefined; }
    // Wall-clock backstop for async hangs (a handler that awaits forever).
    // The margin is generous on purpose: the real guard is the CPU timeout
    // above (vm.Script). With only +50ms, a cold context on a loaded host
    // (several suites + Pebble running at once) trips this race while the
    // worker is still well inside its CPU budget — the /test call then
    // fails spuriously with 'worker CPU timeout after 50ms'.
    const timeoutPromise = new Promise((_, rej) => setTimeout(() => rej(new Error('worker CPU timeout after ' + cpuMs + 'ms')), cpuMs + 1000));
    const res = await Promise.race([Promise.resolve(resultPromise), timeoutPromise]);
    if (res && typeof res.text === 'function') {
      const body = await res.text();
      return { status: res.status || 200, headers: res.headers || { 'Content-Type': 'text/plain' }, body, logs };
    }
    if (typeof res === 'string') return { status: 200, headers: { 'Content-Type': 'text/plain' }, body: res, logs };
    if (res && typeof res === 'object') {
      return { status: res.status || 200, headers: res.headers || { 'Content-Type': 'application/json' }, body: typeof res.body === 'string' ? res.body : JSON.stringify(res.body ?? res), logs };
    }
    return { status: 200, headers: {}, body: String(res), logs };
  } catch (e) {
    pushLog('error', e && e.message ? e.message : String(e));
    throw e;
  } finally {
    for (const t of timers.values()) clearTimeout(t);
    timers.clear();
  }
}

module.exports = { runWorker, logWorker, validateWorkerScript, checkWorkerBindings, guardedFetch, isPrivateIp };
