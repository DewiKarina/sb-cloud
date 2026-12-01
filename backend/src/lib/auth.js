// SB Cloud — auth: PBKDF2 password hashing (100k iterations) + JWT HS256 (manual, no dep).
const crypto = require('node:crypto');
const { db, uid, now } = require('./db');

const JWT_SECRET = process.env.JWT_SECRET || '';
const NODE_ENV = process.env.NODE_ENV || 'development';
let runtimeSecret = JWT_SECRET;
if (!runtimeSecret) {
  if (NODE_ENV === 'production') {
    throw new Error('JWT_SECRET is required in production (min 32 chars). Set JWT_SECRET env var.');
  }
  runtimeSecret = crypto.randomBytes(32).toString('hex');
  console.warn('[auth] WARNING: JWT_SECRET not set — generated random per-boot secret (sessions will not survive restart). Set JWT_SECRET for stable sessions.');
} else if (NODE_ENV === 'production' && (runtimeSecret.length < 32 || /change.?me|placeholder|secret123/i.test(runtimeSecret) || /^<.*>$/.test(runtimeSecret))) {
  throw new Error('JWT_SECRET is too weak or a placeholder in production (min 32 chars, not a known placeholder).');
}

function getSigningSecret() {
  // Single source of truth for every HMAC in the process (JWT, presigned
  // object URLs, challenge clearance cookies). Never fall back to a
  // hard-coded string: a known fallback secret lets anyone forge tokens.
  return runtimeSecret;
}

function hashPassword(password, salt) {
  salt = salt || crypto.randomBytes(16).toString('hex');
  const hash = crypto.pbkdf2Sync(password, salt, 100000, 64, 'sha512').toString('hex');
  return { salt, hash };
}
function verifyPassword(password, salt, hash) {
  if (typeof password !== 'string' || typeof salt !== 'string' || typeof hash !== 'string') return false;
  try {
    const h = crypto.pbkdf2Sync(password, salt, 100000, 64, 'sha512').toString('hex');
    const a = Buffer.from(h);
    const b = Buffer.from(hash);
    if (a.length !== b.length) return false; // timingSafeEqual throws on length mismatch
    return crypto.timingSafeEqual(a, b);
  } catch { return false; }
}

function b64url(buf) {
  return Buffer.from(buf).toString('base64url');
}
function signJwt(payload, expiresInSec = 7 * 24 * 3600) {
  const header = { alg: 'HS256', typ: 'JWT' };
  const body = { ...payload, iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + expiresInSec };
  const data = b64url(JSON.stringify(header)) + '.' + b64url(JSON.stringify(body));
  const sig = crypto.createHmac('sha256', runtimeSecret).update(data).digest();
  return data + '.' + b64url(sig);
}
function verifyJwt(token) {
  if (!token) return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const data = parts[0] + '.' + parts[1];
  const expected = crypto.createHmac('sha256', runtimeSecret).update(data).digest();
  let actual;
  try { actual = Buffer.from(parts[2], 'base64url'); } catch { return null; }
  if (actual.length !== expected.length || !crypto.timingSafeEqual(actual, expected)) return null;
  let payload;
  try { payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')); } catch { return null; }
  if (payload.exp && payload.exp < Math.floor(Date.now() / 1000)) return null;
  return payload;
}

function createUser(email, password, role = 'user') {
  const { salt, hash } = hashPassword(password);
  const id = uid();
  db.prepare('INSERT INTO users (id,email,password_hash,password_salt,role,created_at) VALUES (?,?,?,?,?,?)')
    .run(id, email.toLowerCase(), hash, salt, role, now());
  return { id, email: email.toLowerCase(), role };
}
function findUserByEmail(email) {
  return db.prepare('SELECT * FROM users WHERE email = ?').get(String(email).toLowerCase());
}
function publicUser(u) {
  return u ? { id: u.id, email: u.email, role: u.role, created_at: u.created_at } : null;
}

function seedAdmin() {
  const email = process.env.ADMIN_EMAIL;
  const password = process.env.ADMIN_PASSWORD;
  // Production refuses to start without a real admin seed: no default
  // admin, no weak admin password. Development keeps the old behaviour
  // (run without an admin seed) but warns about short passwords.
  if (NODE_ENV === 'production') {
    if (!email || !password) {
      throw new Error('ADMIN_EMAIL and ADMIN_PASSWORD are required in production (min 12 characters for the password). Set both env vars.');
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) {
      throw new Error('ADMIN_EMAIL is not a valid email address.');
    }
    if (password.length < 12) {
      throw new Error('ADMIN_PASSWORD must be at least 12 characters in production.');
    }
    if (/^<.*>$/.test(password)) {
      throw new Error('ADMIN_PASSWORD looks like a placeholder (<...> from .env.example). Set a real password.');
    }
  }
  if (!email || !password) {
    console.warn('[auth] ADMIN_EMAIL/ADMIN_PASSWORD not set — no admin seeded. Set both env vars to create the first admin.');
    return null;
  }
  if (password.length < 12) {
    console.warn('[auth] WARNING: ADMIN_PASSWORD is shorter than 12 characters. Use at least 12 characters.');
  }
  const existing = findUserByEmail(email);
  if (existing) {
    if (existing.role !== 'admin') db.prepare('UPDATE users SET role=? WHERE id=?').run('admin', existing.id);
    return publicUser({ ...existing, role: 'admin' });
  }
  const u = createUser(email, password, 'admin');
  console.log('[auth] Seeded admin account:', email);
  return u;
}

function getTokenFromReq(req) {
  const h = req.headers['authorization'] || '';
  if (h.startsWith('Bearer ')) return h.slice(7);
  const cookie = req.headers['cookie'] || '';
  const m = cookie.match(/(?:^|;\s*)sbcloud_session=([^;]+)/);
  return m ? decodeURIComponent(m[1]) : null;
}
function requireAuth(req) {
  const payload = verifyJwt(getTokenFromReq(req));
  if (!payload) return null;
  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(payload.sub);
  return user || null;
}

module.exports = { hashPassword, verifyPassword, signJwt, verifyJwt, createUser, findUserByEmail, publicUser, seedAdmin, getTokenFromReq, requireAuth, getSigningSecret };
