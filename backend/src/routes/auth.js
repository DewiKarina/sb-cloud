// SB Cloud — auth routes. Email + password only, by user decision
// (2026-12-02): no Google/OAuth, no MFA, no email password-reset —
// those are recorded as future plans in README ("Rencana berikutnya"),
// not built here. Hardening for the email login that does exist:
// PBKDF2 100k + JWT, brute-force lockout per email and per IP, uniform
// failure responses (no user enumeration), input length limits.
const { db, uid, now } = require('../lib/db');
const { ok, fail, readJson, readBody } = require('../lib/util');
const { createUser, findUserByEmail, verifyPassword, hashPassword, signJwt, publicUser, requireAuth } = require('../lib/auth');

const MAX_ATTEMPTS = parseInt(process.env.LOGIN_MAX_ATTEMPTS || '5', 10);
const MAX_ATTEMPTS_IP = parseInt(process.env.LOGIN_MAX_ATTEMPTS_IP || '20', 10);
const WINDOW_SEC = parseInt(process.env.LOGIN_LOCKOUT_WINDOW_SECONDS || '900', 10);
const LOCKOUT_SEC = parseInt(process.env.LOGIN_LOCKOUT_SECONDS || '900', 10);

// Dummy hash so a login for an unknown email costs the same PBKDF2 work
// as a real one (no timing-based user enumeration).
const DUMMY = hashPassword('sbcloud-dummy-password-never-a-real-account');

function sessionCookie(token) {
  return `sbcloud_session=${encodeURIComponent(token)}; Path=/; Max-Age=${7 * 24 * 3600}; HttpOnly; SameSite=Lax`;
}
function clientIp(req) {
  const xff = req.headers['x-forwarded-for'];
  const raw = (xff ? String(xff).split(',')[0].trim() : req.socket.remoteAddress) || '';
  return raw.replace(/^::ffff:/, '');
}
function lockRow(key) {
  try { return db.prepare('SELECT * FROM login_failures WHERE key=?').get(key) || null; } catch { return null; }
}
function lockedSecondsLeft(key) {
  const row = lockRow(key);
  if (!row || !row.locked_until || row.locked_until <= now()) return 0;
  return Math.ceil((row.locked_until - now()) / 1000);
}
function recordFailure(key, maxAttempts) {
  const t = now();
  const row = lockRow(key);
  if (!row) {
    db.prepare('INSERT INTO login_failures (key,failures,first_ts,locked_until) VALUES (?,?,?,0)').run(key, 1, t);
    return;
  }
  if (t - row.first_ts > WINDOW_SEC * 1000) {
    db.prepare('UPDATE login_failures SET failures=1, first_ts=?, locked_until=0 WHERE key=?').run(t, key);
    return;
  }
  const failures = row.failures + 1;
  const lockedUntil = failures >= maxAttempts ? t + LOCKOUT_SEC * 1000 : 0;
  db.prepare('UPDATE login_failures SET failures=?, locked_until=? WHERE key=?').run(failures, lockedUntil, key);
}
function clearFailures(key) {
  try { db.prepare('DELETE FROM login_failures WHERE key=?').run(key); } catch {}
}

module.exports = (router) => {
  router.add('POST', '/api/auth/signup', async ({ req, res }) => {
    let body;
    try { body = await readJson(req); } catch (e) { return fail(res, 400, e.code || 'invalid_json', e.message); }
    // Failed signups from one IP are limited like failed logins (5 in
    // 15 minutes -> 429). Successful signups are not counted.
    const suKey = 'su:ip:' + clientIp(req);
    const suLocked = lockedSecondsLeft(suKey);
    if (suLocked > 0) {
      res.setHeader('Retry-After', String(suLocked));
      return fail(res, 429, 'too_many_attempts', 'Too many failed signup attempts. Try again in ' + suLocked + ' seconds.');
    }
    const email = String(body.email || '').trim().toLowerCase();
    const { password } = body;
    if (!email || email.length > 254 || !/.+@.+\..+/.test(email)) { recordFailure(suKey, MAX_ATTEMPTS); return fail(res, 400, 'invalid_email', 'Valid email is required.'); }
    if (!password || typeof password !== 'string' || password.length < 8) { recordFailure(suKey, MAX_ATTEMPTS); return fail(res, 400, 'weak_password', 'Password must be at least 8 characters.'); }
    if (password.length > 128) { recordFailure(suKey, MAX_ATTEMPTS); return fail(res, 400, 'weak_password', 'Password must be at most 128 characters.'); }
    if (findUserByEmail(email)) { recordFailure(suKey, MAX_ATTEMPTS); return fail(res, 409, 'email_exists', 'An account with this email already exists.'); }
    const user = createUser(email, password, 'user');
    const token = signJwt({ sub: user.id, email: user.email, role: user.role });
    res.setHeader('Set-Cookie', sessionCookie(token));
    return ok(res, { user: publicUser({ ...user, created_at: now() }), token }, 201);
  }, { auth: false });

  router.add('POST', '/api/auth/login', async ({ req, res, query }) => {
    let body;
    const ct = req.headers['content-type'] || '';
    try {
      if (ct.includes('application/x-www-form-urlencoded')) {
        const buf = await readBody(req);
        body = Object.fromEntries(new URLSearchParams(buf.toString('utf8')).entries());
      } else body = await readJson(req);
    } catch (e) { return fail(res, 400, e.code || 'invalid_json', e.message); }
    const email = String(body.email || '').trim().toLowerCase();
    const password = body.password;
    if (!email || email.length > 254 || !/.+@.+\..+/.test(email)) return fail(res, 400, 'invalid_email', 'Valid email is required.');
    if (typeof password !== 'string' || !password || password.length > 128) return fail(res, 400, 'invalid_password', 'Password is required (max 128 characters).');

    const ip = clientIp(req);
    const emailKey = 'email:' + email;
    const ipKey = 'ip:' + ip;
    const emailLocked = lockedSecondsLeft(emailKey);
    const ipLocked = lockedSecondsLeft(ipKey);
    const lockedFor = Math.max(emailLocked, ipLocked);
    if (lockedFor > 0) {
      res.setHeader('Retry-After', String(lockedFor));
      return fail(res, 429, 'too_many_attempts', 'Too many failed login attempts. Try again in ' + lockedFor + ' seconds.');
    }

    const user = findUserByEmail(email);
    // Always run the PBKDF2 check (real or dummy hash) so the response
    // time does not reveal whether the email exists.
    const valid = user
      ? verifyPassword(password, user.password_salt, user.password_hash)
      : verifyPassword(password, DUMMY.salt, DUMMY.hash);
    if (!user || !valid) {
      recordFailure(emailKey, MAX_ATTEMPTS);
      recordFailure(ipKey, MAX_ATTEMPTS_IP);
      // Identical response whether the email exists or not.
      return fail(res, 401, 'invalid_credentials', 'Email or password is incorrect.');
    }
    clearFailures(emailKey);
    clearFailures(ipKey);
    const token = signJwt({ sub: user.id, email: user.email, role: user.role });
    res.setHeader('Set-Cookie', sessionCookie(token));
    if (query.next) {
      res.writeHead(302, { Location: query.next });
      return res.end();
    }
    return ok(res, { user: publicUser(user), token });
  }, { auth: false });

  router.add('POST', '/api/auth/logout', async ({ res }) => {
    res.setHeader('Set-Cookie', 'sbcloud_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax');
    return ok(res, { logged_out: true });
  }, { auth: false });

  router.add('POST', '/api/auth/change-password', async ({ req, res, user }) => {
    let body;
    try { body = await readJson(req); } catch (e) { return fail(res, 400, e.code || 'invalid_json', e.message); }
    // Wrong current password is limited per account (5 in 15 minutes) and
    // per IP (20 in 15 minutes), same lockout table as login.
    const cpUserKey = 'cp:user:' + user.id;
    const cpIpKey = 'cp:ip:' + clientIp(req);
    const cpLocked = Math.max(lockedSecondsLeft(cpUserKey), lockedSecondsLeft(cpIpKey));
    if (cpLocked > 0) {
      res.setHeader('Retry-After', String(cpLocked));
      return fail(res, 429, 'too_many_attempts', 'Too many failed password changes. Try again in ' + cpLocked + ' seconds.');
    }
    const { current_password, new_password } = body;
    if (!current_password || !new_password) return fail(res, 400, 'invalid_password', 'current_password and new_password are required.');
    if (typeof current_password !== 'string' || typeof new_password !== 'string') return fail(res, 400, 'invalid_password', 'current_password and new_password must be strings.');
    if (new_password.length < 8 || new_password.length > 128) return fail(res, 400, 'weak_password', 'New password must be 8–128 characters.');
    const me = db.prepare('SELECT * FROM users WHERE id=?').get(user.id);
    if (!me || !verifyPassword(current_password, me.password_salt, me.password_hash)) {
      recordFailure(cpUserKey, MAX_ATTEMPTS);
      recordFailure(cpIpKey, MAX_ATTEMPTS_IP);
      return fail(res, 401, 'invalid_credentials', 'Current password is incorrect.');
    }
    const { salt, hash } = hashPassword(new_password);
    db.prepare('UPDATE users SET password_salt=?, password_hash=? WHERE id=?').run(salt, hash, user.id);
    clearFailures(cpUserKey);
    clearFailures(cpIpKey);
    return ok(res, { changed: true });
  });

  router.add('GET', '/api/auth/me', async ({ req, res }) => {
    const user = requireAuth(req);
    if (!user) return fail(res, 401, 'unauthorized', 'Not signed in.');
    return ok(res, { user: publicUser(user) });
  }, { auth: false });
};
