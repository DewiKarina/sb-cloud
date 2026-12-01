// SB Cloud — settings, health, email status/verify/send, Zero Trust Access apps/policies.
const { db, uid, now } = require('../lib/db');
const { ok, fail, readJson } = require('../lib/util');
const { verifyJwt } = require('../lib/auth');
const smtp = require('../lib/smtp');
const { isEmail, isSingleLine } = require('../lib/validate');
const { isAdmin, requireAdmin } = require('../lib/ownership');

// Setting keys that hold secrets (registrar_api_key, tokens, passwords):
// never returned in full and never written through /api/settings.
const SECRET_SETTING_RE = /api[_-]?key|secret|password|token/i;

function smtpHowTo() {
  return 'Set SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD (and optionally SMTP_FROM, SMTP_SECURE=true) as environment variables, then restart the backend. Example (Zoho Mail, mailbox admin@sbmedia.my.id): SMTP_HOST=smtp.zoho.com, SMTP_PORT=465, SMTP_SECURE=true, SMTP_USER=admin@sbmedia.my.id, SMTP_PASSWORD=<app password dari Zoho, bukan kata sandi login web>, SMTP_FROM=admin@sbmedia.my.id. Without a relay, email is not sent and /api/email/status reports configured:false. Optional DKIM: SMTP_DKIM_PRIVATE_KEY (PEM), SMTP_DKIM_DOMAIN, SMTP_DKIM_SELECTOR.';
}

module.exports = (router) => {
  router.add('GET', '/api/health', async ({ res }) => ok(res, { ok: true, service: 'sb-cloud', version: '0.1.0' }), { auth: false });

  router.add('GET', '/api/settings', async ({ res, user }) => {
    // Secret settings (e.g. registrar_api_key) are never returned — only
    // their names, so the dashboard can show "configured" without the value.
    const rows = db.prepare('SELECT key, value FROM settings').all();
    const settings = {};
    const secretKeys = [];
    for (const r of rows) {
      if (SECRET_SETTING_RE.test(r.key)) secretKeys.push(r.key);
      else settings[r.key] = r.value;
    }
    return ok(res, { settings: { account_name: settings.account_name || 'SB Cloud', plan: settings.plan || 'free', ...settings }, secret_keys_configured: secretKeys });
  });
  router.add('PUT', '/api/settings', async ({ req, res, user }) => {
    let body; try { body = await readJson(req); } catch (e) { return fail(res, 400, 'invalid_json', e.message); }
    const written = {};
    for (const [k, v] of Object.entries(body)) {
      if (typeof k !== 'string' || k.length > 100) return fail(res, 400, 'invalid_setting', 'Setting key must be at most 100 characters.');
      if (typeof v !== 'string' && typeof v !== 'number' && typeof v !== 'boolean') return fail(res, 400, 'invalid_setting', 'Setting value must be a string, number or boolean.');
      if (String(v).length > 5000) return fail(res, 400, 'invalid_setting', 'Setting value is too long (max 5000 characters).');
      // Secret keys are managed by their own admin-only flows, never here.
      if (SECRET_SETTING_RE.test(k)) return fail(res, 400, 'secret_setting', 'Secret settings cannot be written through /api/settings.');
      if (!isAdmin(user) && k !== 'account_name') return fail(res, 403, 'admin_only', 'Only admins can change the "' + k + '" setting.');
      db.prepare('INSERT INTO settings (key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value').run(k, String(v));
      written[k] = String(v);
    }
    return ok(res, { settings: written });
  });

  router.add('GET', '/api/email/status', async ({ res }) => {
    const cfg = smtp.smtpConfig();
    const inboundPort = process.env.EMAIL_INBOUND_PORT ? parseInt(process.env.EMAIL_INBOUND_PORT, 10) : null;
    return ok(res, {
      configured: smtp.smtpConfigured(),
      host: cfg.host || null,
      port: cfg.port || null,
      secure: cfg.secure,
      user: cfg.user || null,
      from: cfg.from || null,
      dkim_configured: smtp.dkimConfigured(),
      dkim_domain: cfg.dkimDomain || null,
      dkim_selector: cfg.dkimSelector || null,
      inbound_smtp_port: inboundPort,
      inbound_smtp: inboundPort ? 'listening (forwards mail for routed addresses via the relay)' : 'off (set EMAIL_INBOUND_PORT to enable inbound mail forwarding)',
      how_to_configure: smtp.smtpConfigured() ? null : smtpHowTo(),
      note: 'Email is only sent when an SMTP relay is configured. Nothing is faked as sent. DKIM signing is active when SMTP_DKIM_PRIVATE_KEY + SMTP_DKIM_DOMAIN are set.',
    });
  });
  // Real connection check: EHLO (+STARTTLS) + AUTH against the relay.
  router.add('POST', '/api/email/verify', async ({ res }) => {
    if (!smtp.smtpConfigured()) {
      return fail(res, 503, 'smtp_not_configured', 'No SMTP relay is configured. ' + smtpHowTo());
    }
    const result = await smtp.verifySmtp();
    if (!result.connected) return fail(res, 502, 'smtp_verify_failed', 'Could not connect to the SMTP relay: ' + (result.error || 'unknown error'), { verify: result });
    if (result.auth === false) return fail(res, 502, 'smtp_auth_failed', 'SMTP relay rejected the login: ' + (result.auth_error || 'authentication failed'), { verify: result });
    return ok(res, { verified: true, ...result });
  });
  router.add('POST', '/api/email/send', async ({ req, res }) => {
    let body; try { body = await readJson(req); } catch (e) { return fail(res, 400, 'invalid_json', e.message); }
    const { from, to, cc, bcc, subject, text, html } = body;
    if (!to || !subject || text === undefined) return fail(res, 400, 'invalid_email', 'to, subject and text are required.');
    // Header-injection guard (validated before the SMTP check so the 400
    // proves rejection even without a relay; smtp.js throws too).
    for (const [name, v] of [['from', from], ['to', to], ['cc', cc], ['bcc', bcc]]) {
      if (v === undefined || v === null) continue;
      const list = String(v).split(',').map((s) => s.trim()).filter(Boolean);
      if (!list.length || list.some((a) => !isEmail(a) || !isSingleLine(a))) {
        return fail(res, 400, 'invalid_email', name + ' must be a valid email address (or comma-separated list).');
      }
    }
    if (!isSingleLine(subject)) return fail(res, 400, 'invalid_email', 'subject must be a single line.');
    if (typeof text !== 'string') return fail(res, 400, 'invalid_email', 'text must be a string.');
    if (html !== undefined && typeof html !== 'string') return fail(res, 400, 'invalid_email', 'html must be a string.');
    if (!smtp.smtpConfigured()) {
      return fail(res, 503, 'smtp_not_configured', 'No SMTP relay is configured. ' + smtpHowTo());
    }
    try {
      const result = await smtp.sendMail({ from: from || undefined, to, cc, bcc, subject, text, html });
      db.prepare('INSERT INTO request_logs (ts,zone_id,host,path,method,status,bytes,cache_status,ip_hash,user_agent,rule_action,latency_ms,country) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)')
        .run(now(), null, 'email', '/api/email/send', 'POST', 200, 0, 'DYNAMIC', '', '', 'allow', 0, 'XX');
      return ok(res, result);
    } catch (e) {
      return fail(res, 502, 'smtp_failed', 'SMTP send failed: ' + e.message);
    }
  });
  // Forwarding log for the inbound SMTP listener (see src/lib/inbound-smtp.js).
  router.add('GET', '/api/email/forwards', async ({ res, query, user }) => {
    const limit = Math.min(parseInt(query.limit || '50', 10) || 50, 200);
    if (isAdmin(user)) {
      const rows = db.prepare('SELECT * FROM email_forwards ORDER BY ts DESC LIMIT ?').all(limit);
      return ok(res, { forwards: rows });
    }
    // Tenants see only forwards for zones they own (fail closed: rows
    // with no zone never leak to a non-admin).
    const zones = db.prepare('SELECT id FROM zones WHERE owner_id=?').all(user.id).map((r) => r.id);
    if (!zones.length) return ok(res, { forwards: [] });
    const ph = zones.map(() => '?').join(',');
    const rows = db.prepare('SELECT * FROM email_forwards WHERE zone_id IN (' + ph + ') ORDER BY ts DESC LIMIT ?').all(...zones, limit);
    return ok(res, { forwards: rows });
  });

  // ---- Zero Trust Access ----
  router.add('GET', '/api/access/apps', async ({ res, user }) => {
    if (!requireAdmin(res, user)) return;
    const apps = db.prepare('SELECT * FROM access_apps ORDER BY created_at DESC').all();
    for (const a of apps) a.emails = db.prepare('SELECT email FROM access_policies WHERE app_id=?').all(a.id).map((r) => r.email);
    return ok(res, { apps });
  });
  router.add('POST', '/api/access/apps', async ({ req, res, user }) => {
    if (!requireAdmin(res, user)) return;
    let body; try { body = await readJson(req); } catch (e) { return fail(res, 400, 'invalid_json', e.message); }
    const { name, hostname, path_prefix = '/', emails = [] } = body;
    if (!name || !hostname) return fail(res, 400, 'invalid_app', 'name and hostname are required.');
    const id = uid();
    db.prepare('INSERT INTO access_apps (id,name,hostname,path_prefix,created_at) VALUES (?,?,?,?,?)').run(id, name, hostname.toLowerCase(), path_prefix, now());
    for (const email of emails) {
      db.prepare('INSERT INTO access_policies (id,app_id,email,created_at) VALUES (?,?,?,?)').run(uid(), id, String(email).toLowerCase(), now());
    }
    return ok(res, { app: { id, name, hostname, path_prefix, emails } }, 201);
  });
  router.add('DELETE', '/api/access/apps/:id', async ({ res, params, user }) => {
    if (!requireAdmin(res, user)) return;
    db.prepare('DELETE FROM access_policies WHERE app_id=?').run(params.id);
    const info = db.prepare('DELETE FROM access_apps WHERE id=?').run(params.id);
    if (!info.changes) return fail(res, 404, 'app_not_found', 'Access app not found.');
    return ok(res, { deleted: true });
  });
  router.add('GET', '/api/access/policies', async ({ res, query, user }) => {
    if (!requireAdmin(res, user)) return;
    const rows = query.app_id
      ? db.prepare('SELECT * FROM access_policies WHERE app_id=?').all(query.app_id)
      : db.prepare('SELECT * FROM access_policies').all();
    return ok(res, { policies: rows });
  });
  router.add('POST', '/api/access/policies', async ({ req, res, user }) => {
    if (!requireAdmin(res, user)) return;
    let body; try { body = await readJson(req); } catch (e) { return fail(res, 400, 'invalid_json', e.message); }
    if (!body.app_id || !body.email) return fail(res, 400, 'invalid_policy', 'app_id and email are required.');
    const app = db.prepare('SELECT * FROM access_apps WHERE id=?').get(body.app_id);
    if (!app) return fail(res, 404, 'app_not_found', 'Access app not found.');
    const id = uid();
    db.prepare('INSERT INTO access_policies (id,app_id,email,created_at) VALUES (?,?,?,?)').run(id, body.app_id, String(body.email).toLowerCase(), now());
    return ok(res, { policy: db.prepare('SELECT * FROM access_policies WHERE id=?').get(id) }, 201);
  });
  router.add('DELETE', '/api/access/policies/:id', async ({ res, params, user }) => {
    if (!requireAdmin(res, user)) return;
    const info = db.prepare('DELETE FROM access_policies WHERE id=?').run(params.id);
    if (!info.changes) return fail(res, 404, 'policy_not_found', 'Policy not found.');
    return ok(res, { deleted: true });
  });
};

module.exports.smtpConfigured = smtp.smtpConfigured;
