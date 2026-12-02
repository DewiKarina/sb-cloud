// SB Cloud — settings, health, email status/verify/send, Zero Trust Access apps/policies.
const crypto = require('node:crypto');
const { db, uid, now } = require('../lib/db');
const { ok, fail, readJson, readBody, parseMultipart } = require('../lib/util');
const { verifyJwt } = require('../lib/auth');
const smtp = require('../lib/smtp');
const { resolveRoute, rewriteForForward, logForward } = require('../lib/inbound-smtp');
const { isEmail, isSingleLine } = require('../lib/validate');
const { isAdmin, requireAdmin } = require('../lib/ownership');

// Setting keys that hold secrets (registrar_api_key, tokens, passwords):
// never returned in full and never written through /api/settings.
const SECRET_SETTING_RE = /api[_-]?key|secret|password|token/i;

function smtpHowTo() {
  return 'Set SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD (and optionally SMTP_FROM, SMTP_SECURE=true) as environment variables, then restart the backend. Example (Zoho Mail, mailbox admin@sbmedia.my.id): SMTP_HOST=smtp.zoho.com, SMTP_PORT=465, SMTP_SECURE=true, SMTP_USER=admin@sbmedia.my.id, SMTP_PASSWORD=<app password dari Zoho, bukan kata sandi login web>, SMTP_FROM=admin@sbmedia.my.id. Without a relay, email is not sent and /api/email/status reports configured:false. Optional DKIM: SMTP_DKIM_PRIVATE_KEY (PEM), SMTP_DKIM_DOMAIN, SMTP_DKIM_SELECTOR.';
}

// First mailbox address in a raw-MIME header: <a@b.c> wins, else a bare
// a@b.c token. Only the header block (before the blank line) is scanned.
function headerMailbox(raw, headerName) {
  const head = String(raw).split('\r\n\r\n')[0] || '';
  const m = head.match(new RegExp('^' + headerName + ':\\s*(.*)$', 'im'));
  if (!m) return '';
  const v = m[1].trim();
  const angled = v.match(/<([^<>@\s]+@[^<>\s]+)>/);
  if (angled) return angled[1];
  const bare = v.match(/([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})/);
  return bare ? bare[1] : '';
}

// Reconstruct a minimal RFC 5322 message from Mailgun's parsed fields.
// Mailgun forward() to a plain URL (not ending in "mime") never sends
// body-mime — only body-plain/body-html (+ stripped-*) and the original
// headers as message-headers (JSON [[name, value], ...]). Without this,
// every real Mailgun forward to such a URL is rejected 400 even after
// the body parses (diagnosis 2026-12-03: forward asli ke URL ini selalu
// application/x-www-form-urlencoded tanpa body-mime). The result is a
// genuine reconstruction, not the byte-identical original: it keeps the
// original From/To/Subject/Date/Message-ID when message-headers provides
// them, plus the plain + HTML bodies. rewriteForForward() then applies
// the usual To: rewrite + X-SB-Forwarded-For stamp on top.
function buildRawFromMailgunFields(fields) {
  if (!fields || typeof fields !== 'object') return '';
  const plain = fields['body-plain'] || fields['stripped-text'] || '';
  const html = fields['body-html'] || fields['stripped-html'] || '';
  if (!plain && !html) return '';
  const clean = (s) => String(s).replace(/[\r\n]+/g, ' ').trim();
  const crlf = (s) => String(s).replace(/\r\n/g, '\n').replace(/\n/g, '\r\n');
  // Original headers when Mailgun provides them (message-headers JSON).
  // Content-Type / Content-Transfer-Encoding are dropped: they describe
  // the ORIGINAL MIME structure, which we do not have — the rebuilt body
  // gets its own Content-Type below. Any X-SB-Forwarded-For is dropped
  // too (rewriteForForward stamps a fresh one).
  let kept = [];
  try {
    const mh = fields['message-headers'] ? JSON.parse(fields['message-headers']) : null;
    if (Array.isArray(mh)) {
      kept = mh.filter((h) => Array.isArray(h) && h.length === 2 && typeof h[0] === 'string' && typeof h[1] === 'string')
        .map(([n, v]) => [clean(n), clean(v)])
        .filter(([n]) => n && !/^(content-type|content-transfer-encoding|x-sb-forwarded-for)$/i.test(n));
    }
  } catch { kept = []; }
  const has = (name) => kept.some(([n]) => n.toLowerCase() === name.toLowerCase());
  const from = fields.from || fields.sender || '';
  const to = fields.recipient || fields.to || '';
  const subject = fields.subject || '';
  if (from && !has('from')) kept.unshift(['From', clean(from)]);
  if (to && !has('to')) kept.push(['To', clean(to)]);
  if (subject && !has('subject')) kept.push(['Subject', clean(subject)]);
  if (!has('date')) {
    const ts = parseInt(fields.timestamp, 10);
    kept.push(['Date', Number.isFinite(ts) && ts > 0 ? new Date(ts * 1000).toUTCString() : new Date().toUTCString()]);
  }
  if (!has('mime-version')) kept.push(['MIME-Version', '1.0']);
  let body = '';
  let contentType = '';
  if (plain && html) {
    const boundary = 'sbcloud-' + crypto.randomBytes(8).toString('hex');
    contentType = 'multipart/alternative; boundary="' + boundary + '"';
    body = '--' + boundary + '\r\nContent-Type: text/plain; charset="utf-8"\r\nContent-Transfer-Encoding: 8bit\r\n\r\n'
      + crlf(plain) + '\r\n--' + boundary + '\r\nContent-Type: text/html; charset="utf-8"\r\nContent-Transfer-Encoding: 8bit\r\n\r\n'
      + crlf(html) + '\r\n--' + boundary + '--';
  } else if (plain) {
    contentType = 'text/plain; charset="utf-8"';
    body = crlf(plain);
  } else {
    contentType = 'text/html; charset="utf-8"';
    body = crlf(html);
  }
  const headers = [...kept.map(([n, v]) => n + ': ' + v), 'Content-Type: ' + contentType, 'Content-Transfer-Encoding: 8bit'];
  return headers.join('\r\n') + '\r\n\r\n' + body + '\r\n';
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
  // ---- Inbound email webhook (Mailgun / generic) ----
  // Receives a message from an inbound-mail service and feeds it into the
  // same forwarding pipeline the inbound SMTP listener uses
  // (resolveRoute -> rewriteForForward -> deliverRaw via the relay).
  // This is the ingress that works on Railway, where port 25 is not
  // exposed: the receiver (e.g. Mailgun) accepts the mail and POSTs it
  // here over HTTPS.
  // Body shapes accepted (Mailgun forward() varies by URL + attachments):
  //   * multipart/form-data — with body-mime as a field OR as a file part;
  //   * application/x-www-form-urlencoded — what Mailgun actually sends
  //     to a plain forward URL (not ending in "mime"/"json") for a message
  //     without attachments; multipart only arrives WITH attachments;
  //   * application/json { raw, recipient?, sender? } — generic webhook.
  // A plain forward URL gets NO body-mime at all (only URLs ending in
  // "mime" do) — just parsed fields (body-plain/body-html/message-headers).
  // In that case the raw message is RECONSTRUCTED from those fields
  // (buildRawFromMailgunFields) instead of rejecting the post.
  // No login auth: the webhook is authenticated by the SENDER instead
  // (Mailgun HMAC or a shared-secret header). If neither credential is
  // configured the endpoint refuses everything (503) — mail is never
  // accepted unauthenticated.
  // Routing order (resolveRoute, same as the SMTP listener): exact
  // email_routes row first (personal addresses, e.g. halo@ -> Gmail),
  // then a wildcard row "*@domain" (random temp-box addresses on the
  // same domain), then INBOUND_DEFAULT_DESTINATION env. Only when none
  // of the three matches is the mail rejected (422 + logged).
  // ONE MX only: point the domain MX at the SB Cloud ingress and keep
  // Zoho OFF the MX — re-enabling Zoho MX (mx.zoho.com) steals ALL
  // inbound mail (Gmail forwarding and temp box alike) to Zoho.
  // Safeguard option (documented, not built yet): give temp mail its
  // own subdomain, e.g. tmp.sbmedia.my.id, with its own MX to the same
  // inbound path, so temp mail keeps working even if the apex MX ever
  // changes; the wildcard row "*@tmp.sbmedia.my.id" then routes it.
  router.add('POST', '/api/email/inbound', async ({ req, res }) => {
    const mailgunKey = process.env.MAILGUN_WEBHOOK_KEY || '';
    const sharedSecret = process.env.INBOUND_WEBHOOK_SECRET || '';
    if (!mailgunKey && !sharedSecret) {
      return fail(res, 503, 'inbound_webhook_not_configured', 'inbound webhook not configured: set MAILGUN_WEBHOOK_KEY (Mailgun) or INBOUND_WEBHOOK_SECRET (generic webhook) as an environment variable, then restart the backend.');
    }
    // Parse the body into one flat `fields` map first. Mailgun does NOT
    // always post multipart: a forward() URL that does not end in
    // "mime"/"json" gets application/x-www-form-urlencoded for a message
    // without attachments (multipart only when it HAS attachments).
    // The old code fell through to the JSON branch for urlencoded bodies
    // and answered every real Mailgun forward 400 invalid_json.
    const ct = req.headers['content-type'] || '';
    let fields = {};
    let files = [];
    let isForm = false;
    let buf;
    try {
      buf = await readBody(req);
    } catch (e) {
      return fail(res, 400, 'invalid_body', e.message);
    }
    try {
      if (ct.includes('multipart/form-data')) {
        isForm = true;
        const parsed = parseMultipart(req, buf);
        fields = parsed.fields;
        files = parsed.files;
      } else if (ct.includes('application/x-www-form-urlencoded')) {
        isForm = true;
        fields = Object.fromEntries(new URLSearchParams(buf.toString('utf8')));
      } else {
        // Generic webhook: JSON { raw, recipient?, sender? } with the
        // shared secret in the X-SB-Inbound-Secret header.
        if (buf.length) {
          try { fields = JSON.parse(buf.toString('utf8')); }
          catch { return fail(res, 400, 'invalid_json', 'invalid JSON body'); }
        }
      }
    } catch (e) {
      return fail(res, 400, 'invalid_body', e.message);
    }
    // Auth (unchanged rules, applied to every body shape): for form posts
    // (multipart / urlencoded) a Mailgun signature (timestamp+token+
    // signature, HMAC-SHA256 with the webhook signing key) wins when
    // present; otherwise the shared-secret header is required. The
    // generic JSON path keeps its old rule: shared secret only.
    if (isForm && fields.timestamp && fields.token && fields.signature) {
      if (!mailgunKey) {
        return fail(res, 401, 'webhook_auth_failed', 'Mailgun webhook key is not configured on this server.');
      }
      const expected = crypto.createHmac('sha256', mailgunKey).update(String(fields.timestamp) + String(fields.token)).digest('hex');
      const a = Buffer.from(expected, 'utf8');
      const b = Buffer.from(String(fields.signature), 'utf8');
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
        return fail(res, 401, 'webhook_auth_failed', 'Mailgun webhook signature is invalid.');
      }
    } else if (!sharedSecret || req.headers['x-sb-inbound-secret'] !== sharedSecret) {
      return fail(res, 401, 'webhook_auth_failed', 'Missing or invalid X-SB-Inbound-Secret header.');
    }
    // Raw MIME: body-mime as a field, or as a file part (Mailgun sends it
    // that way on some multipart variants), or JSON raw/mime. When there
    // is none — a plain forward URL never gets body-mime — reconstruct the
    // message from Mailgun's parsed fields instead of rejecting the post.
    let raw = fields['body-mime'] || fields.raw || fields.mime || '';
    if (!raw) {
      const fileMime = files.find((f) => f.field === 'body-mime' || f.field === 'raw' || f.field === 'mime');
      if (fileMime) raw = fileMime.data.toString('utf8');
    }
    let recipient = fields.recipient || fields.to || '';
    let sender = fields.sender || fields.from || '';
    if (!raw) raw = buildRawFromMailgunFields(fields);
    if (!raw) return fail(res, 400, 'invalid_email', 'No raw MIME message supplied (Mailgun: body-mime field; JSON: raw field) and no parsable body fields (body-plain/body-html).');
    if (!recipient) recipient = headerMailbox(raw, 'To');
    if (!sender) sender = headerMailbox(raw, 'From');
    if (!recipient) return fail(res, 400, 'invalid_email', 'No recipient address found in the message.');
    const resolved = resolveRoute(recipient);
    if (!resolved) {
      logForward(null, sender, recipient, '', 'rejected', 'no email route for ' + recipient);
      return fail(res, 422, 'no_route', 'No email route for ' + recipient + '. Add one in Email Routing (exact address, "*@domain" wildcard, or INBOUND_DEFAULT_DESTINATION).');
    }
    if (!smtp.smtpConfigured()) {
      logForward(resolved.zone_id, sender, recipient, resolved.destination, 'failed', 'SMTP relay not configured');
      return fail(res, 503, 'smtp_not_configured', 'No SMTP relay is configured. ' + smtpHowTo());
    }
    try {
      const cfg = smtp.smtpConfig();
      const fwdRaw = rewriteForForward(raw, recipient, resolved.destination);
      // Envelope sender is the relay's own address (cfg.from, SRS-style),
      // NOT the original sender: relays such as Mailgun reject foreign
      // envelope senders, and the destination would fail SPF for the
      // original sender's domain. The original sender stays in the
      // From: header (and in logForward) so the recipient still sees it.
      await smtp.deliverRaw(cfg, cfg.from, [resolved.destination], fwdRaw);
      logForward(resolved.zone_id, sender, recipient, resolved.destination, 'forwarded', null);
      return ok(res, { forwarded: true, to: recipient, destination: resolved.destination, via: resolved.via });
    } catch (e) {
      logForward(resolved.zone_id, sender, recipient, resolved.destination, 'failed', e.message);
      return fail(res, 502, 'forward_failed', 'Forwarding failed: ' + e.message);
    }
  }, { auth: false });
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
