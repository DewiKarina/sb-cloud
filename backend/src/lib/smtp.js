// SB Cloud — real SMTP client (no dependency): EHLO, STARTTLS, AUTH
// PLAIN/LOGIN, MAIL FROM / RCPT TO / DATA, multi-line reply parsing,
// DKIM signing (RSA-SHA256, relaxed/simple) when a DKIM key is configured.
// Env: SMTP_HOST, SMTP_PORT (default 587), SMTP_USER, SMTP_PASSWORD (or
// SMTP_PASS), SMTP_FROM, SMTP_SECURE=true (implicit TLS, port 465),
// SMTP_STARTTLS=false to skip STARTTLS, SMTP_DKIM_PRIVATE_KEY (PEM),
// SMTP_DKIM_DOMAIN, SMTP_DKIM_SELECTOR (default "sbcloud").
// No credentials are ever logged or stored in files.
const net = require('node:net');
const tls = require('node:tls');
const crypto = require('node:crypto');

function smtpConfig() {
  const host = process.env.SMTP_HOST || null;
  const port = parseInt(process.env.SMTP_PORT || '587', 10);
  return {
    host,
    port,
    user: process.env.SMTP_USER || null,
    pass: process.env.SMTP_PASSWORD || process.env.SMTP_PASS || null,
    from: process.env.SMTP_FROM || (process.env.SMTP_USER || 'noreply@sbcloud.local'),
    secure: process.env.SMTP_SECURE === 'true' || port === 465,
    starttls: process.env.SMTP_STARTTLS !== 'false',
    timeoutMs: parseInt(process.env.SMTP_TIMEOUT_MS || '15000', 10),
    dkimKey: process.env.SMTP_DKIM_PRIVATE_KEY || null,
    dkimDomain: process.env.SMTP_DKIM_DOMAIN || null,
    dkimSelector: process.env.SMTP_DKIM_SELECTOR || 'sbcloud',
  };
}
function smtpConfigured() {
  const c = smtpConfig();
  return !!(c.host && c.port);
}
function dkimConfigured() {
  const c = smtpConfig();
  return !!(c.dkimKey && c.dkimDomain);
}

// ---- DKIM (RFC 6376): relaxed header canonicalization, simple body ----
function relaxedHeader(name, value) {
  return name.toLowerCase() + ':' + String(value).replace(/\s+/g, ' ').trim();
}
function simpleBody(body) {
  // Simple canonicalization: CRLF line endings, strip trailing empty lines, end with CRLF.
  let b = String(body).replace(/\r\n/g, '\n').replace(/\n/g, '\r\n');
  b = b.replace(/(\r\n)*$/, '\r\n');
  return b;
}
function dkimSign({ headers, body, domain, selector, privateKey }) {
  // headers: array of [name, value] in the order they appear in the message.
  const signedNames = ['from', 'to', 'subject', 'date', 'message-id', 'mime-version', 'content-type'];
  const signed = headers.filter(([n]) => signedNames.includes(n.toLowerCase()));
  const bodyCanon = simpleBody(body);
  const bodyHash = crypto.createHash('sha256').update(bodyCanon, 'utf8').digest('base64');
  const sigFields = [
    'v=1', 'a=rsa-sha256', 'c=relaxed/simple',
    'd=' + domain, 's=' + selector,
    'h=' + signed.map(([n]) => n.toLowerCase()).join(':'),
    'bh=' + bodyHash, 'b=',
  ];
  const sigHeaderValue = sigFields.join('; ');
  const dataToSign = signed.map(([n, v]) => relaxedHeader(n, v)).join('\r\n')
    + '\r\n' + relaxedHeader('dkim-signature', sigHeaderValue);
  const signer = crypto.createSign('RSA-SHA256');
  signer.update(dataToSign, 'utf8');
  const sig = signer.sign(privateKey, 'base64');
  return 'DKIM-Signature: ' + sigHeaderValue + sig;
}
function verifyDkimSignature(rawMessage, publicKeyPem) {
  // Verifies a message produced by dkimSign (test helper + self-check).
  const [head, ...bodyParts] = rawMessage.split('\r\n\r\n');
  const body = bodyParts.join('\r\n\r\n');
  const headerLines = head.split('\r\n');
  const dkimIdx = headerLines.findIndex((l) => l.toLowerCase().startsWith('dkim-signature:'));
  if (dkimIdx === -1) return { valid: false, error: 'no DKIM-Signature header' };
  const dkimLine = headerLines[dkimIdx];
  const getTag = (t) => { const m = dkimLine.match(new RegExp('(?:^|;)\\s*' + t + '=([^;]+)')); return m ? m[1].trim() : null; };
  const hList = (getTag('h') || '').split(':').map((s) => s.trim().toLowerCase());
  const bh = getTag('bh');
  const b = getTag('b');
  if (!bh || !b) return { valid: false, error: 'DKIM header missing bh/b' };
  const bodyHash = crypto.createHash('sha256').update(simpleBody(body), 'utf8').digest('base64');
  if (bodyHash !== bh) return { valid: false, error: 'body hash mismatch' };
  const headers = headerLines.filter((_, i) => i !== dkimIdx).map((l) => {
    const i = l.indexOf(':');
    return [l.slice(0, i), l.slice(i + 1)];
  });
  const signed = [];
  for (const name of hList) {
    const found = headers.find(([n]) => n.toLowerCase() === name);
    if (!found) return { valid: false, error: 'signed header missing: ' + name };
    signed.push(found);
  }
  const sigWithoutB = dkimLine.replace(/b=[^;]*/, 'b=');
  const data = signed.map(([n, v]) => relaxedHeader(n, v)).join('\r\n') + '\r\n' + relaxedHeader('dkim-signature', sigWithoutB.slice('DKIM-Signature:'.length).trim());
  const verifier = crypto.createVerify('RSA-SHA256');
  verifier.update(data, 'utf8');
  return { valid: verifier.verify(publicKeyPem, b, 'base64') };
}

// ---- SMTP conversation ----
class SmtpConversation {
  constructor(cfg) {
    this.cfg = cfg;
    this.buf = '';
    this.waiters = [];
    this.socket = null;
    this.capabilities = [];
  }
  connect() {
    const { host, port, secure, timeoutMs } = this.cfg;
    return new Promise((resolve, reject) => {
      const onError = (e) => reject(new Error('SMTP connect failed (' + host + ':' + port + '): ' + e.message));
      const socket = secure
        ? tls.connect(port, host, { servername: host })
        : net.connect(port, host);
      this.socket = socket;
      socket.setTimeout(timeoutMs, () => { try { socket.destroy(); } catch {} reject(new Error('SMTP timeout')); });
      socket.once('error', onError);
      socket.on('data', (chunk) => {
        this.buf += chunk.toString('utf8');
        this.drain();
      });
      this.waitReply(220).then(() => resolve()).catch(reject);
    });
  }
  drain() {
    // A reply is complete at the first line matching "NNN " (final line;
    // multiline replies use "NNN-" for continuations). Only complete
    // lines (all but the trailing partial fragment) are considered.
    const lines = this.buf.split('\r\n');
    let endIdx = -1;
    for (let i = 0; i < lines.length - 1; i++) {
      if (/^\d{3} /.test(lines[i]) || /^\d{3}$/.test(lines[i])) { endIdx = i; break; }
    }
    if (endIdx === -1) return;
    const replyLines = lines.slice(0, endIdx + 1);
    this.buf = lines.slice(endIdx + 1).join('\r\n');
    const code = parseInt((replyLines[0] || '').slice(0, 3), 10);
    const w = this.waiters.shift();
    if (w) w({ code, lines: replyLines, text: replyLines.join('\n') });
  }
  waitReply(expectedCode) {
    return new Promise((resolve, reject) => {
      this.waiters.push((r) => {
        if (expectedCode && r.code !== expectedCode && !(expectedCode === 250 && r.code === 251)) {
          reject(new Error('SMTP reply ' + r.code + ': ' + r.text.split('\n').slice(0, 2).join(' ')));
        } else resolve(r);
      });
    });
  }
  async command(line, expectedCode) {
    const p = this.waitReply(expectedCode);
    this.socket.write(line + '\r\n');
    return p;
  }
  close() { try { this.socket.destroy(); } catch {} }
}

function encodeSubject(subject) {
  if (/^[\x00-\x7F]*$/.test(subject)) return subject;
  return '=?UTF-8?B?' + Buffer.from(subject, 'utf8').toString('base64') + '?=';
}

function buildMessage({ from, to, cc, subject, text, html, extraHeaders, cfg }) {
  // Header-injection defense in depth: any CR or LF in a header value
  // would let a caller smuggle extra headers (Bcc, etc.) into the message.
  // The API route validates first; this throws even for internal callers.
  for (const [name, v] of [['From', from], ['To', Array.isArray(to) ? to.join(', ') : to], ['Cc', cc ? (Array.isArray(cc) ? cc.join(', ') : cc) : ''], ['Subject', subject]]) {
    if (typeof v === 'string' && /[\r\n]/.test(v)) throw new Error('Invalid header value for ' + name + ': CR/LF not allowed.');
  }
  if (extraHeaders) {
    for (const [n, v] of extraHeaders) {
      if (/[\r\n]/.test(String(n)) || /[\r\n]/.test(String(v))) throw new Error('Invalid extra header: CR/LF not allowed.');
    }
  }
  const toList = Array.isArray(to) ? to : [to];
  const ccList = cc ? (Array.isArray(cc) ? cc : [cc]) : [];
  const messageId = '<' + crypto.randomBytes(12).toString('hex') + '@' + (cfg.dkimDomain || 'sbcloud.local') + '>';
  const date = new Date().toUTCString();
  const boundary = 'sbcloud-' + crypto.randomBytes(8).toString('hex');
  let contentType, body;
  if (html) {
    contentType = 'multipart/alternative; boundary="' + boundary + '"';
    body = '--' + boundary + '\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n' + text
      + '\r\n--' + boundary + '\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n' + html
      + '\r\n--' + boundary + '--';
  } else {
    contentType = 'text/plain; charset=utf-8';
    body = text;
  }
  const headers = [
    ['From', from],
    ['To', toList.join(', ')],
    ...(ccList.length ? [['Cc', ccList.join(', ')]] : []),
    ['Subject', encodeSubject(subject)],
    ['Date', date],
    ['Message-ID', messageId],
    ['MIME-Version', '1.0'],
    ['Content-Type', contentType],
    ...(extraHeaders || []),
  ];
  let dkimHeader = null;
  if (cfg.dkimKey && cfg.dkimDomain) {
    try {
      dkimHeader = dkimSign({ headers, body, domain: cfg.dkimDomain, selector: cfg.dkimSelector, privateKey: cfg.dkimKey });
    } catch (e) {
      throw new Error('DKIM signing failed: ' + e.message);
    }
  }
  const headLines = [...(dkimHeader ? [dkimHeader] : []), ...headers.map(([n, v]) => n + ': ' + v)];
  const raw = headLines.join('\r\n') + '\r\n\r\n' + body;
  return { raw, messageId };
}

async function sendMail(opts, cfgOverride) {
  const cfg = cfgOverride || smtpConfig();
  if (!cfg.host) throw new Error('SMTP is not configured (SMTP_HOST/SMTP_PORT missing).');
  const { from, to, subject, text, html } = opts;
  if (!to || !subject || text === undefined) throw new Error('to, subject and text are required.');
  const toList = Array.isArray(to) ? to : [to];
  const ccList = opts.cc ? (Array.isArray(opts.cc) ? opts.cc : [opts.cc]) : [];
  const bccList = opts.bcc ? (Array.isArray(opts.bcc) ? opts.bcc : [opts.bcc]) : [];
  const sender = from || cfg.from;
  const { raw, messageId } = buildMessage({ from: sender, to: toList, cc: ccList, subject, text, html, extraHeaders: opts.extraHeaders, cfg });
  const result = await deliverRaw(cfg, sender, [...toList, ...ccList, ...bccList], raw);
  return { sent: true, to: toList, message_id: messageId, host: cfg.host, port: cfg.port, dkim_signed: !!(cfg.dkimKey && cfg.dkimDomain), ...result };
}

// Deliver an already-built RFC 5322 message verbatim (used by the
// inbound forwarder so the original headers/body survive intact).
async function deliverRaw(cfg, sender, recipients, raw) {
  const conv = new SmtpConversation(cfg);
  try {
    await conv.connect();
    let ehlo = await conv.command('EHLO sbcloud', 250);
    conv.capabilities = ehlo.lines.slice(1).map((l) => l.slice(4).trim());
    const hasStarttls = conv.capabilities.some((c) => c.toUpperCase().startsWith('STARTTLS'));
    if (!cfg.secure && cfg.starttls && hasStarttls) {
      await conv.command('STARTTLS', 220);
      await new Promise((resolve, reject) => {
        const tlsSocket = tls.connect({ socket: conv.socket, servername: cfg.host });
        tlsSocket.once('error', reject);
        tlsSocket.once('secureConnect', () => { conv.socket = tlsSocket; resolve(); });
      });
      ehlo = await conv.command('EHLO sbcloud', 250);
      conv.capabilities = ehlo.lines.slice(1).map((l) => l.slice(4).trim());
    }
    const authLine = conv.capabilities.find((c) => c.toUpperCase().startsWith('AUTH'));
    if (cfg.user) {
      if (!authLine) throw new Error('SMTP server does not advertise AUTH but SMTP_USER is set.');
      const mechs = authLine.slice(4).trim().toUpperCase().split(/\s+/);
      if (mechs.includes('PLAIN')) {
        const blob = Buffer.from('\0' + cfg.user + '\0' + (cfg.pass || ''), 'utf8').toString('base64');
        await conv.command('AUTH PLAIN ' + blob, 235);
      } else if (mechs.includes('LOGIN')) {
        await conv.command('AUTH LOGIN', 334);
        await conv.command(Buffer.from(cfg.user, 'utf8').toString('base64'), 334);
        await conv.command(Buffer.from(cfg.pass || '', 'utf8').toString('base64'), 235);
      } else {
        throw new Error('SMTP server AUTH mechanisms not supported: ' + mechs.join(','));
      }
    }
    await conv.command('MAIL FROM:<' + sender + '>', 250);
    for (const rcpt of recipients) {
      await conv.command('RCPT TO:<' + rcpt + '>', 250);
    }
    await conv.command('DATA', 354);
    // Dot-stuff lines starting with '.' and end with CRLF.CRLF.
    const stuffed = raw.split('\r\n').map((l) => (l.startsWith('.') ? '.' + l : l)).join('\r\n');
    const dataP = conv.waitReply(250);
    conv.socket.write(stuffed + '\r\n.\r\n');
    await dataP;
    try { await conv.command('QUIT', 221); } catch {}
    return { delivered: true, recipients };
  } finally {
    conv.close();
  }
}

// Verify the configured relay without sending mail: connect, EHLO,
// STARTTLS when offered, AUTH when credentials are set. Returns a real
// result object; never throws for server-side failures.
async function verifySmtp(cfgOverride) {
  const cfg = cfgOverride || smtpConfig();
  if (!cfg.host) return { configured: false, connected: false, error: 'SMTP is not configured (SMTP_HOST/SMTP_PORT missing).' };
  const conv = new SmtpConversation(cfg);
  try {
    await conv.connect();
    const ehlo = await conv.command('EHLO sbcloud', 250);
    const caps = ehlo.lines.slice(1).map((l) => l.slice(4).trim());
    let starttls = false;
    if (!cfg.secure && cfg.starttls && caps.some((c) => c.toUpperCase().startsWith('STARTTLS'))) {
      await conv.command('STARTTLS', 220);
      await new Promise((resolve, reject) => {
        const tlsSocket = tls.connect({ socket: conv.socket, servername: cfg.host });
        tlsSocket.once('error', reject);
        tlsSocket.once('secureConnect', () => { conv.socket = tlsSocket; resolve(); });
      });
      starttls = true;
      await conv.command('EHLO sbcloud', 250);
    }
    const authLine = caps.find((c) => c.toUpperCase().startsWith('AUTH'));
    let auth = null, authMethod = null, authError = null;
    if (cfg.user && authLine) {
      const mechs = authLine.slice(4).trim().toUpperCase().split(/\s+/);
      try {
        if (mechs.includes('PLAIN')) {
          const blob = Buffer.from('\0' + cfg.user + '\0' + (cfg.pass || ''), 'utf8').toString('base64');
          await conv.command('AUTH PLAIN ' + blob, 235);
          auth = true; authMethod = 'PLAIN';
        } else if (mechs.includes('LOGIN')) {
          await conv.command('AUTH LOGIN', 334);
          await conv.command(Buffer.from(cfg.user, 'utf8').toString('base64'), 334);
          await conv.command(Buffer.from(cfg.pass || '', 'utf8').toString('base64'), 235);
          auth = true; authMethod = 'LOGIN';
        } else { auth = false; authError = 'No supported AUTH mechanism: ' + mechs.join(','); }
      } catch (e) { auth = false; authError = e.message; }
    }
    try { await conv.command('QUIT', 221); } catch {}
    return {
      configured: true, connected: true, host: cfg.host, port: cfg.port,
      secure: cfg.secure, starttls, capabilities: caps,
      auth, auth_method: authMethod, auth_error: authError,
      dkim_configured: !!(cfg.dkimKey && cfg.dkimDomain),
    };
  } catch (e) {
    return { configured: true, connected: false, host: cfg.host, port: cfg.port, error: e.message };
  } finally {
    conv.close();
  }
}

module.exports = { smtpConfig, smtpConfigured, dkimConfigured, sendMail, deliverRaw, verifySmtp, dkimSign, verifyDkimSignature, buildMessage };
