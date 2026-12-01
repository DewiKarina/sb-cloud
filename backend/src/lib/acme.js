// SB Cloud — ACME (RFC 8555) via acme-client, HTTP-01 challenge.
// Default directory is the Let's Encrypt STAGING server (safe to test
// against; staging certificates are not trusted by browsers). Set
// ACME_DIRECTORY_URL to the production directory for real certificates,
// or to a local Pebble server (https://127.0.0.1:14000/dir) for tests —
// with ACME_INSECURE_TLS=1 because Pebble uses a self-signed API cert.
// Challenge tokens are stored in the acme_challenges table and served by
// the main HTTP server at /.well-known/acme-challenge/:token (see
// src/index.js), so validation works for any zone domain served here.
const fs = require('node:fs');
const path = require('node:path');
const https = require('node:https');
const { execFile } = require('node:child_process');
const acme = require('acme-client');
const { db, now, DATA_DIR } = require('./db');

const STAGING_DIRECTORY = 'https://acme-staging-v02.api.letsencrypt.org/directory';
const PRODUCTION_DIRECTORY = 'https://acme-v02.api.letsencrypt.org/directory';

function directoryUrl() {
  return process.env.ACME_DIRECTORY_URL || STAGING_DIRECTORY;
}
function isLocalTestDirectory(url) {
  return /(^|\/\/)(127\.0\.0\.1|localhost)(:|\/)/.test(String(url || ''));
}
function issuerLabel(url) {
  if (isLocalTestDirectory(url)) return 'Pebble (local test CA)';
  if (String(url || '').includes('acme-staging')) return "Let's Encrypt (staging)";
  return "Let's Encrypt";
}
function isPublicDomain(domain) {
  return !/\.local$|\.test$|\.localhost$|^localhost$|^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(domain);
}

function accountKeyPath() {
  const dir = path.join(DATA_DIR, 'certs');
  fs.mkdirSync(dir, { recursive: true });
  return path.join(dir, 'acme-account.key');
}
function accountUrlsPath() {
  return path.join(DATA_DIR, 'certs', 'acme-accounts.json');
}
async function getAccountKey() {
  const p = accountKeyPath();
  if (fs.existsSync(p)) return fs.readFileSync(p, 'utf8');
  const key = await acme.forge.createPrivateKey(2048);
  fs.writeFileSync(p, key, { mode: 0o600 });
  return key;
}
function loadAccountUrls() {
  try { return JSON.parse(fs.readFileSync(accountUrlsPath(), 'utf8')); } catch { return {}; }
}
function saveAccountUrl(directory, url) {
  try {
    const all = loadAccountUrls();
    all[directory] = url;
    fs.writeFileSync(accountUrlsPath(), JSON.stringify(all, null, 2), { mode: 0o600 });
  } catch (e) { console.error('[acme] could not save account URL', e.message); }
}
// Register the account if needed and return its URL. Pebble (and strict
// CAs) reject acme-client's re-registration path — a new-account request
// for an existing key returns 200 and the client then sends an "empty
// update" that Pebble refuses — so an existing account is recovered
// first with onlyReturnExisting (a POST-as-GET that just returns it).
async function ensureAccount(client, dirUrl, email) {
  try { return client.getAccountUrl(); } catch {}
  try {
    await client.createAccount({ onlyReturnExisting: true });
    const url = client.getAccountUrl();
    saveAccountUrl(dirUrl, url);
    return url;
  } catch (e) {
    // No existing account for this key at this CA (or the CA does not
    // support onlyReturnExisting): create a fresh one.
    const payload = { termsOfServiceAgreed: true };
    if (email) payload.contact = ['mailto:' + email];
    await client.createAccount(payload);
    const url = client.getAccountUrl();
    saveAccountUrl(dirUrl, url);
    return url;
  }
}

function certDir(zoneId) {
  const dir = path.join(DATA_DIR, 'certs', zoneId);
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}
function certExpiryMs(certPem) {
  return new Promise((resolve) => {
    const tmp = path.join(DATA_DIR, 'certs', '.expiry-check-' + process.pid + '.pem');
    try { fs.writeFileSync(tmp, certPem, { mode: 0o600 }); } catch { return resolve(null); }
    execFile('openssl', ['x509', '-in', tmp, '-noout', '-enddate'], { timeout: 10000 }, (err, out) => {
      try { fs.unlinkSync(tmp); } catch {}
      if (err) return resolve(null);
      const m = String(out).match(/notAfter=(.+)/);
      if (!m) return resolve(null);
      const t = Date.parse(m[1].trim());
      resolve(Number.isNaN(t) ? null : t);
    });
  });
}

function storeChallenge(zoneId, domain, token, keyAuth) {
  db.prepare(`INSERT INTO acme_challenges (token,key_auth,zone_id,domain,expires_at,created_at) VALUES (?,?,?,?,?,?)
    ON CONFLICT(token) DO UPDATE SET key_auth=excluded.key_auth, zone_id=excluded.zone_id, domain=excluded.domain, expires_at=excluded.expires_at`)
    .run(token, keyAuth, zoneId, domain, now() + 15 * 60 * 1000, now());
}
function removeChallenge(token) {
  try { db.prepare('DELETE FROM acme_challenges WHERE token=?').run(token); } catch {}
}
function getChallenge(token) {
  try {
    const row = db.prepare('SELECT * FROM acme_challenges WHERE token=? AND expires_at>?').get(token, now());
    return row || null;
  } catch { return null; }
}
function pruneChallenges() {
  try { db.prepare('DELETE FROM acme_challenges WHERE expires_at<=?').run(now()); } catch {}
}

function saveCertRecord(zoneId, issuer, expiry, source) {
  db.prepare(`INSERT INTO zone_certs (zone_id,issuer,expiry,auto_renew,source,created_at,updated_at,last_error,last_issued) VALUES (?,?,?,?,?,?,?,?,?)
    ON CONFLICT(zone_id) DO UPDATE SET issuer=excluded.issuer, expiry=excluded.expiry, auto_renew=1, source=excluded.source, updated_at=excluded.updated_at, last_error=NULL, last_issued=excluded.last_issued`)
    .run(zoneId, issuer, expiry, 1, source, now(), now(), null, now());
}
function saveCertError(zoneId, message) {
  try {
    db.prepare(`INSERT INTO zone_certs (zone_id,issuer,expiry,auto_renew,source,created_at,updated_at,last_error) VALUES (?,?,NULL,1,'acme',?,?,?)
      ON CONFLICT(zone_id) DO UPDATE SET updated_at=excluded.updated_at, last_error=excluded.last_error`)
      .run(zoneId, null, now(), now(), String(message).slice(0, 500));
  } catch {}
}

function acmeError(code, message, detail, nextSteps) {
  const e = new Error(message);
  e.code = code;
  e.detail = detail || null;
  e.nextSteps = nextSteps || [];
  return e;
}

// Issue (or renew) a certificate for one zone via ACME HTTP-01.
// Throws an Error with .code / .detail / .nextSteps on failure; the
// caller turns it into an honest API error (never a fake success).
async function issueCertificate(zone, opts = {}) {
  const dirUrl = opts.directoryUrl || directoryUrl();
  const domain = zone.domain;
  const localTest = isLocalTestDirectory(dirUrl);

  if (!localTest && !isPublicDomain(domain)) {
    throw acmeError('domain_not_public',
      'Domain ' + domain + ' is not a public domain, so a public CA cannot validate it.',
      'ACME HTTP-01 validation requires the CA to reach this server over the public internet using the domain name. Local names (.local/.test/localhost) and private IPs can never pass public validation.',
      [
        'Point a real public domain at this server (DNS A record -> the public IP of this server, port 80 reachable).',
        'Then call POST /api/zones/:id/ssl/issue again for that zone.',
        'For local testing only, generate a self-signed certificate (POST /api/zones/:id/ssl/self-signed) — it is labelled as self-signed, not a Let\'s Encrypt certificate.',
      ]);
  }

  if (process.env.ACME_INSECURE_TLS === '1') {
    // Pebble's API uses a self-signed certificate; only ever enable this
    // for a local test CA, never for Let's Encrypt.
    acme.axios.defaults.httpsAgent = new https.Agent({ rejectUnauthorized: false });
  }

  const accountKey = await getAccountKey();
  const savedUrl = loadAccountUrls()[dirUrl] || null;
  const client = new acme.Client({ directoryUrl: dirUrl, accountKey, accountUrl: savedUrl || undefined });
  await ensureAccount(client, dirUrl, process.env.ACME_CONTACT_EMAIL || undefined);
  const [certKey, csr] = await acme.forge.createCsr({ commonName: domain });

  const timeoutMs = parseInt(process.env.ACME_TIMEOUT_MS || '120000', 10);
  let certPem;
  try {
    certPem = await Promise.race([
      client.auto({
        csr,
        email: process.env.ACME_CONTACT_EMAIL || undefined,
        termsOfServiceAgreed: true,
        challengePriority: ['http-01'],
        skipChallengeVerification: true,
        challengeCreateFn: async (authz, challenge, keyAuthorization) => {
          storeChallenge(zone.id, domain, challenge.token, keyAuthorization);
        },
        challengeRemoveFn: async (authz, challenge) => {
          removeChallenge(challenge.token);
        },
      }),
      new Promise((_, reject) => setTimeout(() => reject(new Error('ACME issuance timed out after ' + timeoutMs + ' ms')), timeoutMs)),
    ]);
  } catch (e) {
    const msg = String((e && e.message) || e);
    const detail = (e && e.response && e.response.data) ? JSON.stringify(e.response.data).slice(0, 500) : null;
    saveCertError(zone.id, msg);
    if (/ENOTFOUND|ECONNREFUSED|ETIMEDOUT|EAI_AGAIN|network|fetch failed|socket hang up/i.test(msg)) {
      throw acmeError('acme_unreachable',
        'The ACME directory (' + dirUrl + ') could not be reached from this server.',
        msg + (detail ? ' ' + detail : ''),
        ['Check that this server has outbound internet access (the sandbox/proxy must allow ' + dirUrl + ').', 'Retry later; nothing was stored as issued.']);
    }
    throw acmeError('acme_validation_failed',
      "Let's Encrypt could not validate domain " + domain + ' (HTTP-01 challenge failed).',
      msg + (detail ? ' ' + detail : ''),
      [
        'Make sure the domain DNS A record points at the public IP of THIS server.',
        'Make sure port 80 is reachable from the internet and /.well-known/acme-challenge/ is served (SB Cloud serves it automatically once the challenge is created).',
        'Wait for DNS propagation, then retry POST /api/zones/:id/ssl/issue.',
        'The challenge token that was attempted is stored in the acme_challenges table until it expires; you can check that the URL was reachable while the order was pending.',
      ]);
  }

  const dir = certDir(zone.id);
  fs.writeFileSync(path.join(dir, 'cert.pem'), certPem, { mode: 0o600 });
  fs.writeFileSync(path.join(dir, 'key.pem'), certKey, { mode: 0o600 });
  const expiry = await certExpiryMs(certPem);
  const issuer = issuerLabel(dirUrl);
  saveCertRecord(zone.id, issuer, expiry, 'acme');
  return { issued: true, zone: domain, issuer, expiry, source: 'acme', directory: dirUrl };
}

// Renew every ACME certificate that expires within 30 days (auto-renew job).
async function renewDueCertificates() {
  const due = db.prepare(`SELECT z.* FROM zone_certs c JOIN zones z ON z.id=c.zone_id
    WHERE c.source='acme' AND c.auto_renew=1 AND c.expiry IS NOT NULL AND c.expiry < ?`)
    .all(now() + 30 * 24 * 3600 * 1000);
  const results = [];
  for (const zone of due) {
    try {
      const r = await issueCertificate(zone);
      results.push({ zone: zone.domain, renewed: true, expiry: r.expiry });
      console.log('[acme] auto-renewed', zone.domain, 'expiry', new Date(r.expiry).toISOString());
    } catch (e) {
      results.push({ zone: zone.domain, renewed: false, error: e.code || 'error', message: e.message });
      console.error('[acme] auto-renew failed for', zone.domain, e.code || '', e.message);
    }
  }
  return results;
}

module.exports = {
  directoryUrl, isLocalTestDirectory, issuerLabel, isPublicDomain,
  getChallenge, storeChallenge, removeChallenge, pruneChallenges,
  issueCertificate, renewDueCertificates, saveCertError,
  STAGING_DIRECTORY, PRODUCTION_DIRECTORY,
};
