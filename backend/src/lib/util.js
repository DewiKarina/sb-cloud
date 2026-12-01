// SB Cloud — shared HTTP helpers: JSON responses, body parsing, multipart, router.
const crypto = require('node:crypto');

function sendJson(res, status, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(status, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) });
  res.end(body);
}
function ok(res, data, status = 200) { sendJson(res, status, { ok: true, data }); }
function fail(res, status, code, message, extra) {
  // Defense in depth: error.code must always be a short string. A non-string
  // code (e.g. an object passed by mistake) would leak internal data such as
  // a user row into the API response — never let that happen.
  if (typeof code !== 'string') {
    console.error('[api] fail() called with non-string error code:', typeof code);
    code = 'internal_error';
  }
  sendJson(res, status, { ok: false, error: { code, message, ...(extra || {}) } });
}
function readBody(req, maxBytes = 20 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (c) => {
      total += c.length;
      if (total > maxBytes) { reject(new Error('body too large')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}
async function readJson(req) {
  const buf = await readBody(req);
  if (!buf.length) return {};
  try { return JSON.parse(buf.toString('utf8')); }
  catch { throw Object.assign(new Error('invalid JSON body'), { status: 400, code: 'invalid_json' }); }
}

// Minimal multipart/form-data parser (fields + files). Returns { fields, files }.
function parseMultipart(req, buf) {
  const ct = req.headers['content-type'] || '';
  const m = ct.match(/boundary=(?:"([^"]+)"|([^;]+))/);
  if (!m) throw new Error('no multipart boundary');
  const boundary = Buffer.from('--' + (m[1] || m[2]).trim());
  const fields = {};
  const files = [];
  let start = buf.indexOf(boundary);
  while (start !== -1) {
    let pos = start + boundary.length;
    if (buf[pos] === 45 && buf[pos + 1] === 45) break; // trailing --
    pos += 2; // CRLF
    const headerEnd = buf.indexOf(Buffer.from('\r\n\r\n'), pos);
    if (headerEnd === -1) break;
    const headers = buf.slice(pos, headerEnd).toString('utf8');
    const dataStart = headerEnd + 4;
    let next = buf.indexOf(boundary, dataStart);
    if (next === -1) break;
    let dataEnd = next - 2; // CRLF before boundary
    const data = buf.slice(dataStart, dataEnd);
    const nameM = headers.match(/name="([^"]+)"/);
    const fileM = headers.match(/filename="([^"]*)"/);
    if (nameM) {
      if (fileM && fileM[1]) {
        const ctM = headers.match(/Content-Type:\s*([^\r\n]+)/i);
        files.push({ field: nameM[1], filename: fileM[1], contentType: (ctM && ctM[1].trim()) || 'application/octet-stream', data });
      } else {
        fields[nameM[1]] = data.toString('utf8');
      }
    }
    start = next;
  }
  return { fields, files };
}

function sha256(s) { return crypto.createHash('sha256').update(s).digest('hex'); }
function ipHash(ip) { return sha256(ip || '').slice(0, 16); }

function matchPattern(pattern, value) {
  // Supports '*' wildcard anywhere, e.g. '/login*', '*.example.com', '*'.
  if (pattern === '*') return true;
  const esc = pattern.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
  return new RegExp('^' + esc + '$').test(value);
}

function isValidIPv4(s) {
  const p = String(s).split('.');
  return p.length === 4 && p.every((x) => /^\d{1,3}$/.test(x) && +x <= 255);
}
function isValidIPv6(s) {
  try { return require('node:net').isIP(String(s)) === 6; } catch { return false; }
}
function cidrContains(cidr, ip) {
  // IPv4 CIDR containment. Plain IP matches exactly.
  const net = require('node:net');
  if (!cidr.includes('/')) return cidr === ip;
  const [base, bitsStr] = cidr.split('/');
  const bits = parseInt(bitsStr, 10);
  if (net.isIP(base) !== 4 || net.isIP(ip) !== 4 || Number.isNaN(bits) || bits < 0 || bits > 32) return false;
  const toNum = (a) => a.split('.').reduce((n, o) => (n << 8) + parseInt(o, 10), 0) >>> 0;
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return (toNum(base) & mask) === (toNum(ip) & mask);
}

module.exports = { sendJson, ok, fail, readBody, readJson, parseMultipart, sha256, ipHash, matchPattern, isValidIPv4, isValidIPv6, cidrContains };
