// SB Cloud — security headers + CORS, applied to every HTTP response.
//
// Strict CSP (dashboard + API + object downloads): the dashboard ships no
// inline script/style (index.html loads only app.js + styles.css), so
// `script-src 'self'` / `style-src 'self'` hold and XSS via an injected
// inline tag is blocked. Server-rendered interstitial pages (Access login,
// challenge, waiting room, WAF block pages) contain inline <style> but no
// <script> by construction, so they use the relaxed CSP (style
// 'unsafe-inline', script 'none'). Pages under /sites/ are user-published
// content and may use inline scripts, so they get the user-content CSP
// instead (still frame-ancestors 'none', object-src 'none').
//
// CORS is strict by default: same-origin only. Cross-origin browser calls
// get NO Access-Control-Allow-Origin header unless the Origin is listed in
// the ALLOWED_ORIGINS env var (comma-separated). A `*` entry is ignored
// (never reflected). Credentials are only allowed for listed origins,
// never with `*`.
const STRICT_CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "connect-src 'self'",
  "font-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join('; ');

const RELAXED_CSP = [
  "default-src 'self'",
  "script-src 'none'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "connect-src 'self'",
  "font-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join('; ');

// User-published Pages content (/sites/): the publisher's own HTML may
// legitimately use inline scripts, so scripts are allowed — but the page
// still cannot frame anything or load plugins.
const USER_CONTENT_CSP = [
  "default-src 'self'",
  "script-src 'self' 'unsafe-inline'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "connect-src 'self'",
  "font-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join('; ');

function setSecurityHeaders(res, { relaxed = false, userContent = false } = {}) {
  res.setHeader('Content-Security-Policy', userContent ? USER_CONTENT_CSP : relaxed ? RELAXED_CSP : STRICT_CSP);
  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
}

// Headers the server itself sets (see setSecurityHeaders). An origin,
// worker, or Pages _headers file must not override them — a hostile or
// misconfigured origin could otherwise weaken the site's CSP/HSTS.
// Removes them from a plain headers object (case-insensitive), mutates
// it in place AND returns it, so both call styles in index.js work:
//   res.writeHead(status, { ...stripSecurityHeaders(headers), ... })
//   stripSecurityHeaders(outHeaders);
const SERVER_SECURITY_HEADERS = new Set([
  'content-security-policy',
  'strict-transport-security',
  'x-content-type-options',
  'x-frame-options',
  'referrer-policy',
  'permissions-policy',
]);
function stripSecurityHeaders(headers) {
  if (!headers || typeof headers !== 'object') return headers;
  for (const k of Object.keys(headers)) {
    if (SERVER_SECURITY_HEADERS.has(k.toLowerCase())) delete headers[k];
  }
  return headers;
}

function allowedOrigins() {
  return (process.env.ALLOWED_ORIGINS || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

function originAllowed(origin, req) {
  if (!origin) return false;
  if (allowedOrigins().includes(origin)) return true;
  // Default: same-origin — the Origin's host (with port) equals the Host
  // the request was sent to. A `*` entry in ALLOWED_ORIGINS never matches
  // (it is not an origin), so `*` with credentials is impossible.
  if (req) {
    try {
      if (new URL(origin).host === (req.headers['host'] || '')) return true;
    } catch {}
  }
  return false;
}

// Apply CORS headers for a request whose Origin is allowlisted. Returns
// true when the Origin is allowed. Unlisted origins get no CORS headers,
// so browsers block the cross-origin read (same-origin calls need none).
function applyCors(req, res) {
  const origin = req.headers['origin'];
  if (!origin || !originAllowed(origin, req)) return false;
  res.setHeader('Access-Control-Allow-Origin', origin);
  res.setHeader('Vary', 'Origin');
  res.setHeader('Access-Control-Allow-Credentials', 'true');
  res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type, X-SB-Challenge');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
  return true;
}

module.exports = { setSecurityHeaders, stripSecurityHeaders, applyCors, originAllowed, allowedOrigins, STRICT_CSP, RELAXED_CSP, USER_CONTENT_CSP };
