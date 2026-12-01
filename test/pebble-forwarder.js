// SB Cloud — ACME HTTP-01 forwarder for the Pebble E2E test.
// Pebble validates HTTP-01 on its configured httpPort (5008 in the E2E
// config); real Let's Encrypt uses port 80. This forwarder listens on
// both (dual-stack, so Pebble's IPv6 AAAA answer also works) and proxies
// /.well-known/acme-challenge/* to the SB Cloud backend, which serves the
// challenge token from its acme_challenges table. Every forwarded
// challenge request is logged to stdout so the E2E script can prove the
// validation authority actually fetched the token from this server.
// Usage: node test/pebble-forwarder.js <backend-port> [log-file]
// (port 80 needs privileges — run with sudo when available; 5008 is
// enough for Pebble, 80 is only needed for real-LE validation.)
const http = require('node:http');
const fs = require('node:fs');

const BACKEND = parseInt(process.argv[2] || '3100', 10);
const LOG_FILE = process.argv[3] || null;
function log(line) {
  console.log(line);
  if (LOG_FILE) { try { fs.appendFileSync(LOG_FILE, line + '\n'); } catch {} }
}
function make(port) {
  const server = http.createServer((req, res) => {
    log('[fwd:' + port + '] ' + req.method + ' ' + req.url + ' host=' + (req.headers.host || ''));
    const p = http.request({
      host: '127.0.0.1', port: BACKEND, path: req.url, method: req.method,
      headers: { ...req.headers, host: '127.0.0.1:' + BACKEND },
    }, (up) => {
      res.writeHead(up.statusCode, up.headers);
      up.pipe(res);
    });
    p.on('error', (e) => { res.writeHead(502); res.end('forwarder error: ' + e.message); });
    req.pipe(p);
  });
  server.on('error', (e) => log('[fwd:' + port + '] listen failed: ' + e.message));
  server.listen(port, '::', () => log('[fwd] listening on ' + port + ' -> backend :' + BACKEND));
}
make(5008);
make(80);
