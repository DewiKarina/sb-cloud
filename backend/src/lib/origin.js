// SB Cloud — origin fetch over raw http/https (needed for ssl_mode handling:
// Full Strict rejects invalid certs with 526; Flexible forces http to origin).
const http = require('node:http');
const https = require('node:https');

function fetchOrigin({ protocol, host, port, path, method, headers, body, sslMode, timeoutMs = 15000 }) {
  return new Promise((resolve, reject) => {
    const useHttps = protocol === 'https' && sslMode !== 'Flexible';
    const lib = useHttps ? https : http;
    const opts = {
      hostname: host,
      port: port || (useHttps ? 443 : 80),
      path,
      method,
      headers,
      timeout: timeoutMs,
    };
    if (useHttps) {
      opts.rejectUnauthorized = sslMode === 'Full Strict';
      opts.servername = host;
    }
    const req = lib.request(opts, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }));
    });
    req.on('timeout', () => { req.destroy(new Error('origin timeout')); });
    req.on('error', (e) => {
      if (useHttps && sslMode === 'Full Strict' && /certificate|SSL|self signed|unable to verify/i.test(e.message)) {
        const err = new Error('526: origin certificate invalid (Full Strict)');
        err.code = 'SSL_526';
        reject(err);
      } else reject(e);
    });
    if (body && body.length) req.write(body);
    req.end();
  });
}

module.exports = { fetchOrigin };
