// SB Cloud — UDP probe: tries a raw UDP loopback send/recv and reports the
// exact outcome as JSON. On this sandbox VM the send fails with EPERM;
// on a normal host it succeeds. Exit code is always 0 — this is a probe,
// not a pass/fail test; the E2E script asserts the reported outcome is
// honest (either it worked, or the exact sandbox error is recorded).
// Usage: node test/dns-udp-probe.js
const dgram = require('node:dgram');

const result = { udp_bind_ok: false, udp_send_ok: false, udp_recv_ok: false, error: null, error_code: null };
const server = dgram.createSocket('udp4');
const timer = setTimeout(() => {
  console.log(JSON.stringify({ ...result, error: result.error || 'timeout waiting for loopback packet' }));
  process.exit(0);
}, 3000);
server.on('error', (e) => {
  result.error = e.message; result.error_code = e.code;
  clearTimeout(timer);
  console.log(JSON.stringify(result));
  process.exit(0);
});
server.on('message', (msg) => {
  result.udp_recv_ok = msg.toString() === 'sbcloud-udp-probe';
  clearTimeout(timer);
  console.log(JSON.stringify(result));
  try { server.close(); } catch {}
  process.exit(0);
});
server.bind(0, '127.0.0.1', () => {
  result.udp_bind_ok = true;
  const port = server.address().port;
  const client = dgram.createSocket('udp4');
  client.on('error', (e) => {
    result.error = e.message; result.error_code = e.code;
    clearTimeout(timer);
    console.log(JSON.stringify(result));
    process.exit(0);
  });
  client.send(Buffer.from('sbcloud-udp-probe'), port, '127.0.0.1', (err) => {
    if (err) {
      result.error = err.message; result.error_code = err.code;
      clearTimeout(timer);
      console.log(JSON.stringify(result));
      process.exit(0);
    }
    result.udp_send_ok = true;
  });
});
