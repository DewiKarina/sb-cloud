// SB Cloud — authoritative DNS server (standalone).
// Usage: node src/dns-server.js [port]
// NOTE: on Railway port 53 is not exposed, so this server is for local/VPS use.
// The API (dns-check) uses public resolvers instead.
const dgram = require('node:dgram');
const net = require('node:net');
const { handleDnsQuery } = require('./lib/dns');

const PORT = parseInt(process.env.DNS_PORT || process.argv[2] || '53', 10);

const udp = dgram.createSocket('udp4');
udp.on('message', (msg, rinfo) => {
  try {
    const res = handleDnsQuery(msg);
    if (res) udp.send(res, rinfo.port, rinfo.address);
  } catch (e) { console.error('[dns] udp error', e.message); }
});
udp.bind(PORT, () => console.log(`[dns] UDP listening on port ${PORT}`));
udp.on('error', (e) => console.error('[dns] UDP bind failed (port 53 needs privileges or is in use):', e.message));

const tcp = net.createServer((socket) => {
  let buf = Buffer.alloc(0);
  socket.on('data', (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    while (buf.length >= 2) {
      const len = buf.readUInt16BE(0);
      if (buf.length < 2 + len) break;
      const query = buf.slice(2, 2 + len);
      buf = buf.slice(2 + len);
      try {
        const res = handleDnsQuery(query);
        if (res) {
          const out = Buffer.alloc(2 + res.length);
          out.writeUInt16BE(res.length, 0);
          res.copy(out, 2);
          socket.write(out);
        }
      } catch (e) { console.error('[dns] tcp error', e.message); }
    }
  });
});
tcp.listen(PORT, () => console.log(`[dns] TCP listening on port ${PORT}`));
tcp.on('error', (e) => console.error('[dns] TCP bind failed:', e.message));
