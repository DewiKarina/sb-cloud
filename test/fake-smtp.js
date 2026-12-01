// SB Cloud — fake SMTP capture server for E2E tests.
// Accepts AUTH PLAIN/LOGIN (any credentials), records the envelope +
// DATA of every message as one JSON object per line in the capture file.
// Usage: node test/fake-smtp.js <port> <capture-file>
const net = require('node:net');
const fs = require('node:fs');

const port = parseInt(process.argv[2] || '12525', 10);
const captureFile = process.argv[3] || '/tmp/sbcloud-smtp-capture.jsonl';
fs.writeFileSync(captureFile, '');

const server = net.createServer((socket) => {
  socket.setEncoding('utf8');
  let buf = '';
  let inData = false;
  let dataBuf = '';
  let mailFrom = null;
  let rcptTo = [];
  const send = (l) => socket.write(l + '\r\n');
  send('220 fake-smtp ESMTP ready');
  socket.on('data', (chunk) => {
    buf += chunk;
    for (;;) {
      if (inData) {
        const end = buf.indexOf('\r\n.\r\n');
        if (end === -1) return;
        dataBuf += buf.slice(0, end);
        buf = buf.slice(end + 5);
        inData = false;
        const rec = { mail_from: mailFrom, rcpt_to: rcptTo, data: dataBuf, received_at: Date.now() };
        fs.appendFileSync(captureFile, JSON.stringify(rec) + '\n');
        dataBuf = ''; mailFrom = null; rcptTo = [];
        send('250 message accepted');
        continue;
      }
      const nl = buf.indexOf('\r\n');
      if (nl === -1) return;
      const line = buf.slice(0, nl);
      buf = buf.slice(nl + 2);
      const [cmd, ...rest] = line.split(' ');
      const arg = rest.join(' ').trim();
      const up = (cmd || '').toUpperCase();
      if (up === 'EHLO' || up === 'HELO') send('250-fake-smtp\r\n250-AUTH PLAIN LOGIN\r\n250 8BITMIME');
      else if (up === 'AUTH' && /^PLAIN/i.test(arg)) send('235 authentication successful');
      else if (up === 'AUTH' && /^LOGIN/i.test(arg)) { send('334 VXNlcm5hbWU6'); socket.once('data', () => { send('334 UGFzc3dvcmQ6'); socket.once('data', () => send('235 authentication successful')); }); }
      else if (up === 'MAIL') { const m = arg.match(/FROM:\s*<([^>]*)>/i); mailFrom = m ? m[1] : ''; rcptTo = []; send('250 sender ok'); }
      else if (up === 'RCPT') { const m = arg.match(/TO:\s*<([^>]*)>/i); if (m) rcptTo.push(m[1]); send('250 recipient ok'); }
      else if (up === 'DATA') { inData = true; dataBuf = ''; send('354 end data with <CR><LF>.<CR><LF>'); }
      else if (up === 'RSET') { mailFrom = null; rcptTo = []; send('250 ok'); }
      else if (up === 'NOOP') send('250 ok');
      else if (up === 'QUIT') { send('221 bye'); socket.end(); return; }
      else send('502 command not implemented');
    }
  });
  socket.on('error', () => {});
});
server.listen(port, '127.0.0.1', () => console.log('[fake-smtp] listening on 127.0.0.1:' + port + ' capture=' + captureFile));
server.on('error', (e) => { console.error('[fake-smtp] error', e.message); process.exit(1); });
