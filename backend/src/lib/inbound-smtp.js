// SB Cloud — inbound SMTP listener for Email Routing.
// Listens only when EMAIL_INBOUND_PORT is set (off by default). Mail sent
// to an address that has an enabled email_routes row (address ->
// destination) is forwarded verbatim through the configured SMTP relay
// (SMTP_HOST/...). Unknown recipients are rejected with 550, and mail is
// refused with 451 when no relay is configured — nothing is silently
// dropped or pretended to be delivered. Every attempt is logged to the
// email_forwards table.
const net = require('node:net');
const { db, uid, now } = require('./db');
const { smtpConfig, smtpConfigured, deliverRaw } = require('./smtp');

function logForward(zoneId, fromAddr, toAddr, destination, status, error) {
  try {
    db.prepare('INSERT INTO email_forwards (id,zone_id,from_addr,to_addr,destination,status,error,ts) VALUES (?,?,?,?,?,?,?,?)')
      .run(uid(), zoneId || null, fromAddr, toAddr, destination, status, error || null, now());
  } catch (e) { console.error('[inbound-smtp] log failed', e.message); }
}

function findRoute(address) {
  try {
    return db.prepare('SELECT * FROM email_routes WHERE LOWER(address)=LOWER(?) AND enabled=1').get(address) || null;
  } catch { return null; }
}

// Rewrite the To: header to the destination and stamp the original
// recipient, keeping the rest of the message byte-identical.
function rewriteForForward(raw, originalRcpt, destination) {
  const headEnd = raw.indexOf('\r\n\r\n');
  const head = headEnd === -1 ? raw : raw.slice(0, headEnd);
  const body = headEnd === -1 ? '' : raw.slice(headEnd + 4);
  let lines = head.split('\r\n');
  let replaced = false;
  lines = lines.map((line) => {
    if (!replaced && /^to:/i.test(line)) { replaced = true; return 'To: ' + destination; }
    return line;
  });
  if (!replaced) lines.unshift('To: ' + destination);
  lines.unshift('X-SB-Forwarded-For: ' + originalRcpt);
  return lines.join('\r\n') + '\r\n\r\n' + body;
}

function handleConnection(socket) {
  socket.setEncoding('utf8');
  let buf = '';
  let inData = false;
  let dataBuf = '';
  let mailFrom = null;
  let rcptTo = [];
  const send = (line) => { try { socket.write(line + '\r\n'); } catch {} };
  const reset = () => { mailFrom = null; rcptTo = []; inData = false; dataBuf = ''; };

  send('220 sbcloud ESMTP Email Routing ready');
  socket.on('data', async (chunk) => {
    buf += chunk;
    while (true) {
      if (inData) {
        const endIdx = buf.indexOf('\r\n.\r\n');
        if (endIdx === -1) {
          if (buf.length > 5 * 1024 * 1024) { send('552 message too large'); reset(); buf = ''; }
          return; // wait for more data
        }
        dataBuf += buf.slice(0, endIdx);
        buf = buf.slice(endIdx + 5);
        inData = false;
        // End of DATA: forward (or reject) per recipient.
        const raw = dataBuf.replace(/\r\n\.\r\n/g, '\r\n.\r\n');
        dataBuf = '';
        if (!mailFrom || !rcptTo.length) { send('503 bad sequence of commands'); reset(); continue; }
        const cfg = smtpConfig();
        if (!smtpConfigured()) {
          for (const rcpt of rcptTo) logForward(null, mailFrom, rcpt, '', 'failed', 'SMTP relay not configured');
          send('451 forwarding unavailable: no SMTP relay configured (set SMTP_HOST/SMTP_PORT)');
          reset(); continue;
        }
        let okCount = 0, lastError = null;
        for (const rcpt of rcptTo) {
          const route = findRoute(rcpt);
          if (!route) {
            logForward(null, mailFrom, rcpt, '', 'rejected', 'no email route for ' + rcpt);
            continue;
          }
          try {
            const fwdRaw = rewriteForForward(raw, rcpt, route.destination);
            await deliverRaw(cfg, mailFrom, [route.destination], fwdRaw);
            logForward(route.zone_id, mailFrom, rcpt, route.destination, 'forwarded', null);
            okCount++;
          } catch (e) {
            logForward(route.zone_id, mailFrom, rcpt, route.destination, 'failed', e.message);
            lastError = e.message;
          }
        }
        if (okCount === rcptTo.length) send('250 message forwarded');
        else if (okCount > 0) send('250 message forwarded to ' + okCount + ' of ' + rcptTo.length + ' recipients');
        else send('550 ' + (lastError ? 'forwarding failed: ' + lastError : 'no route for any recipient'));
        reset();
        continue;
      }
      const nl = buf.indexOf('\r\n');
      if (nl === -1) return; // wait for a full command line
      const line = buf.slice(0, nl);
      buf = buf.slice(nl + 2);
      const [cmd, ...rest] = line.split(' ');
      const arg = rest.join(' ').trim();
      const upper = (cmd || '').toUpperCase();
      if (upper === 'EHLO' || upper === 'HELO') {
        send('250-sbcloud Email Routing\r\n250 8BITMIME');
      } else if (upper === 'MAIL') {
        const m = arg.match(/FROM:\s*<([^>]*)>/i);
        if (!m) { send('501 syntax error in MAIL FROM'); continue; }
        mailFrom = m[1]; rcptTo = [];
        send('250 sender accepted');
      } else if (upper === 'RCPT') {
        const m = arg.match(/TO:\s*<([^>]*)>/i);
        if (!m) { send('501 syntax error in RCPT TO'); continue; }
        rcptTo.push(m[1]);
        send('250 recipient accepted');
      } else if (upper === 'DATA') {
        if (!mailFrom || !rcptTo.length) { send('503 need MAIL FROM and RCPT TO first'); continue; }
        inData = true; dataBuf = '';
        send('354 end data with <CR><LF>.<CR><LF>');
      } else if (upper === 'RSET') { reset(); send('250 ok'); }
      else if (upper === 'NOOP') { send('250 ok'); }
      else if (upper === 'QUIT') { send('221 bye'); socket.end(); return; }
      else if (upper === 'VRFY') { send('252 cannot verify'); }
      else { send('502 command not implemented'); }
    }
  });
  socket.on('error', () => { try { socket.destroy(); } catch {} });
}

let server = null;
function startInboundSmtp(port) {
  if (server) return server;
  server = net.createServer(handleConnection);
  server.listen(port, '127.0.0.1', () => console.log('[inbound-smtp] listening on 127.0.0.1:' + port));
  server.on('error', (e) => console.error('[inbound-smtp] bind failed:', e.message));
  return server;
}
function stopInboundSmtp() {
  if (!server) return;
  try { server.close(); } catch {}
  server = null;
}

module.exports = { startInboundSmtp, stopInboundSmtp, findRoute, rewriteForForward };
