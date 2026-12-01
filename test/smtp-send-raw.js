// SB Cloud — minimal raw SMTP client for E2E tests (sends one message to
// an SMTP listener, e.g. the inbound forwarder). No dependencies.
// Waits for a complete SMTP reply (final "NNN " line) before each step.
// Usage: node test/smtp-send-raw.js <host> <port> <from> <to> <subject> <body>
const net = require('node:net');

const [host, port, from, to, subject, body] = process.argv.slice(2);
if (!host || !port || !from || !to || !subject) {
  console.error('usage: smtp-send-raw.js <host> <port> <from> <to> <subject> <body>');
  process.exit(2);
}
const socket = net.connect(parseInt(port, 10), host);
let buf = '';
let step = 0;
let replyLines = [];
const send = (l) => socket.write(l + '\r\n');
function fail(msg) { console.log('SMTP_SEND_FAILED=' + msg); socket.end(); process.exit(1); }
socket.setEncoding('utf8');
socket.setTimeout(10000, () => { console.log('SMTP_SEND_TIMEOUT'); process.exit(1); });
socket.on('error', (e) => { console.log('SMTP_SEND_ERROR=' + e.message); process.exit(1); });
socket.on('data', (chunk) => {
  buf += chunk;
  for (;;) {
    const nl = buf.indexOf('\r\n');
    if (nl === -1) return;
    const line = buf.slice(0, nl);
    buf = buf.slice(nl + 2);
    replyLines.push(line);
    // A reply is complete at the final line ("NNN " or bare "NNN").
    if (!/^\d{3}( |$)/.test(line)) continue;
    const code = parseInt(replyLines[0].slice(0, 3), 10);
    const text = replyLines.join(' | ');
    replyLines = [];
    if (step === 0) { if (code !== 220) return fail('greeting ' + text); send('EHLO e2e-test'); step = 1; }
    else if (step === 1) { if (code !== 250) return fail('EHLO ' + text); send('MAIL FROM:<' + from + '>'); step = 2; }
    else if (step === 2) { if (code !== 250) return fail('MAIL FROM ' + text); send('RCPT TO:<' + to + '>'); step = 3; }
    else if (step === 3) { if (code !== 250) return fail('RCPT TO ' + text); send('DATA'); step = 4; }
    else if (step === 4) {
      if (code !== 354) return fail('DATA ' + text);
      send('From: ' + from + '\r\nTo: ' + to + '\r\nSubject: ' + subject + '\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n' + (body || '') + '\r\n.');
      step = 5;
    } else if (step === 5) {
      console.log('SMTP_SEND_STATUS=' + code + ' ' + text);
      send('QUIT');
      socket.end();
      process.exit(code === 250 ? 0 : 1);
    }
  }
});
