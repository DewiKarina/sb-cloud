// SB Cloud — DNS unit test: calls handleDnsQuery directly (no sockets),
// so it proves the encode/decode logic even where the sandbox blocks UDP.
// Usage: node test/dns-unit.js   (run from repo root)
const fs = require('node:fs');
const path = require('node:path');

const TMP_DB = '/tmp/sbcloud-dns-unit.db';
for (const suf of ['', '-wal', '-shm']) { try { fs.unlinkSync(TMP_DB + suf); } catch {} }
process.env.DB_PATH = TMP_DB;

const { db, uid, now } = require('../backend/src/lib/db');
const { handleDnsQuery } = require('../backend/src/lib/dns');

let failures = 0;
function check(label, cond, extra) {
  if (cond) console.log('PASS: ' + label);
  else { console.log('FAIL: ' + label + (extra ? ' — ' + extra : '')); failures++; }
}

// Seed: zone test.local with A, AAAA, TXT at apex + CNAME www -> test.local
const zid = uid();
db.prepare('INSERT INTO zones (id,domain,origin_host,origin_port,origin_protocol,ssl_mode,status,plan_id,created_at) VALUES (?,?,?,?,?,?,?,?,?)')
  .run(zid, 'test.local', '127.0.0.1', 80, 'http', 'Full', 'Active', 'free', now());
const ins = db.prepare('INSERT INTO dns_records (id,zone_id,type,name,content,ttl,proxied,created_at) VALUES (?,?,?,?,?,?,?,?)');
ins.run(uid(), zid, 'A', '@', '127.0.0.1', 300, 0, now());
ins.run(uid(), zid, 'AAAA', '@', '::1', 300, 0, now());
ins.run(uid(), zid, 'TXT', '@', 'hello-txt', 300, 0, now());
ins.run(uid(), zid, 'CNAME', 'www', 'test.local', 300, 0, now());

function encodeName(name) {
  const parts = [];
  for (const label of name.split('.')) {
    const b = Buffer.from(label, 'utf8');
    parts.push(Buffer.from([b.length]), b);
  }
  parts.push(Buffer.from([0]));
  return Buffer.concat(parts);
}
function buildQuery(id, name, qtype) {
  const h = Buffer.alloc(12);
  h.writeUInt16BE(id, 0);
  h.writeUInt16BE(0x0100, 2); // RD
  h.writeUInt16BE(1, 4);
  const q = Buffer.concat([encodeName(name), Buffer.alloc(4)]);
  q.writeUInt16BE(qtype, encodeName(name).length);
  q.writeUInt16BE(1, encodeName(name).length + 2);
  return Buffer.concat([h, q]);
}
function parseName(buf, off) {
  const labels = [];
  let next = off;
  let jumped = false;
  let guard = 0;
  while (guard++ < 64) {
    const len = buf[off];
    if (len === 0) { if (!jumped) next = off + 1; break; }
    if ((len & 0xc0) === 0xc0) {
      const ptr = ((len & 0x3f) << 8) | buf[off + 1];
      if (!jumped) next = off + 2;
      jumped = true; off = ptr; continue;
    }
    labels.push(buf.slice(off + 1, off + 1 + len).toString());
    off += 1 + len;
    if (!jumped) next = off;
  }
  return { name: labels.join('.'), next };
}
function parseResponse(buf) {
  const id = buf.readUInt16BE(0);
  const flags = buf.readUInt16BE(2);
  const qd = buf.readUInt16BE(4);
  const an = buf.readUInt16BE(6);
  const rcode = flags & 0x000f;
  let off = 12;
  for (let i = 0; i < qd; i++) { const q = parseName(buf, off); off = q.next + 4; }
  const answers = [];
  for (let i = 0; i < an; i++) {
    const owner = parseName(buf, off); off = owner.next;
    const type = buf.readUInt16BE(off); off += 2;
    off += 2; // class
    const ttl = buf.readUInt32BE(off); off += 4;
    const rdlen = buf.readUInt16BE(off); off += 2;
    const rdata = buf.slice(off, off + rdlen); off += rdlen;
    let content = rdata;
    if (type === 1) content = [...rdata].join('.');
    else if (type === 28) content = [...Array(8)].map((_, j) => rdata.readUInt16BE(j * 2).toString(16)).join(':');
    else if (type === 16) content = rdata.slice(1).toString();
    else if (type === 5) content = parseName(rdata, 0).name;
    answers.push({ owner: owner.name, type, ttl, content });
  }
  return { id, rcode, ancount: an, answers };
}

const a = parseResponse(handleDnsQuery(buildQuery(0x1001, 'test.local', 1)));
check('A test.local -> 127.0.0.1', a.rcode === 0 && a.answers.length === 1 && a.answers[0].content === '127.0.0.1' && a.answers[0].owner === 'test.local', JSON.stringify(a));

const aaaa = parseResponse(handleDnsQuery(buildQuery(0x1002, 'test.local', 28)));
check('AAAA test.local -> ::1', aaaa.rcode === 0 && aaaa.answers.length === 1 && aaaa.answers[0].content.endsWith(':1'), JSON.stringify(aaaa));

const cname = parseResponse(handleDnsQuery(buildQuery(0x1003, 'www.test.local', 1)));
check('CNAME www -> test.local chain (2 answers, correct owners)', cname.rcode === 0 && cname.answers.length === 2
  && cname.answers[0].type === 5 && cname.answers[0].owner === 'www.test.local' && cname.answers[0].content === 'test.local'
  && cname.answers[1].type === 1 && cname.answers[1].owner === 'test.local' && cname.answers[1].content === '127.0.0.1', JSON.stringify(cname));

const nx = parseResponse(handleDnsQuery(buildQuery(0x1004, 'missing.test.local', 1)));
check('NXDOMAIN for missing.test.local', nx.rcode === 3 && nx.answers.length === 0, JSON.stringify(nx));

const txt = parseResponse(handleDnsQuery(buildQuery(0x1005, 'test.local', 16)));
check('TXT test.local -> hello-txt', txt.rcode === 0 && txt.answers.length === 1 && txt.answers[0].content === 'hello-txt', JSON.stringify(txt));

const unsup = parseResponse(handleDnsQuery(buildQuery(0x1006, 'test.local', 99)));
check('unsupported type -> NOERROR, 0 answers', unsup.rcode === 0 && unsup.answers.length === 0, JSON.stringify(unsup));

const bad = handleDnsQuery(Buffer.from([0x00]));
check('truncated packet -> null', bad === null);

console.log(failures === 0 ? 'DNS-UNIT: ALL PASS' : 'DNS-UNIT: ' + failures + ' FAILED');
process.exit(failures === 0 ? 0 : 1);
