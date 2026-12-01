// SB Cloud — authoritative DNS: packet parse/encode + DB lookup.
// Answers A/AAAA/CNAME/MX/TXT/SRV/CAA from dns_records. CNAME at apex is
// rejected at the API layer (documented choice); flattening is not applied.
const { db } = require('./db');
const net = require('node:net');

const TYPE_MAP = { A: 1, AAAA: 28, CNAME: 5, MX: 15, TXT: 16, SRV: 33, CAA: 257 };
const TYPE_REV = Object.fromEntries(Object.entries(TYPE_MAP).map(([k, v]) => [v, k]));

function parseName(buf, offset) {
  const labels = [];
  let jumped = false;
  let next = offset;
  let guard = 0;
  while (guard++ < 128) {
    const len = buf[offset];
    if (len === undefined) break;
    if (len === 0) { if (!jumped) next = offset + 1; break; }
    if ((len & 0xc0) === 0xc0) {
      const ptr = ((len & 0x3f) << 8) | buf[offset + 1];
      if (!jumped) next = offset + 2;
      jumped = true;
      offset = ptr;
      continue;
    }
    labels.push(buf.slice(offset + 1, offset + 1 + len).toString('utf8'));
    offset += 1 + len;
    if (!jumped) next = offset;
  }
  return { name: labels.join('.'), next };
}

function encodeName(name) {
  const parts = [];
  for (const label of String(name).split('.')) {
    if (!label) continue;
    const b = Buffer.from(label, 'utf8');
    parts.push(Buffer.from([b.length]), b);
  }
  parts.push(Buffer.from([0]));
  return Buffer.concat(parts);
}

function parseQuery(buf) {
  if (buf.length < 12) return null;
  const id = buf.readUInt16BE(0);
  const qdcount = buf.readUInt16BE(4);
  if (qdcount < 1) return null;
  const { name, next } = parseName(buf, 12);
  if (next + 4 > buf.length) return null;
  const qtype = buf.readUInt16BE(next);
  const qclass = buf.readUInt16BE(next + 2);
  return { id, name: name.toLowerCase(), qtype, qclass, questionEnd: next + 4 };
}

function encodeRdata(type, content, ttl) {
  switch (type) {
    case 'A': {
      const parts = content.split('.').map((x) => parseInt(x, 10));
      return { rdata: Buffer.from(parts), ttl };
    }
    case 'AAAA': {
      const buf = Buffer.alloc(16);
      // Expand IPv6 via net parsing: use a simple expansion.
      const expanded = expandIPv6(content);
      if (!expanded) return null;
      expanded.forEach((g, i) => buf.writeUInt16BE(g, i * 2));
      return { rdata: buf, ttl };
    }
    case 'CNAME': return { rdata: encodeName(content), ttl };
    case 'MX': {
      const [pref, exch] = content.trim().split(/\s+/);
      const b = Buffer.alloc(2); b.writeUInt16BE(parseInt(pref, 10) || 10, 0);
      return { rdata: Buffer.concat([b, encodeName(exch || content)]), ttl };
    }
    case 'TXT': {
      const txt = content.replace(/^"|"$/g, '');
      const b = Buffer.from(txt, 'utf8');
      return { rdata: Buffer.concat([Buffer.from([Math.min(b.length, 255)]), b.slice(0, 255)]), ttl };
    }
    case 'SRV': {
      const [pri, weight, port, target] = content.trim().split(/\s+/);
      const b = Buffer.alloc(6);
      b.writeUInt16BE(parseInt(pri, 10) || 0, 0);
      b.writeUInt16BE(parseInt(weight, 10) || 0, 2);
      b.writeUInt16BE(parseInt(port, 10) || 0, 4);
      return { rdata: Buffer.concat([b, encodeName(target || '.')]), ttl };
    }
    case 'CAA': {
      // content: '0 issue "letsencrypt.org"'
      const m = content.trim().match(/^(\d+)\s+(\S+)\s+"?([^"]*)"?$/);
      if (!m) return null;
      const flags = Buffer.from([parseInt(m[1], 10)]);
      const tag = Buffer.from(m[2], 'utf8');
      const val = Buffer.from(m[3], 'utf8');
      return { rdata: Buffer.concat([flags, Buffer.from([tag.length]), tag, val]), ttl };
    }
    default: return null;
  }
}

function expandIPv6(addr) {
  // Returns 8 groups of 16-bit numbers, or null.
  try {
    if (net.isIP(addr) !== 6) return null;
    const [head, tail] = addr.split('::');
    const h = head ? head.split(':').filter(Boolean) : [];
    const t = tail !== undefined ? tail.split(':').filter(Boolean) : [];
    const missing = 8 - h.length - t.length;
    if (missing < 0) return null;
    const groups = [...h, ...Array(missing).fill('0'), ...t];
    return groups.map((g) => parseInt(g, 16));
  } catch { return null; }
}

function lookupRecords(qname, qtypeName) {
  // Find the zone whose domain is a suffix of qname (longest match).
  const zones = db.prepare('SELECT * FROM zones').all();
  let zone = null;
  for (const z of zones) {
    if (qname === z.domain || qname.endsWith('.' + z.domain)) {
      if (!zone || z.domain.length > zone.domain.length) zone = z;
    }
  }
  if (!zone) return { zone: null, answers: [] };
  const rel = qname === zone.domain ? '@' : qname.slice(0, -(zone.domain.length + 1));
  let rows = db.prepare('SELECT * FROM dns_records WHERE zone_id=? AND name=? AND type=?').all(zone.id, rel, qtypeName);
  for (const r of rows) r._owner = qname;
  // CNAME fallback: if no direct answer and a CNAME exists at this name, return it (except when asking for CNAME itself handled above).
  let cnameRow = null;
  if (!rows.length && qtypeName !== 'CNAME') {
    cnameRow = db.prepare('SELECT * FROM dns_records WHERE zone_id=? AND name=? AND type=?').get(zone.id, rel, 'CNAME');
    if (cnameRow) {
      cnameRow._owner = qname;
      const target = cnameRow.content.replace(/\.$/, '');
      // Resolve the CNAME target within our zones too.
      const targetRows = lookupRecords(target, qtypeName);
      return { zone, answers: [cnameRow, ...targetRows.answers] };
    }
  }
  return { zone, answers: rows };
}

function buildResponse(query, answers) {
  const header = Buffer.alloc(12);
  header.writeUInt16BE(query.id, 0);
  const rcode = answers.length ? 0 : 3; // NXDOMAIN when nothing found
  header.writeUInt16BE(0x8180 | rcode, 2); // QR=1, RD=1, RA=1
  header.writeUInt16BE(1, 4);
  header.writeUInt16BE(answers.length, 6);
  header.writeUInt16BE(0, 8);
  header.writeUInt16BE(0, 10);
  const question = Buffer.concat([encodeName(query.name), Buffer.alloc(4)]);
  question.writeUInt16BE(query.qtype, encodeName(query.name).length);
  question.writeUInt16BE(1, encodeName(query.name).length + 2);
  const rrParts = [header, question];
  for (const row of answers) {
    const typeName = row.type;
    const typeNum = TYPE_MAP[typeName];
    if (!typeNum) continue;
    const ttl = row.ttl === 1 ? 300 : row.ttl; // TTL 1 = Auto -> 300s
    const enc = encodeRdata(typeName, row.content, ttl);
    if (!enc) continue;
    const rr = Buffer.alloc(10);
    rr.writeUInt16BE(typeNum, 0);
    rr.writeUInt16BE(1, 2);
    rr.writeUInt32BE(enc.ttl, 4);
    rr.writeUInt16BE(enc.rdata.length, 8);
    // Owner name: the queried name for direct answers, the CNAME target
    // for answers reached by following a CNAME (row._owner).
    rrParts.push(Buffer.concat([encodeName(row._owner || query.name), rr, enc.rdata]));
  }
  return Buffer.concat(rrParts);
}

function handleDnsQuery(buf) {
  const q = parseQuery(buf);
  if (!q) return null;
  const qtypeName = TYPE_REV[q.qtype];
  if (!qtypeName) {
    // Unsupported type: NOERROR, no answers.
    const header = Buffer.alloc(12);
    header.writeUInt16BE(q.id, 0);
    header.writeUInt16BE(0x8180, 2);
    header.writeUInt16BE(1, 4);
    return Buffer.concat([header, buf.slice(12, q.questionEnd)]);
  }
  const { answers } = lookupRecords(q.name, qtypeName);
  return buildResponse(q, answers);
}

module.exports = { handleDnsQuery, lookupRecords, TYPE_MAP };
