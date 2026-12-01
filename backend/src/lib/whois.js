// SB Cloud — domain availability via RDAP first, WHOIS (TCP port 43)
// second, public DNS last. Every answer says which source decided it;
// when nothing answers, available is null with an honest reason —
// never a guess presented as a fact.
const net = require('node:net');

const FETCH_TIMEOUT_MS = 8000;
const WHOIS_TIMEOUT_MS = 8000;

async function fetchJson(url) {
  const r = await fetch(url, {
    signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    // rdap.org rejects requests without a browser-like User-Agent (403).
    headers: { Accept: 'application/rdap+json, application/json', 'User-Agent': 'SB-Cloud/0.1 (RDAP client)' },
  });
  return { status: r.status, json: r.status === 200 ? await r.json().catch(() => null) : null, text: r.status !== 200 ? await r.text().catch(() => '') : '' };
}

function rdapOutcome(name, data) {
  const statuses = Array.isArray(data.status) ? data.status : [];
  const events = Array.isArray(data.events) ? data.events : [];
  const expiryEv = events.find((e) => e.eventAction === 'expiration');
  const regEv = events.find((e) => e.eventAction === 'registration');
  let registrar = null;
  const entities = Array.isArray(data.entities) ? data.entities : [];
  for (const ent of entities) {
    if (Array.isArray(ent.roles) && ent.roles.includes('registrar')) {
      const v = (ent.vcardArray && ent.vcardArray[1] || []).find((p) => p[0] === 'fn');
      if (v) registrar = v[3];
      break;
    }
  }
  return {
    available: false,
    source: 'rdap',
    reason: 'RDAP reports this domain as registered' + (statuses.length ? ' (status: ' + statuses.join(', ') + ')' : '') + '.',
    registrar,
    expiry: expiryEv && expiryEv.eventDate ? Date.parse(expiryEv.eventDate) || null : null,
    registered_at: regEv && regEv.eventDate ? Date.parse(regEv.eventDate) || null : null,
    statuses,
  };
}

async function checkRdap(name) {
  // rdap.org redirects to the authoritative RDAP server for the TLD.
  try {
    const { status, json } = await fetchJson('https://rdap.org/domain/' + encodeURIComponent(name));
    if (status === 404) {
      return { available: true, source: 'rdap', reason: 'RDAP (rdap.org) returns 404 — no registration record for this domain.' };
    }
    if (status === 200 && json) return rdapOutcome(name, json);
    if (status === 429) throw new Error('RDAP rate-limited (HTTP 429)');
    throw new Error('RDAP returned HTTP ' + status);
  } catch (e) {
    // Fallback for .com/.net: Verisign's own RDAP (path is per-TLD:
    // /com/v1/ for .com, /net/v1/ for .net).
    const tld = name.split('.').pop();
    if (tld === 'com' || tld === 'net') {
      const { status, json } = await fetchJson('https://rdap.verisign.com/' + tld + '/v1/domain/' + encodeURIComponent(name));
      if (status === 404) {
        return { available: true, source: 'rdap', reason: 'RDAP (rdap.verisign.com) returns 404 — no registration record for this domain.' };
      }
      if (status === 200 && json) return rdapOutcome(name, json);
    }
    throw e;
  }
}

function whoisQuery(server, query, timeoutMs = WHOIS_TIMEOUT_MS) {
  return new Promise((resolve, reject) => {
    const socket = net.connect(43, server);
    let buf = '';
    let done = false;
    const finish = (err, out) => {
      if (done) return; done = true;
      try { socket.destroy(); } catch {}
      if (err) reject(err); else resolve(out);
    };
    socket.setTimeout(timeoutMs, () => finish(new Error('WHOIS timeout talking to ' + server)));
    socket.on('error', (e) => finish(new Error('WHOIS error (' + server + '): ' + e.message)));
    socket.on('connect', () => socket.write(query + '\r\n'));
    socket.on('data', (d) => { buf += d.toString('utf8'); });
    socket.on('end', () => finish(null, buf));
    socket.on('close', () => finish(null, buf));
  });
}

function parseWhois(text) {
  const lower = text.toLowerCase();
  if (/no match for|not found|no data found|no entries found|is available|domain not found|no information available|status:\s*free/.test(lower)) {
    return { available: true, reason: 'WHOIS reports no match for this domain.' };
  }
  if (/creation date|created:|registrar:|registered on|expiry date|registry expiry date/.test(lower)) {
    const reg = text.match(/Registrar:\s*(.+)/i);
    const exp = text.match(/Registry Expiry Date:\s*(.+)/i) || text.match(/Expiry Date:\s*(.+)/i);
    return {
      available: false,
      reason: 'WHOIS reports this domain as registered.',
      registrar: reg ? reg[1].trim() : null,
      expiry: exp ? Date.parse(exp[1].trim()) || null : null,
    };
  }
  return { available: null, reason: 'WHOIS answered but the reply could not be interpreted.' };
}

async function checkWhois(name) {
  const tld = name.split('.').pop();
  // Ask IANA who the registrar WHOIS server is for this TLD, then ask it.
  const iana = await whoisQuery('whois.iana.org', tld);
  const referral = iana.match(/whois:\s*(\S+)/i);
  if (!referral) throw new Error('IANA WHOIS gave no referral server for .' + tld);
  const server = referral[1].trim();
  const raw = await whoisQuery(server, name);
  const parsed = parseWhois(raw);
  return { ...parsed, source: 'whois', whois_server: server };
}

async function checkDns(name) {
  const r = await fetch('https://dns.google/resolve?name=' + encodeURIComponent(name) + '&type=A', { signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) });
  const data = await r.json();
  const nxdomain = data.Status === 3 && !(data.Answer || []).length;
  return {
    available: nxdomain ? true : false,
    source: 'dns',
    reason: nxdomain
      ? 'Public DNS (dns.google) returns NXDOMAIN for this domain and WHOIS/RDAP did not answer — likely available, but confirm with a registrar before treating this as certain.'
      : 'Public DNS (dns.google) resolves this domain, so it is in use.',
    dns_status: data.Status,
    dns_answer: data.Answer || [],
  };
}

// Full chain: RDAP -> WHOIS -> DNS. Returns
// { name, available: true|false|null, source: 'rdap'|'whois'|'dns'|'none',
//   reason, registrar?, expiry?, dns_status?, dns_answer?, whois_server? }
async function checkDomain(name) {
  const clean = String(name || '').toLowerCase().trim();
  try {
    return { name: clean, ...(await checkRdap(clean)) };
  } catch (e) {
    const rdapError = e.message;
    try {
      return { name: clean, ...(await checkWhois(clean)), rdap_error: rdapError };
    } catch (e2) {
      const whoisError = e2.message;
      try {
        return { name: clean, ...(await checkDns(clean)), rdap_error: rdapError, whois_error: whoisError };
      } catch (e3) {
        return {
          name: clean, available: null, source: 'none',
          reason: 'Could not check this domain: RDAP failed (' + rdapError + '), WHOIS failed (' + whoisError + '), public DNS unreachable (' + e3.message + '). Try again later.',
          rdap_error: rdapError, whois_error: whoisError, dns_error: e3.message,
        };
      }
    }
  }
}

module.exports = { checkDomain, checkRdap, checkWhois, checkDns };
