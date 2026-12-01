// SB Cloud — Turnstile-like proof-of-work challenge (no external service).
// The browser finds a nonce so that sha256(challenge + nonce) starts with
// N zeroes (difficulty N, default 4). The server verifies the hash with
// node:crypto and issues a short-lived clearance cookie on success.
const crypto = require('node:crypto');

const challenges = new Map(); // challenge -> { difficulty, createdAt, used }
const CHALLENGE_TTL_MS = 10 * 60 * 1000;

function newChallenge(difficulty = 4) {
  const d = Math.max(1, Math.min(6, parseInt(difficulty, 10) || 4));
  const challenge = crypto.randomBytes(16).toString('hex');
  challenges.set(challenge, { difficulty: d, createdAt: Date.now(), used: false });
  return { challenge, difficulty: d };
}
function powHash(challenge, nonce) {
  return crypto.createHash('sha256').update(String(challenge) + String(nonce)).digest('hex');
}
function verifyPow(challenge, nonce, difficulty) {
  const rec = challenges.get(challenge);
  if (!rec) return { valid: false, error: 'unknown_or_expired_challenge' };
  if (rec.used) return { valid: false, error: 'challenge_already_used' };
  if (Date.now() - rec.createdAt > CHALLENGE_TTL_MS) {
    challenges.delete(challenge);
    return { valid: false, error: 'challenge_expired' };
  }
  const d = parseInt(difficulty, 10) || rec.difficulty;
  if (d !== rec.difficulty) return { valid: false, error: 'difficulty_mismatch' };
  const hash = powHash(challenge, nonce);
  if (!hash.startsWith('0'.repeat(d))) return { valid: false, error: 'invalid_nonce', hash };
  rec.used = true;
  return { valid: true, hash };
}
function parseToken(token) {
  // token format from the widget: <challenge>.<nonce>.<difficulty>
  const parts = String(token || '').split('.');
  if (parts.length !== 3) return null;
  return { challenge: parts[0], nonce: parts[1], difficulty: parseInt(parts[2], 10) };
}
setInterval(() => {
  const now = Date.now();
  for (const [k, v] of challenges) if (now - v.createdAt > CHALLENGE_TTL_MS) challenges.delete(k);
}, 60 * 1000).unref();

function widgetScript() {
  return `(function(){
  // SB Cloud proof-of-work challenge widget (Turnstile-like, runs fully in the browser).
  // Usage: <script src="/api/challenge/widget.js"><\/script>
  //        <div class="sb-challenge" data-difficulty="4"><\/div>
  // On success it sets the sbcloud_clearance cookie and dispatches a
  // "sb-challenge-solved" event with { token } on the element.
  async function sha256hex(s){
    var buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
    return Array.from(new Uint8Array(buf)).map(function(b){ return b.toString(16).padStart(2,'0'); }).join('');
  }
  async function solve(challenge, difficulty){
    var prefix = '0'.repeat(difficulty), nonce = 0;
    while(true){
      var h = await sha256hex(challenge + nonce);
      if(h.indexOf(prefix) === 0) return nonce;
      nonce++;
      if(nonce % 500 === 0) await new Promise(function(r){ setTimeout(r, 0); });
    }
  }
  async function run(el){
    var d = parseInt(el.getAttribute('data-difficulty') || '4', 10) || 4;
    el.textContent = 'Checking your browser…';
    try{
      var c = await (await fetch('/api/challenge/new?d=' + d)).json();
      var ch = (c.data && c.data.challenge) || c.challenge;
      var diff = (c.data && c.data.difficulty) || d;
      var nonce = await solve(ch, diff);
      var v = await fetch('/api/challenge/verify', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ challenge: ch, nonce: nonce, difficulty: diff }) });
      var res = await v.json();
      if(res.ok && res.data && res.data.valid){
        el.textContent = 'Verified — you may continue.';
        el.dispatchEvent(new CustomEvent('sb-challenge-solved', { detail: { token: res.data.token }, bubbles: true }));
      } else { el.textContent = 'Verification failed — please reload and try again.'; }
    }catch(e){ el.textContent = 'Challenge could not be loaded — please reload and try again.'; }
  }
  function init(){ document.querySelectorAll('.sb-challenge').forEach(run); }
  if(document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init); else init();
  window.SBChallenge = { solve: solve };
})();`;
}

module.exports = { newChallenge, verifyPow, parseToken, powHash, widgetScript };
