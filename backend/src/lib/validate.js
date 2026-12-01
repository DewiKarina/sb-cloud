// SB Cloud — shared input validation helpers (types, lengths, patterns).
// Every public endpoint validates its inputs; these helpers keep the rules
// in one place so a missed check in one route is easy to spot.
function isEmail(s) {
  // One-char TLDs are allowed: the repo's own tests use a@b.c, and this
  // check exists to stop header injection / garbage, not to enforce the
  // public suffix list.
  return typeof s === 'string' && s.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s);
}

function isStr(v, { min = 0, max = 1000, pattern = null } = {}) {
  if (typeof v !== 'string') return false;
  if (v.length < min || v.length > max) return false;
  if (pattern && !pattern.test(v)) return false;
  return true;
}

function isInt(v, { min = null, max = null } = {}) {
  const n = typeof v === 'number' ? v : parseInt(v, 10);
  if (!Number.isInteger(n)) return false;
  if (min !== null && n < min) return false;
  if (max !== null && n > max) return false;
  return true;
}

function toInt(v, fallback) {
  const n = parseInt(v, 10);
  return Number.isInteger(n) ? n : fallback;
}

// Reject CR/LF (header-injection characters) in single-line header values.
function isSingleLine(s) {
  return typeof s === 'string' && !/[\r\n]/.test(s);
}

module.exports = { isEmail, isStr, isInt, toInt, isSingleLine };
