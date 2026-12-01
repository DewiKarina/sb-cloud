// SB Cloud — D1 SQL console guard.
//
// The D1 console lets an authenticated user run SQL against THEIR OWN D1
// database file, but it must never be a wrecking ball:
//  - exactly ONE statement per /query call (multi-statement strings are
//    rejected; /import splits and checks every statement individually);
//  - destructive / schema-wrecking statements are blocked: DROP TABLE,
//    DROP DATABASE, TRUNCATE, ALTER TABLE, PRAGMA, ATTACH, DETACH, VACUUM,
//    REINDEX, and any reference to the SQLite system tables
//    (sqlite_master / sqlite_sequence);
//  - DELETE without a WHERE clause is blocked (a bare `DELETE FROM t`
//    wipes the table; use `DELETE FROM t WHERE ...`);
//  - SELECT results are capped at 1000 rows (enforced by the caller).
// The guard is deliberately syntactic, not a full SQL parser: strings and
// comments are blanked before matching so `SELECT '-- DROP TABLE x'` or
// a `-- DROP` comment cannot trip (or bypass) it. `DELETE ... WHERE 1=1`
// is still possible — it has a WHERE clause, so it is the caller's
// responsibility, same as any SQL console. There is no execution timeout
// in node:sqlite (synchronous engine); runaway queries are bounded by the
// single-statement rule and the row cap, and a stuck query blocks only the
// Node event loop of this single-node process — documented as a residual
// risk in SPEC.md.
function blankStringsAndComments(sql) {
  let out = '';
  let i = 0;
  while (i < sql.length) {
    const c = sql[i];
    if (c === "'" || c === '"' || c === '`') {
      const q = c;
      out += ' ';
      i++;
      while (i < sql.length) {
        if (sql[i] === q) {
          if (sql[i + 1] === q) { i += 2; continue; } // escaped quote ''
          i++;
          break;
        }
        i++;
      }
      continue;
    }
    if (c === '-' && sql[i + 1] === '-') {
      while (i < sql.length && sql[i] !== '\n') { out += ' '; i++; }
      continue;
    }
    if (c === '/' && sql[i + 1] === '*') {
      out += '  ';
      i += 2;
      while (i < sql.length && !(sql[i] === '*' && sql[i + 1] === '/')) { out += ' '; i++; }
      if (i < sql.length) { out += '  '; i += 2; }
      continue;
    }
    out += c;
    i++;
  }
  return out;
}

function splitStatements(sql) {
  const blanked = blankStringsAndComments(sql);
  const parts = [];
  let cur = '';
  for (let i = 0; i < sql.length; i++) {
    if (blanked[i] === ';') {
      parts.push(cur);
      cur = '';
    } else {
      cur += sql[i];
    }
  }
  if (cur.trim()) parts.push(cur);
  return parts.filter((p) => p.trim().length > 0);
}

const BLOCKED_PATTERNS = [
  [/\bDROP\s+TABLE\b/i, 'DROP TABLE'],
  [/\bDROP\s+DATABASE\b/i, 'DROP DATABASE'],
  [/\bTRUNCATE\b/i, 'TRUNCATE'],
  [/\bALTER\s+TABLE\b/i, 'ALTER TABLE'],
  [/\bPRAGMA\b/i, 'PRAGMA'],
  [/\bATTACH\b/i, 'ATTACH'],
  [/\bDETACH\b/i, 'DETACH'],
  [/\bVACUUM\b/i, 'VACUUM'],
  [/\bREINDEX\b/i, 'REINDEX'],
  [/\bsqlite_master\b/i, 'sqlite_master (system table)'],
  [/\bsqlite_sequence\b/i, 'sqlite_sequence (system table)'],
];

// Check ONE statement. Returns null when allowed, or a reason string.
function checkStatement(stmt) {
  const blanked = blankStringsAndComments(stmt);
  for (const [re, label] of BLOCKED_PATTERNS) {
    if (re.test(blanked)) return 'blocked statement: ' + label;
  }
  const del = blanked.match(/\bDELETE\s+FROM\b/i);
  if (del) {
    const rest = blanked.slice(del.index + del[0].length);
    if (!/\bWHERE\b/i.test(rest)) return 'blocked statement: DELETE without WHERE';
  }
  return null;
}

// Check a whole SQL string for the /query endpoint (single statement only).
function checkSql(sql) {
  if (!sql || typeof sql !== 'string') return 'sql is required.';
  if (sql.length > 100000) return 'sql is too long (max 100000 characters).';
  const stmts = splitStatements(sql);
  if (!stmts.length) return 'sql is required.';
  if (stmts.length > 1) return 'only one SQL statement per request is allowed (got ' + stmts.length + ').';
  return checkStatement(stmts[0]);
}

// Check a multi-statement SQL string for /import (each statement checked).
function checkSqlMulti(sql) {
  if (!sql || typeof sql !== 'string') return 'sql is required.';
  if (sql.length > 500000) return 'sql is too long (max 500000 characters).';
  const stmts = splitStatements(sql);
  if (!stmts.length) return 'sql is required.';
  for (const s of stmts) {
    const reason = checkStatement(s);
    if (reason) return reason;
  }
  return null;
}

module.exports = { checkSql, checkSqlMulti, checkStatement, splitStatements, blankStringsAndComments };
