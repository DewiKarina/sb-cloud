// SB Cloud — SQLite data layer (node:sqlite, no external dependency).
const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

const DATA_DIR = path.join(__dirname, '..', '..', 'data'); // backend/data
fs.mkdirSync(DATA_DIR, { recursive: true });
const DB_PATH = process.env.DB_PATH || path.join(DATA_DIR, 'sbcloud.db');

const db = new DatabaseSync(DB_PATH);
db.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;');

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
  password_salt TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user',
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS plans (
  id TEXT PRIMARY KEY, name TEXT NOT NULL,
  dns_records INTEGER NOT NULL, waf_rules INTEGER NOT NULL, workers INTEGER NOT NULL,
  kv_namespaces INTEGER NOT NULL, d1_databases INTEGER NOT NULL, buckets INTEGER NOT NULL,
  queues INTEGER NOT NULL, pages INTEGER NOT NULL, pools INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS zones (
  id TEXT PRIMARY KEY, domain TEXT UNIQUE NOT NULL, origin_host TEXT NOT NULL,
  origin_port INTEGER NOT NULL DEFAULT 80, origin_protocol TEXT NOT NULL DEFAULT 'http',
  ssl_mode TEXT NOT NULL DEFAULT 'Full', status TEXT NOT NULL DEFAULT 'Pending',
  plan_id TEXT NOT NULL DEFAULT 'free', bot_fight INTEGER NOT NULL DEFAULT 0,
  under_attack INTEGER NOT NULL DEFAULT 0, owner_id TEXT,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS dns_records (
  id TEXT PRIMARY KEY, zone_id TEXT NOT NULL, type TEXT NOT NULL, name TEXT NOT NULL,
  content TEXT NOT NULL, ttl INTEGER NOT NULL DEFAULT 1, proxied INTEGER NOT NULL DEFAULT 0,
  priority INTEGER, created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS custom_rules (
  id TEXT PRIMARY KEY, zone_id TEXT NOT NULL, name TEXT NOT NULL,
  field TEXT NOT NULL, operator TEXT NOT NULL, value TEXT NOT NULL,
  action TEXT NOT NULL DEFAULT 'Block', enabled INTEGER NOT NULL DEFAULT 1,
  position INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS managed_rulesets (
  zone_id TEXT NOT NULL, ruleset TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
  PRIMARY KEY (zone_id, ruleset)
);
CREATE TABLE IF NOT EXISTS ratelimits (
  id TEXT PRIMARY KEY, zone_id TEXT NOT NULL, name TEXT NOT NULL,
  path_pattern TEXT NOT NULL DEFAULT '*', limit_count INTEGER NOT NULL DEFAULT 10,
  period_seconds INTEGER NOT NULL DEFAULT 60, action TEXT NOT NULL DEFAULT 'Block',
  enabled INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS ip_rules (
  id TEXT PRIMARY KEY, zone_id TEXT NOT NULL, value TEXT NOT NULL,
  action TEXT NOT NULL DEFAULT 'Block', note TEXT DEFAULT '', created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS cache_settings (
  zone_id TEXT PRIMARY KEY, edge_ttl INTEGER NOT NULL DEFAULT 7200,
  browser_ttl INTEGER NOT NULL DEFAULT 14400, cache_level TEXT NOT NULL DEFAULT 'standard'
);
CREATE TABLE IF NOT EXISTS cache_rules (
  id TEXT PRIMARY KEY, zone_id TEXT NOT NULL, name TEXT NOT NULL, pattern TEXT NOT NULL,
  action TEXT NOT NULL DEFAULT 'cache', ttl_seconds INTEGER, enabled INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS redirect_rules (
  id TEXT PRIMARY KEY, zone_id TEXT NOT NULL, name TEXT NOT NULL, pattern TEXT NOT NULL,
  target TEXT NOT NULL, status INTEGER NOT NULL DEFAULT 301, enabled INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS transform_rules (
  id TEXT PRIMARY KEY, zone_id TEXT NOT NULL, name TEXT NOT NULL, phase TEXT NOT NULL DEFAULT 'request',
  header_name TEXT NOT NULL, header_value TEXT, operation TEXT NOT NULL DEFAULT 'set',
  enabled INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS config_rules (
  id TEXT PRIMARY KEY, zone_id TEXT NOT NULL, name TEXT NOT NULL, pattern TEXT NOT NULL,
  ssl_mode TEXT, cache_level TEXT, enabled INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS request_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, zone_id TEXT, host TEXT,
  path TEXT, method TEXT, status INTEGER, bytes INTEGER, cache_status TEXT,
  ip_hash TEXT, user_agent TEXT, rule_action TEXT, latency_ms INTEGER, country TEXT
);
CREATE TABLE IF NOT EXISTS workers (
  id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, script TEXT NOT NULL,
  routes TEXT NOT NULL DEFAULT '[]', bindings TEXT NOT NULL DEFAULT '{}',
  cpu_ms INTEGER NOT NULL DEFAULT 50, cron TEXT, enabled INTEGER NOT NULL DEFAULT 1,
  version INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS worker_versions (
  id INTEGER PRIMARY KEY AUTOINCREMENT, worker_id TEXT NOT NULL, version INTEGER NOT NULL,
  script TEXT NOT NULL, created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS worker_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, worker_id TEXT NOT NULL, ts INTEGER NOT NULL,
  level TEXT NOT NULL, message TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS pages (
  id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS page_deployments (
  id TEXT PRIMARY KEY, page_id TEXT NOT NULL, created_at INTEGER NOT NULL,
  files TEXT NOT NULL DEFAULT '[]'
);
CREATE TABLE IF NOT EXISTS page_domains (
  id TEXT PRIMARY KEY, page_id TEXT NOT NULL, domain TEXT UNIQUE NOT NULL, created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS buckets (
  id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, is_public INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS objects (
  id TEXT PRIMARY KEY, bucket_id TEXT NOT NULL, key TEXT NOT NULL,
  content_type TEXT, size INTEGER NOT NULL DEFAULT 0, etag TEXT,
  created_at INTEGER NOT NULL, UNIQUE(bucket_id, key)
);
CREATE TABLE IF NOT EXISTS kv_namespaces (
  id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS kv (
  id TEXT PRIMARY KEY, namespace_id TEXT NOT NULL, key TEXT NOT NULL,
  value TEXT NOT NULL, expires_at INTEGER, created_at INTEGER NOT NULL,
  UNIQUE(namespace_id, key)
);
CREATE TABLE IF NOT EXISTS d1_databases (
  id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS queues (
  id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, consumer_worker_id TEXT,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS queue_messages (
  id TEXT PRIMARY KEY, queue_id TEXT NOT NULL, body TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'pending',
  next_attempt_at INTEGER NOT NULL, created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS dlq_messages (
  id TEXT PRIMARY KEY, queue_id TEXT NOT NULL, body TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0, reason TEXT, created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS pools (
  id TEXT PRIMARY KEY, zone_id TEXT NOT NULL, name TEXT NOT NULL,
  steering TEXT NOT NULL DEFAULT 'round_robin', enabled INTEGER NOT NULL DEFAULT 1,
  check_interval INTEGER NOT NULL DEFAULT 60, check_path TEXT NOT NULL DEFAULT '/',
 check_timeout INTEGER NOT NULL DEFAULT 5,
  expected_status INTEGER NOT NULL DEFAULT 200, created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS pool_origins (
  id TEXT PRIMARY KEY, pool_id TEXT NOT NULL, host TEXT NOT NULL, port INTEGER NOT NULL DEFAULT 80,
  protocol TEXT NOT NULL DEFAULT 'http', weight INTEGER NOT NULL DEFAULT 1,
  healthy INTEGER NOT NULL DEFAULT 1, last_check INTEGER, last_status INTEGER,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS access_apps (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, hostname TEXT NOT NULL, path_prefix TEXT NOT NULL DEFAULT '/',
 created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS access_policies (
  id TEXT PRIMARY KEY, app_id TEXT NOT NULL, email TEXT NOT NULL, created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS email_routes (
  id TEXT PRIMARY KEY, zone_id TEXT NOT NULL, address TEXT NOT NULL,
  destination TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY, value TEXT NOT NULL
);
-- Multi-region edge nodes (honest label: multi-region, 3 locations — not a global anycast network)
CREATE TABLE IF NOT EXISTS edges (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, region TEXT NOT NULL,
  url TEXT NOT NULL, latency_ms INTEGER, status TEXT NOT NULL DEFAULT 'unknown',
  last_probe INTEGER, created_at INTEGER NOT NULL
);
-- IP reputation list (local copy of public blocklists, refreshable)
CREATE TABLE IF NOT EXISTS ip_reputation (
  ip TEXT PRIMARY KEY, source TEXT NOT NULL DEFAULT 'local', updated_at INTEGER NOT NULL
);
-- Temporary auto-bans (rate-limit repeat offenders / DDoS bursts), per zone
CREATE TABLE IF NOT EXISTS ip_bans (
  id TEXT PRIMARY KEY, zone_id TEXT NOT NULL, ip TEXT NOT NULL,
  reason TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS rate_limit_hits (
  id INTEGER PRIMARY KEY AUTOINCREMENT, zone_id TEXT NOT NULL, ip TEXT NOT NULL, ts INTEGER NOT NULL
);
-- Smart Routing: latency history per origin (max 100 rows per origin, pruned on insert)
CREATE TABLE IF NOT EXISTS route_latency (
  id INTEGER PRIMARY KEY AUTOINCREMENT, origin_key TEXT NOT NULL,
  latency_ms INTEGER, status INTEGER, healthy INTEGER NOT NULL DEFAULT 1, ts INTEGER NOT NULL
);
-- Domain management (SB Cloud is not a registrar; registration forwards to a configured registrar API)
CREATE TABLE IF NOT EXISTS domains (
  id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL,
  registrar_lock INTEGER NOT NULL DEFAULT 0, auto_renew INTEGER NOT NULL DEFAULT 0,
  renew_reminder_days INTEGER NOT NULL DEFAULT 30, expires_at INTEGER,
  created_at INTEGER NOT NULL
);
-- Waiting Room config + FIFO queue (one row per queued visitor token)
CREATE TABLE IF NOT EXISTS waiting_room_config (
  zone_id TEXT PRIMARY KEY, enabled INTEGER NOT NULL DEFAULT 0,
  max_concurrent INTEGER NOT NULL DEFAULT 100, queue_timeout_sec INTEGER NOT NULL DEFAULT 300,
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS waiting_queue (
  id TEXT PRIMARY KEY, zone_id TEXT NOT NULL, token TEXT NOT NULL,
  ip_hash TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL
);
-- Spectrum TCP proxies (plain TCP forwarding, not Magic Transit)
CREATE TABLE IF NOT EXISTS spectrum (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, listen_port INTEGER NOT NULL,
  target_host TEXT NOT NULL, target_port INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'stopped', bytes_in INTEGER NOT NULL DEFAULT 0,
  bytes_out INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL
);
-- Zone certificates (ACME / upload / self-signed)
CREATE TABLE IF NOT EXISTS zone_certs (
  zone_id TEXT PRIMARY KEY, issuer TEXT, expiry INTEGER, auto_renew INTEGER NOT NULL DEFAULT 1,
  source TEXT NOT NULL DEFAULT 'upload', created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
);
-- Durable Objects registry: which user owns each (class, id) actor.
-- The actor state itself lives in data/do/, the registry enforces that
-- only the owner (or an admin) can read/write that actor.
CREATE TABLE IF NOT EXISTS do_objects (
  class TEXT NOT NULL, id TEXT NOT NULL, owner_id TEXT NOT NULL,
  created_at INTEGER NOT NULL, PRIMARY KEY (class, id)
);
-- ACME HTTP-01 challenges pending validation (token -> key authorization, served at /.well-known/acme-challenge/:token)
CREATE TABLE IF NOT EXISTS acme_challenges (
  token TEXT PRIMARY KEY, key_auth TEXT NOT NULL, zone_id TEXT NOT NULL,
  domain TEXT NOT NULL, expires_at INTEGER NOT NULL, created_at INTEGER NOT NULL
);
-- Login brute-force protection: failures per email / per IP (locked_until = epoch ms, 0 = not locked)
CREATE TABLE IF NOT EXISTS login_failures (
  key TEXT PRIMARY KEY, failures INTEGER NOT NULL DEFAULT 0,
  first_ts INTEGER NOT NULL, locked_until INTEGER NOT NULL DEFAULT 0
);
-- Email forwarding log (inbound SMTP -> destination via configured relay)
CREATE TABLE IF NOT EXISTS email_forwards (
  id TEXT PRIMARY KEY, zone_id TEXT, from_addr TEXT NOT NULL, to_addr TEXT NOT NULL,
  destination TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'forwarded',
  error TEXT, ts INTEGER NOT NULL
);
-- Tunnel origins (PaaS): one row per tunnel id. Only the SHA-256 hash of
-- the agent token is stored — the token itself is returned exactly once by
-- POST /api/tunnels (or rotate) and never stored or logged. The live
-- connection itself is NOT in the DB; it lives in the in-memory registry
-- in routes/tunnels.js (one process, one replica by design).
CREATE TABLE IF NOT EXISTS tunnels (
  id TEXT PRIMARY KEY, token_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
);
`);

// Migrations for existing databases: bot_score + edge_id on request_logs.
for (const col of ['bot_score INTEGER', 'edge_id TEXT']) {
  try { db.exec(`ALTER TABLE request_logs ADD COLUMN ${col}`); } catch {}
}
// Migrations for existing databases: last_error + last_issued on zone_certs.
for (const col of ['last_error TEXT', 'last_issued INTEGER']) {
  try { db.exec(`ALTER TABLE zone_certs ADD COLUMN ${col}`); } catch {}
}
// Migrations for existing databases: owner_id on every tenant-owned
// resource (multi-tenant isolation). Rows created before this migration
// have owner_id NULL and are admin-only (fail closed, never fail open).
for (const table of ['workers', 'buckets', 'kv_namespaces', 'd1_databases', 'queues', 'pages', 'domains', 'spectrum', 'access_apps']) {
  try { db.exec(`ALTER TABLE ${table} ADD COLUMN owner_id TEXT`); } catch {}
}

function seedPlans() {
  const ins = db.prepare(`INSERT OR IGNORE INTO plans
    (id,name,dns_records,waf_rules,workers,kv_namespaces,d1_databases,buckets,queues,pages,pools)
    VALUES (?,?,?,?,?,?,?,?,?,?,?)`);
  ins.run('free', 'Free', 100, 5, 1, 3, 2, 3, 2, 3, 1);
  ins.run('pro', 'Pro', 1000, 20, 10, 20, 10, 20, 10, 20, 5);
  ins.run('business', 'Business', 10000, 100, 100, 100, 50, 100, 50, 100, 20);
}
seedPlans();

function uid() {
  return require('node:crypto').randomBytes(12).toString('hex');
}
function now() { return Date.now(); }

module.exports = { db, uid, now, DATA_DIR, DB_PATH };
