// SB Cloud — ownership / multi-tenant access control.
//
// Model: every tenant-owned resource carries owner_id (the user id that
// created it). Admin (role=admin) may access everything. A non-admin user
// may only access rows they own. Rows created before this model existed
// have owner_id NULL and are admin-only (fail closed, never fail open).
// Cross-tenant access is answered 404 (not 403) so one tenant cannot even
// probe whether another tenant's zone / worker / bucket / database exists.
const { db } = require('./db');
const { fail } = require('./util');

function isAdmin(user) {
  return !!user && user.role === 'admin';
}

function canAccess(user, ownerId) {
  if (!user) return false;
  if (isAdmin(user)) return true;
  if (!ownerId) return false; // legacy row without owner: admin only
  return ownerId === user.id;
}

// Fetch a zone the caller is allowed to see. Returns the zone, or sends
// 404 (same response as "zone does not exist") and returns null.
function getZoneOwned(res, id, user) {
  const z = db.prepare('SELECT * FROM zones WHERE id=? OR domain=?').get(id, id);
  if (!z || !canAccess(user, z.owner_id)) {
    fail(res, 404, 'zone_not_found', 'Zone not found.');
    return null;
  }
  return z;
}

// Fetch any single row the caller is allowed to see (workers, buckets,
// KV namespaces, D1 databases, queues, pages, domains, spectrum proxies).
// Returns the row, or sends 404 (same response as "does not exist") and
// returns null when the row is missing or belongs to another tenant.

function getOwnedRow(res, row, user, notFoundCode, notFoundMessage) {
  if (!row || !canAccess(user, row.owner_id)) {
    fail(res, 404, notFoundCode, notFoundMessage);
    return null;
  }
  return row;
}

function requireOwner(user, row) {
  return !!row && canAccess(user, row.owner_id);
}

// List filter: admin sees all rows, other users only their own.
function ownerWhere(user) {
  if (isAdmin(user)) return { clause: '', params: [] };
  return { clause: 'WHERE owner_id=?', params: [user.id] };
}

// Admin-only guard for a route handler. Returns true when the caller is
// an admin; otherwise sends 403 and returns false.
function requireAdmin(res, user) {
  if (isAdmin(user)) return true;
  fail(res, 403, 'admin_only', 'This operation requires an admin account.');
  return false;
}

module.exports = { isAdmin, canAccess, getZoneOwned, getOwnedRow, requireOwner, ownerWhere, requireAdmin };
