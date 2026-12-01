// SB Cloud — Pages: zip/file deployments, _redirects + _headers, custom domains.
const fs = require('node:fs');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { db, uid, now, DATA_DIR } = require('../lib/db');
const { ok, fail, readJson, readBody, parseMultipart } = require('../lib/util');
const { getOwnedRow, ownerWhere, isAdmin } = require('../lib/ownership');

// Max total size of one Pages deployment (zip bomb guard).
const MAX_DEPLOY_BYTES = 50 * 1024 * 1024;

const PAGES_DIR = path.join(DATA_DIR, 'pages');
fs.mkdirSync(PAGES_DIR, { recursive: true });

function pageDir(name) { return path.join(PAGES_DIR, name); }
function deploymentDir(name, depId) { return path.join(PAGES_DIR, name, depId); }

function writeFiles(baseDir, files) {
  // files: [{ path, content }] — content string or base64.
  // Path traversal guard: the resolved destination must stay inside baseDir.
  const saved = [];
  let total = 0;
  for (const f of files) {
    const rel = String(f.path).replace(/^\/+/, '');
    if (!rel || rel.includes('..')) continue;
    const full = path.resolve(baseDir, rel);
    if (!full.startsWith(path.resolve(baseDir) + path.sep)) continue;
    const content = f.encoding === 'base64' ? Buffer.from(f.content, 'base64') : Buffer.from(String(f.content ?? ''));
    total += content.length;
    if (total > MAX_DEPLOY_BYTES) break; // deployment size cap (zip bomb guard)
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content);
    saved.push(rel);
  }
  return saved;
}

function parseRedirects(dir) {
  const out = [];
  try {
    const text = fs.readFileSync(path.join(dir, '_redirects'), 'utf8');
    for (const line of text.split('\n')) {
      const t = line.trim();
      if (!t || t.startsWith('#')) continue;
      const parts = t.split(/\s+/);
      if (parts.length >= 2) out.push({ from: parts[0], to: parts[1], status: parseInt(parts[2], 10) || 301 });
    }
  } catch {}
  return out;
}
function parseHeaders(dir) {
  const out = [];
  try {
    const text = fs.readFileSync(path.join(dir, '_headers'), 'utf8');
    let current = null;
    for (const line of text.split('\n')) {
      if (!line.trim()) { current = null; continue; }
      if (!line.startsWith(' ') && !line.startsWith('\t')) { current = { path: line.trim(), headers: {} }; out.push(current); continue; }
      if (current) {
        const idx = line.indexOf(':');
        if (idx > 0) current.headers[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
      }
    }
  } catch {}
  return out;
}

// Ownership-aware page lookup by id or name. Another tenant's page
// answers 404; legacy NULL-owner rows are admin-only (fail closed).
function getPageOwned(res, idOrName, user) {
  const p = db.prepare('SELECT * FROM pages WHERE id=? OR name=?').get(idOrName, idOrName);
  if (!p) { fail(res, 404, 'page_not_found', 'Page not found.'); return null; }
  if (!isAdmin(user) && p.owner_id !== user.id) { fail(res, 404, 'page_not_found', 'Page not found.'); return null; }
  return p;
}

module.exports = (router) => {
  router.add('GET', '/api/pages', async ({ res, user }) => {
    const { clause, params } = ownerWhere(user);
    const pages = db.prepare('SELECT * FROM pages ' + clause + ' ORDER BY created_at DESC').all(...params);
    for (const p of pages) {
      p.deployments = db.prepare('SELECT COUNT(*) c FROM page_deployments WHERE page_id=?').get(p.id).c;
      p.latest = db.prepare('SELECT id, created_at FROM page_deployments WHERE page_id=? ORDER BY created_at DESC LIMIT 1').get(p.id);
    }
    return ok(res, { pages });
  });
  router.add('POST', '/api/pages', async ({ req, res, user }) => {
    const ct = req.headers['content-type'] || '';
    let name, files = [];
    if (ct.includes('multipart/form-data')) {
      const buf = await readBody(req, 100 * 1024 * 1024);
      const parsed = parseMultipart(req, buf);
      name = parsed.fields.name;
      const zip = parsed.files.find((f) => f.filename.endsWith('.zip'));
      if (zip) {
        const tmpZip = path.join(DATA_DIR, 'upload-' + uid() + '.zip');
        fs.writeFileSync(tmpZip, zip.data);
        const tmpDir = path.join(DATA_DIR, 'unzip-' + uid());
        fs.mkdirSync(tmpDir, { recursive: true });
        // Zip Slip guard: list entries first and reject absolute paths
        // or ".." segments before extracting anything.
        let listing = '';
        try { listing = await new Promise((resolve, reject) => execFile('unzip', ['-Z1', tmpZip], (err, out) => (err ? reject(err) : resolve(out)))); }
        catch (e) { listing = ''; }
        const badEntry = String(listing).split('\n').map((s) => s.trim()).find((s) => s && (s.startsWith('/') || s.split('/').includes('..')));
        if (badEntry) {
          try { fs.unlinkSync(tmpZip); } catch {}
          try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch {}
          return fail(res, 400, 'invalid_zip', 'Zip entry escapes the archive directory: ' + badEntry);
        }
        let unzipErr = null;
        await new Promise((resolve, reject) => {
          execFile('unzip', ['-q', '-o', tmpZip, '-d', tmpDir], (err) => (err ? reject(err) : resolve()));
        }).catch((e) => { unzipErr = e; });
        try { fs.unlinkSync(tmpZip); } catch {}
        if (unzipErr) {
          try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch {}
          return fail(res, 400, 'invalid_zip', 'File ZIP tidak bisa dibuka (' + String(unzipErr.message || unzipErr).split('\n')[0] + '). Upload file .zip yang valid.');
        }
        // Symlinks inside the zip are skipped (a symlink to /etc/passwd
        // must not be read and published as site content), total size capped.
        let extractedBytes = 0;
        const walk = (dir, base = '') => {
          for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
            const full = path.join(dir, entry.name);
            const rel = base ? base + '/' + entry.name : entry.name;
            if (entry.isDirectory()) walk(full, rel);
            else if (entry.isSymbolicLink()) continue;
            else {
              const data = fs.readFileSync(full);
              extractedBytes += data.length;
              if (extractedBytes > MAX_DEPLOY_BYTES) break;
              files.push({ path: rel, content: data.toString('base64'), encoding: 'base64' });
            }
          }
        };
        walk(tmpDir);
        fs.rmSync(tmpDir, { recursive: true, force: true });
      } else {
        for (const f of parsed.files) files.push({ path: f.filename, content: f.data.toString('base64'), encoding: 'base64' });
      }
    } else {
      let body; try { body = await readJson(req); } catch (e) { return fail(res, 400, 'invalid_json', e.message); }
      name = body.name;
      files = body.files || [];
    }
    if (!name || !/^[a-z0-9-]+$/i.test(name)) return fail(res, 400, 'invalid_name', 'Page name must be alphanumeric/dashes.');
    if (!files.length) return fail(res, 400, 'no_files', 'At least one file is required (zip upload or files list).');
    let page = db.prepare('SELECT * FROM pages WHERE name=?').get(name);
    if (page && !isAdmin(user) && page.owner_id !== user.id) return fail(res, 404, 'page_not_found', 'Page not found.');
    if (!page) {
      const id = uid();
      db.prepare('INSERT INTO pages (id,name,owner_id,created_at) VALUES (?,?,?,?)').run(id, name, user.id, now());
      page = db.prepare('SELECT * FROM pages WHERE id=?').get(id);
    }
    const depId = uid();
    const dir = deploymentDir(name, depId);
    fs.mkdirSync(dir, { recursive: true });
    const saved = writeFiles(dir, files);
    db.prepare('INSERT INTO page_deployments (id,page_id,created_at,files) VALUES (?,?,?,?)')
      .run(depId, page.id, now(), JSON.stringify(saved));
    return ok(res, { page: { id: page.id, name: page.name }, deployment: { id: depId, files: saved, preview_url: '/sites/' + name + '/' } }, 201);
  });
  router.add('GET', '/api/pages/:name/deployments', async ({ res, params, user }) => {
    const page = getPageOwned(res, params.name, user);
    if (!page) return;
    const deps = db.prepare('SELECT * FROM page_deployments WHERE page_id=? ORDER BY created_at DESC').all(page.id)
      .map((d) => ({ id: d.id, created_at: d.created_at, files: JSON.parse(d.files || '[]'), preview_url: '/sites/' + page.name + '/' }));
    return ok(res, { deployments: deps });
  });
  router.add('POST', '/api/pages/:id/deploy', async ({ req, res, params, user }) => {
    const page = getPageOwned(res, params.id, user);
    if (!page) return;
    let body; try { body = await readJson(req); } catch (e) { return fail(res, 400, 'invalid_json', e.message); }
    const files = body.files || [];
    if (!files.length) return fail(res, 400, 'no_files', 'files list is required.');
    const depId = uid();
    const dir = deploymentDir(page.name, depId);
    fs.mkdirSync(dir, { recursive: true });
    const saved = writeFiles(dir, files);
    db.prepare('INSERT INTO page_deployments (id,page_id,created_at,files) VALUES (?,?,?,?)')
      .run(depId, page.id, now(), JSON.stringify(saved));
    return ok(res, { deployment: { id: depId, files: saved, preview_url: '/sites/' + page.name + '/' } }, 201);
  });
  router.add('GET', '/api/pages/:id/domains', async ({ res, params, user }) => {
    const page = getPageOwned(res, params.id, user);
    if (!page) return;
    return ok(res, { domains: db.prepare('SELECT * FROM page_domains WHERE page_id=?').all(page.id) });
  });
  router.add('POST', '/api/pages/:id/domains', async ({ req, res, params, user }) => {
    const page = getPageOwned(res, params.id, user);
    if (!page) return;
    let body; try { body = await readJson(req); } catch (e) { return fail(res, 400, 'invalid_json', e.message); }
    if (!body.domain) return fail(res, 400, 'invalid_domain', 'domain is required.');
    const id = uid();
    try {
      db.prepare('INSERT INTO page_domains (id,page_id,domain,created_at) VALUES (?,?,?,?)').run(id, page.id, body.domain.toLowerCase(), now());
    } catch { return fail(res, 409, 'domain_exists', 'This domain is already attached to a site.'); }
    return ok(res, { domain: db.prepare('SELECT * FROM page_domains WHERE id=?').get(id) }, 201);
  });
  router.add('DELETE', '/api/pages/:id/domains/:domainId', async ({ res, params, user }) => {
    const page = getPageOwned(res, params.id, user);
    if (!page) return;
    const info = db.prepare('DELETE FROM page_domains WHERE id=? AND page_id=?').run(params.domainId, page.id);
    if (!info.changes) return fail(res, 404, 'domain_not_found', 'Domain not found.');
    return ok(res, { deleted: true });
  });
};

module.exports.helpers = { PAGES_DIR, deploymentDir, parseRedirects, parseHeaders };
