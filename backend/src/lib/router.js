// SB Cloud — tiny router: patterns like /api/zones/:id/dns with :params.
function compile(pattern) {
  const parts = pattern.split('/').filter(Boolean);
  return { parts, pattern };
}
function match(route, pathParts) {
  if (route.parts.length !== pathParts.length) return null;
  const params = {};
  for (let i = 0; i < route.parts.length; i++) {
    const rp = route.parts[i];
    if (rp.startsWith(':')) params[rp.slice(1)] = decodeURIComponent(pathParts[i]);
    else if (rp !== pathParts[i]) return null;
  }
  return params;
}
class Router {
  constructor() { this.routes = []; }
  add(method, pattern, handler, opts = {}) {
    this.routes.push({ method, ...compile(pattern), handler, auth: opts.auth !== false });
  }
  find(method, pathname) {
    const parts = pathname.split('/').filter(Boolean);
    for (const r of this.routes) {
      if (r.method !== method && r.method !== 'ALL') continue;
      const params = match(r, parts);
      if (params) return { route: r, params };
    }
    return null;
  }
}
module.exports = { Router };
