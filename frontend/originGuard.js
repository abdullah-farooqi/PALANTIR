// The dev proxy adds an API token to every /api request, so only this dashboard's own pages may use it.
// Mirrors deploy/Caddyfile.ui. Vite itself already refuses unknown Host names (DNS rebinding).
export function fromAnotherSite({ origin, host, 'sec-fetch-site': fetchSite }) {
  if (fetchSite === 'cross-site') return true;
  // Browsers send Origin on every POST/DELETE and on cross-origin reads, other localhost ports included.
  return origin !== undefined && origin !== `http://${host}` && origin !== `https://${host}`;
}

export function originGuard() {
  const guard = (req, res, next) => {
    if (!req.url.startsWith('/api') || !fromAnotherSite(req.headers)) return next();
    res.statusCode = 403;
    return res.end('Forbidden: this request did not come from the PALANTIR dashboard');
  };
  // Added here, the guard runs before Vite's own proxy.
  const install = (server) => { server.middlewares.use(guard); };
  return { name: 'palantir-origin-guard', configureServer: install, configurePreviewServer: install };
}
