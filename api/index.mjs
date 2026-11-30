// Vercel serverless entry — re-uses the same handler as server.mjs
// so local `node server.mjs` and Vercel run identical code.
//
// Vercel rewrites change req.url to the rewrite destination
// (/api/index.mjs), so the handler would see that path for every
// request and answer "Unknown endpoint.". vercel.json therefore passes
// the original path as ?path=/$1, and this wrapper restores req.url
// from it before the handler runs. If no ?path= is present (direct
// call, or Vercel preserving the original URL), req.url is left as-is.
import handler from '../server.mjs';

export default async (req, res) => {
  try {
    const u = new URL(req.url, 'http://localhost');
    const p = u.searchParams.get('path');
    if (p) {
      u.searchParams.delete('path');
      const qs = u.searchParams.toString();
      req.url = p + (qs ? '?' + qs : '');
    }
  } catch {
    // Keep req.url as-is if it cannot be parsed.
  }
  return handler(req, res);
};
