import fs from 'node:fs';
import path from 'node:path';

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.ico': 'image/x-icon',
};

export default function handler(req, res) {
  const url = new URL(req.url || '/', 'http://localhost');
  let rel = String(url.searchParams.get('file') || 'index.html').replace(/^\/+/, '');
  if (!rel || rel === '/') rel = 'index.html';

  const publicDir = path.resolve(process.cwd(), 'public');
  const target = path.resolve(publicDir, rel);

  if (!target.startsWith(publicDir + path.sep) && target !== publicDir) {
    res.statusCode = 403;
    return res.end('Forbidden');
  }

  if (!fs.existsSync(target) || fs.statSync(target).isDirectory()) {
    res.statusCode = 404;
    return res.end('Not Found');
  }

  const ext = path.extname(target).toLowerCase();
  res.setHeader('Content-Type', MIME[ext] || 'application/octet-stream');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.statusCode = 200;
  res.end(fs.readFileSync(target));
}
