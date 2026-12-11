import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, '..', 'public');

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
  let rel = String((req.query && req.query.file) || url.searchParams.get('file') || 'index.html').replace(/^\/+/, '');
  if (!rel || rel === '/') rel = 'index.html';
  if (rel.includes('..') || rel.includes('\0')) {
    res.statusCode = 403;
    return res.end('Forbidden');
  }

  let target = path.join(PUBLIC_DIR, rel);
  if (!fs.existsSync(target)) {
    target = path.join(process.cwd(), 'public', rel);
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
