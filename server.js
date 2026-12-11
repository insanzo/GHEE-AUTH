import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import clientHandler from './api/client.js';
import sellerHandler from './api/seller.js';
import authHandler from './api/auth.js';
import dashboardHandler from './api/dashboard.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT || 3000);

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

function resolvePublicFile(relPath) {
  const candidates = [
    path.resolve(__dirname, 'public', relPath),
    path.resolve(process.cwd(), 'public', relPath),
  ];
  for (const c of candidates) {
    if (fs.existsSync(c) && !fs.statSync(c).isDirectory()) return c;
  }
  return null;
}

export async function appHandler(req, res) {
  const url = new URL(req.url || '/', `http://${req.headers?.host || 'localhost'}`);
  const p = url.pathname;

  if (/^\/api\/(1\.0|1\.1|1\.2|1\.3|client)\/?$/.test(p)) {
    return clientHandler(req, res);
  }
  if (p === '/api/seller' || p === '/api/seller/') {
    return sellerHandler(req, res);
  }
  if (p.startsWith('/api/auth')) {
    return authHandler(req, res);
  }
  if (p.startsWith('/api/dashboard')) {
    return dashboardHandler(req, res);
  }

  let rel = (p === '/' ? 'index.html' : p).replace(/^\/+/, '');
  if (rel.includes('..') || rel.includes('\0')) {
    res.statusCode = 403;
    return res.end('Forbidden');
  }

  const filePath = resolvePublicFile(rel);
  if (!filePath) {
    res.statusCode = 404;
    return res.end('Not Found');
  }

  const ext = path.extname(filePath).toLowerCase();
  res.setHeader('Content-Type', MIME[ext] || 'application/octet-stream');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.statusCode = 200;
  res.end(fs.readFileSync(filePath));
}

const server = http.createServer(appHandler);

if (!process.env.VERCEL) {
  server.listen(PORT, () => {
    console.log(`GHEE AUTH running at http://localhost:${PORT}`);
  });
}

export default appHandler;
