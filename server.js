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

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || '/', `http://localhost:${PORT}`);
  const p = url.pathname;

  if (p === '/api/1.2' || p === '/api/1.2/' || p === '/api/client') {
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

  let filePath = path.join(__dirname, p === '/' ? 'index.html' : p);
  if (!filePath.startsWith(__dirname) || filePath.includes(`${path.sep}api${path.sep}`)) {
    res.statusCode = 403;
    return res.end('Forbidden');
  }
  if (fs.existsSync(filePath) && fs.statSync(filePath).isDirectory()) {
    filePath = path.join(filePath, 'index.html');
  }
  if (!fs.existsSync(filePath)) {
    res.statusCode = 404;
    return res.end('Not Found');
  }

  const ext = path.extname(filePath).toLowerCase();
  res.setHeader('Content-Type', MIME[ext] || 'application/octet-stream');
  fs.createReadStream(filePath).pipe(res);
});

server.listen(PORT, () => {
  console.log(`GHEE AUTH running at http://localhost:${PORT}`);
});
