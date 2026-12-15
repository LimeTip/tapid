'use strict';
// Serves the built bundle and the acceptance marker, standing in for `vite preview`.
const http = require('node:http');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const index = readFileSync(join(__dirname, '..', 'dist', 'index.html'), 'utf8');
http.createServer((req, res) => {
  if (req.url === '/acceptance') return res.end('TAPID_REAL_PROJECT_ACCEPTANCE_V1\n');
  res.setHeader('content-type', 'text/html');
  res.end(index);
}).listen(Number(process.env.PORT || 4173), '127.0.0.1');
