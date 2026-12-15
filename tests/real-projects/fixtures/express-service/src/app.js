'use strict';
const express = require('express');
const compression = require('compression');
const cookieParser = require('cookie-parser');
const cors = require('cors');
const bodyParser = require('body-parser');
const morgan = require('morgan');

function createApp({ log = false } = {}) {
  const app = express();
  if (log) app.use(morgan('tiny'));
  app.use(cors());
  app.use(compression({ threshold: 0 }));
  app.use(cookieParser());
  app.use(bodyParser.json());
  app.get('/acceptance', (_req, res) => res.type('text').send('TAPID_REAL_PROJECT_ACCEPTANCE_V1\n'));
  app.post('/echo', (req, res) => res.json({ body: req.body, cookies: req.cookies }));
  return app;
}

module.exports = { createApp };
