'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { render } = require('../dist/app.js');

test('server-renders routes through react-router with a single React instance', () => {
  assert.match(render('/about'), /TAPID_REAL_PROJECT_ACCEPTANCE_V1/);
  assert.match(render('/'), /home/);
});
