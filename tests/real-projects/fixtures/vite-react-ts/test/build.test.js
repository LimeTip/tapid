'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { readdirSync, readFileSync } = require('node:fs');
const { join } = require('node:path');
test('vite build emitted a bundle containing the application marker', () => {
  const assets = join(__dirname, '..', 'dist', 'assets');
  const js = readdirSync(assets).filter((f) => f.endsWith('.js'));
  assert.ok(js.length > 0);
  assert.ok(js.some((f) => readFileSync(join(assets, f), 'utf8').includes('TAPID_REAL_PROJECT_ACCEPTANCE_V1')));
});
