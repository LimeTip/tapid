'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const api = require('../src/index.js');
test('api resolves its own semver 5 and lodash', () => {
  assert.equal(api.semverMajor(), 5);
  assert.deepEqual(api.chunks, [[1, 2], [3, 4]]);
});
