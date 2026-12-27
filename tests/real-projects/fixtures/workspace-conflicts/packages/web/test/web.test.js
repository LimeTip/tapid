'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const web = require('../src/index.js');
test('web keeps semver 6 while its workspace dependency keeps semver 5', () => {
  assert.equal(web.own, 6);
  assert.equal(web.apis, 5);
});
