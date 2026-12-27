'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { createApp } = require('../src/app');

test('serves the acceptance marker, parses JSON and cookies, and sets CORS', async (t) => {
  const server = createApp().listen(0, '127.0.0.1');
  t.after(() => server.close());
  await new Promise((resolve) => server.once('listening', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  const marker = await fetch(`${base}/acceptance`);
  assert.equal(await marker.text(), 'TAPID_REAL_PROJECT_ACCEPTANCE_V1\n');
  assert.equal(marker.headers.get('access-control-allow-origin'), '*');
  const echo = await fetch(`${base}/echo`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', cookie: 'a=1' },
    body: JSON.stringify({ x: 2 }),
  });
  assert.deepEqual(await echo.json(), { body: { x: 2 }, cookies: { a: '1' } });
});
