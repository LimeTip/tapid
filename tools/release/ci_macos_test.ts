import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';

const read = (name: string) => readFile(fileURLToPath(new URL(`../../.github/workflows/${name}`, import.meta.url)), 'utf8');

/** Lines of one top-level job from its `steps:` key to the next job. */
function steps(workflow: string, job: string): string {
  const lines = workflow.split('\n');
  const start = lines.indexOf(`  ${job}:`);
  assert(start >= 0, `missing job ${job}`);
  let end = lines.findIndex((line, index) => index > start && /^  [a-z-]+:$/.test(line));
  if (end < 0) end = lines.length;
  const body = lines.slice(start, end);
  const from = body.indexOf('    steps:');
  assert(from >= 0, `missing steps in ${job}`);
  return body.slice(from).join('\n').trimEnd();
}

test('CI macOS runs the same steps as CI so the two cannot drift', async () => {
  const ci = await read('ci.yml'), macos = await read('ci-macos.yml');
  for (const job of ['changes', 'test', 'platform-consumer-validation']) {
    assert.equal(steps(macos, job), steps(ci, job), job);
  }
});

test('CI gate and release preflight never wait on a macOS runner', async () => {
  const ci = await read('ci.yml'), macos = await read('ci-macos.yml');
  assert(!/runs-on:[^\n]*macos|macos-(?:latest|\d+)/.test(ci), 'ci.yml must not request a macOS runner');
  assert(!/needs:[^\n]*(ci-macos|test-macos)/.test(ci));
  assert.equal(macos.match(/os: \[macos-latest\]/g)?.length, 2);
  assert(!/ubuntu-latest\]|windows-latest\]/.test(macos.replace(/runs-on: ubuntu-latest/g, '')));
  assert(macos.includes('name: CI macOS'));
});

test('a pull request requests at most two macOS runners', async () => {
  const macos = await read('ci-macos.yml');
  assert(macos.includes(`node-version: \${{ fromJSON(needs.changes.outputs.full == 'true' && '["26","24","22"]' || '["26"]') }}`));
  assert.equal(macos.match(/^    runs-on: \$\{\{ matrix\.os \}\}$/gm)?.length, 2);
  // Main still covers the same Node majors as the required platforms.
  assert((await read('ci.yml')).includes("node-version: ['26', '24', '22']"));
});
