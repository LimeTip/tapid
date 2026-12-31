import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { lanesForPath, selectCi } from './ci_selection.ts';

const execFileAsync = promisify(execFile);
const ready = { event: 'pull_request', draft: false, fullLabel: false };
const all = { rust: true, linux: true, macos: true, windows: true };
const none = { rust: false, linux: false, macos: false, windows: false };

test('shared sources, build inputs, workflows and unknown paths select every lane', () => {
  for (const path of [
    'crates/tapid-cli/src/application/install.rs', 'crates/tapid-runner/src/execution.rs', 'Cargo.toml', 'Cargo.lock',
    '.cargo/config.toml', 'deny.toml', '.github/workflows/ci.yml', '.github/actionlint.yaml', '.gitattributes',
    'tests/fixtures/validate_consumer_project.js', 'tests/integration/Cargo.toml', 'scripts/dev.ts',
    'docs/examples/quickstart.ps1', 'docs/releases/intent.json', 'schemas/lockfile.json', 'new-top-level-file',
  ]) assert.deepEqual(lanesForPath(path), all, path);
});

test('platform-only sources select only their platform', () => {
  for (const path of [
    'crates/tapid-runner/src/windows_guard/service.rs', 'crates/tapid-runner/src/windows_job.rs',
    'crates/tapid-runner/tests/windows_containment.rs', 'crates/tapid-store/src/lifecycle/windows.rs',
  ]) assert.deepEqual(lanesForPath(path), { ...none, rust: true, windows: true }, path);
  for (const path of ['scripts/install.ps1', 'scripts/uninstall.ps1', 'tools/release/ci_binary.ts']) {
    assert.deepEqual(lanesForPath(path), { ...none, windows: true }, path);
  }
  for (const path of ['crates/tapid-runner/src/macos_restricted.rs', 'crates/tapid-runner/src/macos_restricted/tests.rs']) {
    assert.deepEqual(lanesForPath(path), { ...none, macos: true }, path);
  }
  assert.deepEqual(lanesForPath('crates/tapid-runner/src/linux_restricted/managed.rs'), { ...none, rust: true, linux: true });
  assert.deepEqual(lanesForPath('scripts/install.sh'), { ...none, linux: true, macos: true });
  assert.deepEqual(lanesForPath('examples/news-site-consumer/package.json'), { ...none, linux: true });
});

test('documentation, agent notes and TypeScript tooling select no native lane', () => {
  for (const path of ['README.md', 'tests/real-projects/evaluate.ts', 'tests/real-projects/fixtures/express-service/package.json', '.github/workflows/real-projects.yml', '.github/workflows/musl-check.yml', 'crates/tapid-store/README.md', 'docs/testing.md', 'docs/adr/0012-release.md', '.agents/skills/tdd/SKILL.md', '.claude/skills/tdd/SKILL.md', 'LICENSE', 'tools/release/automation.ts']) {
    assert.deepEqual(lanesForPath(path), none, path);
  }
});

test('ready pull requests run only the lanes their changes select', () => {
  const docs = selectCi(['docs/testing.md'], ready);
  assert.deepEqual(docs.nativeOs, ['ubuntu-latest']);
  assert.deepEqual(docs.consumerOs, []);
  assert.equal(docs.release, false);
  assert.equal(docs.rust, false); assert.equal(docs.msvc, false); assert.equal(docs.extended, false);

  const windows = selectCi(['crates/tapid-runner/src/windows_job.rs'], ready);
  assert.deepEqual(windows.nativeOs, ['ubuntu-latest', 'windows-latest']);
  assert.deepEqual(windows.consumerOs, ['windows-latest']);
  assert.equal(windows.release, true);
  assert.equal(windows.windows, true); assert.equal(windows.msvc, true); assert.equal(windows.rust, true);
  assert.equal(windows.extended, true); assert.equal(windows.linux, false); assert.equal(windows.macos, false);

  const shared = selectCi(['docs/testing.md', 'crates/tapid-core/src/lib.rs'], ready);
  // macOS runs in its own workflow, so neither list can make CI gate wait for a Mac runner.
  assert.deepEqual(shared.nativeOs, ['ubuntu-latest', 'windows-latest']);
  assert.deepEqual(shared.consumerOs, ['ubuntu-latest', 'windows-latest']);
  assert.equal(shared.macosLanes, true);
  assert.equal(selectCi(['docs/testing.md'], ready).macosLanes, false);
  assert.equal(shared.release, true);
  assert.equal(selectCi(['crates/tapid-runner/src/macos_restricted.rs'], ready).release, false);
  assert.equal(shared.full, false);
  for (const key of ['rust', 'msvc', 'extended', 'linux', 'macos', 'windows'] as const) assert.equal(shared[key], true, key);
});

test('main, manual runs, the full-ci label and an empty diff run everything; drafts never run native extras', () => {
  for (const event of [
    { event: 'push', draft: false, fullLabel: false },
    { event: 'workflow_dispatch', draft: false, fullLabel: false },
    { ...ready, fullLabel: true },
    { event: 'push', draft: true, fullLabel: false },
  ]) {
    const selected = selectCi(['docs/testing.md'], event);
    assert.equal(selected.full, true, event.event);
    assert.deepEqual(selected.nativeOs, ['ubuntu-latest', 'windows-latest']);
    assert.equal(selected.macosLanes, true, event.event);
  }
  assert.equal(selectCi([], ready).full, true, 'an unknown diff must not skip anything');
  const draft = selectCi(['crates/tapid-core/src/lib.rs'], { ...ready, draft: true });
  assert.deepEqual(draft.nativeOs, ['ubuntu-latest']);
  assert.deepEqual(draft.consumerOs, []);
  assert.equal(draft.release, false);
  assert.equal(draft.rust, true); assert.equal(draft.msvc, true);
  for (const key of ['extended', 'linux', 'macos', 'windows', 'full'] as const) assert.equal(draft[key], false, key);
  // A draft with the full-ci label still runs only the draft lane until it is ready.
  assert.equal(selectCi(['crates/tapid-core/src/lib.rs'], { ...ready, draft: true, fullLabel: true }).windows, false);
});

test('command writes GitHub outputs from the changed paths and event', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'tapid-ci-selection-'));
  try {
    const output = join(directory, 'output');
    await writeFile(output, '');
    const { stdout } = await execFileAsync(process.execPath, ['--experimental-strip-types', new URL('./ci_selection.ts', import.meta.url).pathname], {
      env: { ...process.env, GITHUB_OUTPUT: output, CI_EVENT: 'pull_request', CI_DRAFT: 'false', CI_FULL_LABEL: 'false', CI_CHANGED_PATHS: 'scripts/install.ps1\ndocs/testing.md\n' },
    });
    assert.match(stdout, /windows/);
    const lines = (await readFile(output, 'utf8')).trim().split('\n');
    assert(lines.includes('native_os=["ubuntu-latest","windows-latest"]'));
    assert(lines.includes('consumer_os=["windows-latest"]'));
    assert(lines.includes('consumer=true'));
    assert(lines.includes('windows=true'));
    assert(lines.includes('macos=false'));
    assert(lines.includes('macos_lanes=false'));
    assert(lines.includes('extended=false'));
    assert(lines.includes('release=true'));
    await assert.rejects(execFileAsync(process.execPath, ['--experimental-strip-types', new URL('./ci_selection.ts', import.meta.url).pathname], {
      env: { ...process.env, GITHUB_OUTPUT: output, CI_EVENT: 'pull_request', CI_DRAFT: 'maybe', CI_FULL_LABEL: 'false', CI_CHANGED_PATHS: '' },
    }), 'malformed event input must fail closed');
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

const ciJob = (ci: string, id: string) => ci.match(new RegExp(`^  ${id}:\\n[\\s\\S]*?(?=^  [a-z][a-z-]*:|$(?![\\s\\S]))`, 'm'))?.[0] ?? '';

test('CI gate needs every other CI job and accepts only success or a selected skip', async () => {
  const ci = (await readFile(new URL('../../.github/workflows/ci.yml', import.meta.url), 'utf8')).replaceAll('\r\n', '\n');
  const jobs = [...ci.slice(ci.indexOf('\njobs:\n')).matchAll(/^  ([a-z][a-z-]*):$/gm)].map(match => match[1]);
  const gate = ciJob(ci, 'ci-gate');
  assert(gate.includes('    name: CI gate\n'));
  const needs = gate.match(/    needs:\n((?:      - [a-z-]+\n)+)/)?.[1].trim().split('\n').map(line => line.replace('- ', '').trim());
  assert.deepEqual(needs?.sort(), jobs.filter(id => id !== 'ci-gate').sort(), 'every CI job must feed the gate');
  assert(gate.includes("    if: ${{ !cancelled() }}\n"));
  assert(gate.includes('          RESULTS: ${{ toJSON(needs) }}\n'));
  assert(gate.includes(`jq -e '[.changes, .test, .security, .["release-contract"]] | all(.result == "success")'`));
  assert(gate.includes(`jq -e 'to_entries | all(.value.result == "success" or .value.result == "skipped")'`));
  assert.doesNotMatch(gate, /continue-on-error|\|\| true|always\(\)/);
  // Jobs that run for every change are never lane-gated.
  for (const id of ['security', 'release-contract']) assert.doesNotMatch(ciJob(ci, id), /\n    (?:if|needs):/, id);
  assert.match(ci, /\n  workflow_dispatch:\n/);
  assert.match(ciJob(ci, 'changes'), /contains\(github\.event\.pull_request\.labels\.\*\.name, 'full-ci'\)/);
  assert.match(ciJob(ci, 'changes'), /git diff --name-only HEAD\^1 HEAD/);
});

test('CI gate shell accepts success and skips and rejects failure, cancellation and an unselected core job', async () => {
  const ci = (await readFile(new URL('../../.github/workflows/ci.yml', import.meta.url), 'utf8')).replaceAll('\r\n', '\n');
  const script = ciJob(ci, 'ci-gate').split('        run: |\n')[1].replace(/^          /gm, '');
  const results = (overrides: Record<string, string>) => JSON.stringify(Object.fromEntries(
    Object.entries({ changes: 'success', test: 'success', security: 'success', 'release-contract': 'success', nextest: 'skipped', package: 'success', ...overrides })
      .map(([id, result]) => [id, { result, outputs: {} }]),
  ));
  await execFileAsync('bash', ['-c', script], { env: { ...process.env, RESULTS: results({}) } });
  for (const overrides of [{ nextest: 'failure' }, { package: 'cancelled' }, { test: 'skipped' }, { changes: 'failure' }, { security: 'skipped' }]) {
    await assert.rejects(execFileAsync('bash', ['-c', script], { env: { ...process.env, RESULTS: results(overrides) } }), JSON.stringify(overrides));
  }
});
