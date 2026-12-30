import { strict as assert } from 'node:assert';
import { test } from 'node:test';
import { collectAuthorization as collect, assertRunReleaser, parseReleasers, platformJobs, type Releaser } from './evidence.ts';
import { expectedAssets, type UnsignedCandidate } from './candidate.ts';

const candidate: UnsignedCandidate = {
  schema: 'tapid-release-unsigned-candidate-v1', repository: 'LimeTip/tapid', tag: 'v0.0.12',
  commit: 'a'.repeat(40), tag_object: 'b'.repeat(40), title: 'v0.0.12',
  notes_sha256: 'c'.repeat(64), plan_sha256: 'd'.repeat(64),
  assets: expectedAssets('v0.0.12').filter(name => !name.endsWith('.sig')).map(name => ({ name, size: 10, sha256: 'e'.repeat(64) })),
};
const context = { repository: 'LimeTip/tapid', run_id: 42, attempt: 1, workflow_sha: 'f'.repeat(40) };
const run = { id: 42, run_attempt: 1, head_sha: context.workflow_sha, head_branch: 'main', path: '.github/workflows/crates-publication.yml', event: 'push', actor: { login: 'operator', id: 7, type: 'User' }, triggering_actor: { login: 'operator', id: 7, type: 'User' } };
const releasers: Releaser[] = [{ login: 'operator', id: 7 }, { login: 'second', id: 8 }];
const environment = { id: 12, name: 'stable-release' };
const collectAuthorization = (c: Parameters<typeof collect>[0], u: Parameters<typeof collect>[1], cmd: Parameters<typeof collect>[2], r?: Parameters<typeof collect>[3], rel: Releaser[] = releasers) => collect(c, u, cmd, r, rel);
const job = { id: 99, run_id: 42, run_attempt: 1, head_sha: context.workflow_sha, name: 'candidate / draft-release', status: 'in_progress' };
const command = (changes: Record<string, unknown> = {}) => async (args: string[]) => {
  const path = args[1];
  if (path.endsWith('/environments/stable-release')) return JSON.stringify(changes.environment ?? environment);
  if (path.endsWith('/jobs?per_page=100')) return JSON.stringify(changes.jobs ?? [{ jobs: [job] }]);
  return JSON.stringify(changes.run ?? run);
};

test('authorizes a run started by a named releaser without an approval click', async () => {
  const result = await collectAuthorization(context, candidate, command());
  assert.equal(result.actor, 'operator');
  assert.equal(result.actor_id, 7);
  assert.equal(result.environment_id, 12);
  assert.equal(result.job_id, 99);
  assert.equal(result.attempt, 1);
  assert.equal(result.run_api_url, 'https://api.github.com/repos/LimeTip/tapid/actions/runs/42');
  assert(!('timestamp' in result));
});

test('accepts every named releaser and matches the login case-insensitively', async () => {
  const other = { login: 'Second', id: 8, type: 'User' };
  const result = await collectAuthorization(context, candidate, command({ run: { ...run, actor: other, triggering_actor: other } }));
  assert.equal(result.actor, 'second');
});

test('rejects unlisted, bot, renamed, mismatched and empty-allowlist initiators', async () => {
  const as = (actor: unknown, triggering: unknown = actor) => command({ run: { ...run, actor, triggering_actor: triggering } });
  for (const bad of [
    { login: 'stranger', id: 99, type: 'User' },
    { login: 'operator', id: 99, type: 'User' },
    { login: 'impostor', id: 7, type: 'User' },
    { login: 'operator', id: 7, type: 'Bot' },
    { login: 'operator', id: 7 },
    null,
  ]) await assert.rejects(collectAuthorization(context, candidate, as(bad)), /authorized releaser/);
  await assert.rejects(collectAuthorization(context, candidate, as(run.actor, { login: 'second', id: 8, type: 'User' })), /differ/);
  await assert.rejects(collectAuthorization(context, candidate, as(run.actor, { login: 'stranger', id: 99, type: 'User' })), /authorized releaser/);
  await assert.rejects(collectAuthorization(context, candidate, command(), undefined, []), /authorized releaser/);
});

test('rejects an unreadable stable-release environment', async () => {
  await assert.rejects(collectAuthorization(context, candidate, command({ environment: { id: 0, name: 'stable-release' } })), /invalid evidence ID/);
  await assert.rejects(collectAuthorization(context, candidate, command({ environment: { id: 12, name: 'other' } })), /environment unavailable/);
});

test('parses the committed releaser allowlist and rejects malformed ones', async () => {
  const { readFile } = await import('node:fs/promises');
  const committed = parseReleasers(await readFile(new URL('../../docs/releases/authorized-releasers.json', import.meta.url), 'utf8'));
  assert(committed.length >= 1);
  const wrap = (releasers: unknown) => JSON.stringify({ schema: 'tapid-authorized-releasers-v1', releasers });
  for (const bad of [wrap([]), wrap([{ login: 'a b', id: 1 }]), wrap([{ login: 'a', id: 0 }]), wrap([{ login: 'a', id: 1 }, { login: 'b', id: 1 }]), JSON.stringify({ schema: 'other', releasers: [{ login: 'a', id: 1 }] }), 'null']) {
    assert.throws(() => parseReleasers(bad), /releaser allowlist/);
  }
});

test('rejects stale attempts, other sources and protected-job identity mismatches', async () => {
  await assert.rejects(collectAuthorization({ ...context, attempt: 2 }, candidate, command()), /attempt cannot be proven/);
  await assert.rejects(collectAuthorization(context, { ...candidate, repository: 'other/repo' }, command()), /repository mismatch/);
  for (const changed of [ { run_attempt: 2 }, { head_sha: candidate.commit }, { head_branch: 'feature' }, { event: 'pull_request' }, { path: '.github/workflows/other.yml' } ]) {
    await assert.rejects(collectAuthorization(context, candidate, command({ run: { ...run, ...changed } })), /identity mismatch/);
  }
  for (const changed of [ { run_attempt: 2 }, { head_sha: candidate.commit }, { status: 'completed' }, { name: 'draft-release' } ]) {
    await assert.rejects(collectAuthorization(context, candidate, command({ jobs: [{ jobs: [{ ...job, ...changed }] }] })), /job identity mismatch/);
  }
  await assert.rejects(collectAuthorization(context, candidate, async () => { throw Error('unavailable'); }), /unavailable/);
});

test('fingerprint retains notes, plan and asset identity', async () => {
  const original = await collectAuthorization(context, candidate, command());
  for (const modified of [
    { ...candidate, notes_sha256: '1'.repeat(64) },
    { ...candidate, plan_sha256: '1'.repeat(64) },
    { ...candidate, assets: candidate.assets.map((asset, i) => i === 0 ? { ...asset, sha256: '1'.repeat(64) } : asset) },
  ]) assert.notEqual((await collectAuthorization(context, modified, command())).unsigned_sha256, original.unsigned_sha256);
  await assert.rejects(collectAuthorization(context, { ...candidate, assets: [] }, command()), /asset/);
});

test('early failure produces an incomplete ledger with recovery links and no fabricated candidate', async () => {
  const { completionLedger, renderLedger } = await import('./evidence.ts');
  const ledger = completionLedger(context, { preflight: { result: 'failure' } }, [], {});
  assert.equal(ledger.state, 'incomplete');
  assert.equal(ledger.candidate, null);
  assert(ledger.missing.includes('unsigned candidate unavailable'));
  assert.match(renderLedger(ledger), /Recover/);
  assert(!renderLedger(ledger).includes('Release complete'));
});

test('complete ledger binds signed assets, authorization, plan, platforms and registry; failures stay incomplete', async () => {
  const { completionLedger, renderLedger } = await import('./evidence.ts');
  const { createHash } = await import('node:crypto');
  const intent = JSON.stringify({ schema: 'tapid-release-intent-v1', version: '0.0.12', baseline: 'v0.0.11', prepared_from: '1'.repeat(40), notes: 'docs/releases/0.0.12.md', packages: [{ name: 'tapid-core', version: '0.0.3' }, { name: 'tapid', version: '0.0.12' }] });
  const unsigned = { ...candidate, notes_sha256: createHash('sha256').update('reviewed notes').digest('hex'), plan_sha256: createHash('sha256').update(intent).digest('hex') };
  const signed = { ...unsigned, schema: 'tapid-release-candidate-v1', release_id: 25, assets: [...unsigned.assets, { name: 'tapid-release-v1.tsv.sig', size: 10, sha256: 'a'.repeat(64) }].sort((a,b) => a.name.localeCompare(b.name, 'en')).map((asset, i) => ({ ...asset, id: i + 1 })) };
  // Use the canonical release asset order, independent of host collation.
  signed.assets.sort((a, b) => expectedAssets(unsigned.tag).indexOf(a.name) - expectedAssets(unsigned.tag).indexOf(b.name));
  const needs = Object.fromEntries(['preflight', 'select', 'candidate', 'verify', 'promote', 'smoke', 'publish'].map(stage => [stage, { result: 'success' }]));
  const names = platformJobs(unsigned.tag, unsigned.assets.map(asset => asset.name));
  const jobs = names.map((name, i) => ({ ...job, id: i + 1, name, conclusion: 'success' }));
  const files = {
    preparation_pr: 115,
    artifacts: [{ id: 400, name: 'signed-release-candidate-1', digest: 'sha256:' + '1'.repeat(64), size_in_bytes: 100 }],
    public_readback: { tag: { object: unsigned.tag_object, commit: unsigned.commit }, release: { id: 25, tag_name: unsigned.tag, name: unsigned.tag, body: 'reviewed notes', draft: false, prerelease: false, immutable: true, assets: signed.assets.map(asset => ({ ...asset, digest: 'sha256:' + asset.sha256 })) } },
    unsigned, signed, intent, authorization: await collectAuthorization(context, unsigned, command()), clean_install: { version: 'tapid 0.0.12', help: true }, registry: { confirmed: JSON.parse(intent).packages, remaining: [] },
  };
  const ledger = completionLedger(context, needs, jobs, files);
  assert.equal(ledger.state, 'complete');
  assert.match(renderLedger(ledger), /Release complete/);
  const draftFailure = completionLedger(context, { ...needs, verify: { result: 'failure' } }, jobs, { ...files, public_readback: { ...files.public_readback, release: { ...files.public_readback.release, draft: true, immutable: false } } });
  assert.equal(draftFailure.state, 'incomplete');
  assert.equal(draftFailure.signed_candidate?.release_id, 25);
  assert.equal(draftFailure.authorization?.actor, 'operator');
  assert.equal(completionLedger(context, needs, [], files).state, 'incomplete');
  assert.equal(completionLedger(context, { ...needs, smoke: { result: 'failure' } }, jobs, files).state, 'incomplete');
  assert.equal(completionLedger(context, needs, jobs, { ...files, clean_install: { version: 'tapid 0.0.12', help: false } }).state, 'incomplete');
  const packages = JSON.parse(intent).packages;
  const partial = completionLedger(context, needs, jobs, { ...files, registry: { confirmed: packages.slice(0, 1), remaining: packages.slice(1) } });
  assert.equal(partial.state, 'incomplete');
  assert.equal(partial.registry?.confirmed.length, 1);
  assert.throws(() => completionLedger(context, needs, jobs, { ...files, registry: { confirmed: packages.slice(1), remaining: packages.slice(0, 1) } }), /suffix/);
  assert.throws(() => completionLedger(context, needs, jobs, { ...files, intent: intent + '\n' }), /plan mismatch/);
  assert.throws(() => completionLedger(context, needs, jobs, { ...files, authorization: { ...files.authorization, unsigned_sha256: '0'.repeat(64) } }), /candidate\/run mismatch/);
  assert.throws(() => completionLedger(context, needs, jobs, { ...files, signed: { ...signed, notes_sha256: '0'.repeat(64) } }), /authorized unsigned/);
  const safe = completionLedger(context, needs, jobs, { ...files, authorization: { ...files.authorization, comment: '<script>secret</script>' }, clean_install: { ...files.clean_install, token: 'secret' } });
  assert(!JSON.stringify(safe).includes('secret'));
});

test('within-run retries require retained first-attempt authorization of identical bytes', async () => {
  const prior = await collectAuthorization(context, candidate, command());
  const retryContext = { ...context, attempt: 2 };
  const retryCommand = command({ run: { ...run, run_attempt: 2 }, jobs: [{ jobs: [{ ...job, run_attempt: 2 }] }] });
  const result = await collectAuthorization(retryContext, candidate, retryCommand, { authorization: prior, artifact_id: 300 });
  assert.equal(result.approved_attempt, 1);
  assert.equal(result.reused_authorization_artifact_id, 300);
  assert.equal(result.attempt, 2);
  const second = { login: 'second', id: 8, type: 'User' };
  await assert.rejects(collectAuthorization(retryContext, candidate, command({ run: { ...run, run_attempt: 2, actor: second, triggering_actor: second }, jobs: [{ jobs: [{ ...job, run_attempt: 2 }] }] }), { authorization: prior, artifact_id: 300 }), /releaser mismatch/);
  await assert.rejects(collectAuthorization(retryContext, { ...candidate, notes_sha256: '0'.repeat(64) }, retryCommand, { authorization: prior, artifact_id: 300 }), /retained authorization mismatch/);
  await assert.rejects(collectAuthorization(retryContext, candidate, retryCommand, { authorization: { ...prior, run_id: 43 }, artifact_id: 300 }), /retained authorization mismatch/);
});

test('a run without preparation, artifact or final public provenance remains incomplete', async () => {
  const { completionLedger } = await import('./evidence.ts');
  const ledger = completionLedger(context, {}, [], {});
  for (const missing of ['preparation PR unavailable', 'artifact identities unavailable', 'final public read-back unavailable']) assert(ledger.missing.includes(missing));
});

test('an interrupted registry read-back preserves confirmed exact versions without claiming completion', async () => {
  const { completionLedger } = await import('./evidence.ts');
  const intent = JSON.stringify({ schema: 'tapid-release-intent-v1', version: '0.0.12', baseline: 'v0.0.11', prepared_from: '1'.repeat(40), notes: 'docs/releases/0.0.12.md', packages: [{ name: 'tapid-core', version: '0.0.3' }, { name: 'tapid', version: '0.0.12' }] });
  const ledger = completionLedger(context, {}, [], { intent, registry_observations: [{ name: 'tapid-core', version: '0.0.3', state: 'published' }, { name: 'tapid', version: '0.0.12', state: 'unavailable' }] });
  assert.equal(ledger.state, 'incomplete');
  assert.equal(ledger.registry_observations[0].state, 'published');
  assert.equal(ledger.registry_observations[1].state, 'unavailable');
});

test('report command retains an incomplete ledger when artifacts and API tooling are unavailable', async () => {
  const { mkdtemp, readFile, rm } = await import('node:fs/promises');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const { fileURLToPath } = await import('node:url');
  const { execFile } = await import('node:child_process');
  const { promisify } = await import('node:util');
  const directory = await mkdtemp(join(tmpdir(), 'tapid-evidence-'));
  try {
    await promisify(execFile)(process.execPath, ['--experimental-strip-types', fileURLToPath(new URL('./evidence.ts', import.meta.url)), 'report', join(directory, 'absent'), join(directory, 'report')], {
      env: { PATH: '', HOME: directory, SystemRoot: process.env.SystemRoot, GITHUB_REPOSITORY: context.repository, GITHUB_RUN_ID: '42', GITHUB_RUN_ATTEMPT: '1', GITHUB_SHA: context.workflow_sha, RELEASE_NEEDS: JSON.stringify({ preflight: { result: 'failure' } }) },
    });
    const result = JSON.parse(await readFile(join(directory, 'report', 'release-evidence.json'), 'utf8'));
    assert.equal(result.state, 'incomplete');
    assert.equal(result.candidate, null);
    assert(result.missing.includes('attempt-specific job read-back unavailable'));
    assert.match(await readFile(join(directory, 'report', 'summary.md'), 'utf8'), /preflight: failure/);
  } finally { await rm(directory, { recursive: true, force: true }); }
});

test('attempt-scoped job endpoint supports the documented job response without a run_attempt field', async () => {
  const { run_attempt: _attempt, ...documentedJob } = job;
  const result = await collectAuthorization(context, candidate, command({ jobs: [{ jobs: [documentedJob] }] }));
  assert.equal(result.attempt, 1);
  assert.equal(result.job_id, 99);
});

test('summary renders missing-evidence reasons as text and links failed stage logs', async () => {
  const { completionLedger, renderLedger } = await import('./evidence.ts');
  const ledger = completionLedger(context, { preflight: { result: 'failure' } }, [{ ...job, name: 'preflight', conclusion: 'failure' }], {});
  ledger.missing.push('<script>unsafe</script>\n[click](https://example.invalid)');
  const summary = renderLedger(ledger);
  assert.match(summary, /unsigned candidate unavailable/);
  assert.match(summary, /job\/99/);
  assert(!summary.includes('<script>'));
  assert(!summary.includes('[click](https://example.invalid)'));
});

test('downstream reruns re-prove that the attempt was started by a listed releaser', async () => {
  assert.equal((await assertRunReleaser(context, command(), releasers)).login, 'operator');
  const stranger = { login: 'stranger', id: 99, type: 'User' };
  await assert.rejects(assertRunReleaser(context, command({ run: { ...run, triggering_actor: stranger } }), releasers), /authorized releaser/);
  await assert.rejects(assertRunReleaser(context, command({ run: { ...run, actor: stranger, triggering_actor: stranger } }), releasers), /authorized releaser/);
  await assert.rejects(assertRunReleaser(context, command({ run: { ...run, head_branch: 'feature' } }), releasers), /identity mismatch/);
  await assert.rejects(assertRunReleaser(context, command(), []), /authorized releaser/);
});

test('platform jobs follow the archives an approved candidate lists', () => {
  const names = (tag: string, omitted: string[] = []) => expectedAssets(tag, omitted);
  const jobs = platformJobs('v0.0.16', names('v0.0.16'));
  assert.ok(jobs.includes('verify / Install and execute (macos-15)'));
  assert.ok(jobs.includes('smoke / Unix installer (macos-latest)'));
  assert.ok(platformJobs('v0.0.15', names('v0.0.15')).includes('verify / Install and execute (macos-15-intel)'));
  const without = platformJobs('v0.0.16', names('v0.0.16', ['aarch64-apple-darwin']));
  assert.ok(!without.some(job => job.includes('macos')));
  assert.ok(without.includes('verify / Install and execute (ubuntu-latest)'));
  // From 0.0.17 the Apple Silicon archive is cross-built: it is inspected, not executed, so no Mac job is required.
  const crossBuilt = platformJobs('v0.0.17', names('v0.0.17'));
  assert.ok(!crossBuilt.some(job => job.includes('macos')));
  assert.deepEqual(crossBuilt, platformJobs('v0.0.17', names('v0.0.17', ['aarch64-apple-darwin'])));
  assert.ok(crossBuilt.includes('verify / Install and execute (ubuntu-latest)'));
});
