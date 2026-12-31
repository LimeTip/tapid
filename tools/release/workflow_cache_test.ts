import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { readFile, readdir } from 'node:fs/promises';
import { createHash } from 'node:crypto';

const source = (path: string) => readFile(new URL(`../../${path}`, import.meta.url), 'utf8');
const pin = 'Swatinem/rust-cache@6323deb102c322ba6fcbdcafc7e3dddab59af2b6 # v2.9.2';
const job = (ci: string, id: string) => {
  const result = ci.match(new RegExp(`^  ${id}:\\n[\\s\\S]*?(?=^  [a-z][a-z-]*:|$(?![\\s\\S]))`, 'm'))?.[0];
  if (result === undefined) throw new Error(`missing ${id}`);
  return result;
};
const step = (owner: string, name: string) => {
  const matches = owner.split(/(?=^      - name: )/m).filter(s => s.startsWith(`      - name: ${name}\n`));
  assert.equal(matches.length, 1, `expected exactly one ${name} step`);
  return matches[0];
};
const digest = (value: string) => createHash('sha256').update(value).digest('hex');
const testCacheInputs = '        with:\n          key: source-install-release-v1\n';
const testCacheCondition = "        if: runner.os != 'Windows'\n";
const assertTestBootstrap = (ci: string) => {
  for (const id of ['test', 'windows-msvc-cross-check', 'nextest', 'coverage', 'security', 'package']) {
    const inputs = id === 'test' ? testCacheInputs.trimEnd() : '';
    assert.equal(step(job(ci, id), 'Cache Rust build artifacts').trimEnd(),
      `      - name: Cache Rust build artifacts\n${id === 'test' ? testCacheCondition : ''}        uses: ${pin}` + (inputs ? `\n${inputs}` : ''), `${id} cache inputs must remain exactly scoped`);
  }
};

test('Test bootstrap has the stable release namespace and no other cache input changes', async () => {
  assertTestBootstrap(await source('.github/workflows/ci.yml'));
});

test('Test bootstrap requires caching only on non-Windows native legs', async () => {
  const ci = await source('.github/workflows/ci.yml'); assertTestBootstrap(ci);
  const native = job(ci, 'test'); const cache = step(native, 'Cache Rust build artifacts');
  for (const condition of ['', '        if: true\n', '        if: false\n', "        if: runner.os == 'Windows'\n"]) {
    const changed = cache.replace(testCacheCondition, condition);
    assert.notEqual(changed, cache, `vacuous condition mutation: ${condition}`);
    assert.throws(() => assertTestBootstrap(ci.replace(native, native.replace(cache, changed))));
  }
  for (const id of ['windows-msvc-cross-check', 'nextest', 'coverage', 'security', 'package']) {
    const owner = job(ci, id); const other = step(owner, 'Cache Rust build artifacts');
    const changed = other.replace('        uses:', `${testCacheCondition}        uses:`);
    assert.notEqual(changed, other, `vacuous condition propagation: ${id}`);
    assert.throws(() => assertTestBootstrap(ci.replace(owner, owner.replace(other, changed))), undefined, id);
  }
});

test('Test bootstrap rejects omitted, wrong, unstable and overbroad keys', async () => {
  const ci = await source('.github/workflows/ci.yml'); assertTestBootstrap(ci);
  const native = job(ci, 'test'); const cache = step(native, 'Cache Rust build artifacts');
  const mutations: [string, string][] = [
    ['omitted key', cache.replace(testCacheInputs, '')],
    ['wrong namespace', cache.replace('source-install-release-v1', 'source-install-release-v2')],
    ['per-commit key', cache.replace('source-install-release-v1', '${{ github.sha }}')],
    ['per-run key', cache.replace('source-install-release-v1', '${{ github.run_id }}')],
    ['shared key', cache.replace('          key:', '          shared-key:')],
    ['prefix key', cache.replace('          key:', '          prefix-key:')],
    ['job isolation disabled', cache.replace('        with:', "        with:\n          add-job-id-key: 'false'")],
    ['environment isolation disabled', cache.replace('        with:', "        with:\n          add-rust-environment-hash-key: 'false'")],
    ['workspace caching broadened', cache.replace('        with:', "        with:\n          cache-workspace-crates: 'true'")],
    ['restore only', cache.replace('        with:', "        with:\n          lookup-only: 'true'")],
    ['save disabled', cache.replace('        with:', "        with:\n          save-if: 'false'")],
  ];
  for (const [label, changed] of mutations) {
    assert.notEqual(changed, cache, `vacuous mutation: ${label}`);
    assert.throws(() => assertTestBootstrap(ci.replace(native, native.replace(cache, changed))), undefined, label);
  }
  for (const id of ['windows-msvc-cross-check', 'nextest', 'coverage', 'security', 'package']) {
    const owner = job(ci, id); const other = step(owner, 'Cache Rust build artifacts');
    const changed = owner.replace(other, other + testCacheInputs);
    assert.notEqual(changed, owner, `vacuous mutation: ${id}`);
    assert.throws(() => assertTestBootstrap(ci.replace(owner, changed)), undefined, `${id} must not gain a key`);
  }
});

// Lane selection (tools/release/ci_selection.ts) decides which jobs a pull request runs.
// Snapshots normalize exactly that reviewed gating, so any other change still fails.
const releaseGate = "    needs: [changes]\n    if: ${{ needs.changes.outputs.release == 'true' }}\n";
const nativeGate = '    needs: [changes]\n    runs-on: ${{ matrix.os }}\n';
const draftMatrix = `        # Always Ubuntu; macOS and Windows when selected (all three on main).
        os: \${{ fromJSON(needs.changes.outputs.native_os) }}\n`;
const withoutDraftGate = (owner: string, gate: string, original: string) => {
  assert.equal(owner.split(gate).length - 1, 1, 'expected exactly one reviewed draft gate');
  return owner.replace(gate, original);
};

const cacheName = 'Cache ARM release build dependencies';
const assertArmCache = (ci: string) => {
  const arm = job(ci, 'release-platform-build');
  const cache = step(arm, cacheName);
  assert.equal(cache, `      - name: ${cacheName}\n        uses: ${pin}\n        with:\n` + "          key: release-${{ matrix.target }}\n          cache-bin: 'false'\n");
  assert(arm.indexOf(step(arm, 'Install Rust toolchain and release target')) < arm.indexOf(cache));
  assert(arm.indexOf(cache) < arm.indexOf(step(arm, 'Build release target')));
  // Pre-Stage-6 owner snapshot: native runners, both targets, release/locked build,
  // binary paths and architecture assertions. Update only after reviewing scope.
  assert.equal(digest(withoutDraftGate(arm.replace(cache, ''), releaseGate, '')), '229ab398815e869c840b8f53cc8cce8206f937a6d89252d4223f1e27586d8d9f');
  assertTestBootstrap(ci);
  // Seven reviewed owners plus the native consumer legs' default-key build cache.
  assert.equal((ci.match(/uses: Swatinem\/rust-cache@/g) || []).length, 8);
};

test('ARM dependency cache retains both real native release builds and consistent reviewed pins', async () => {
  assertArmCache(await source('.github/workflows/ci.yml'));
  for (const file of await readdir(new URL('../../.github/workflows/', import.meta.url))) {
    if (!file.endsWith('.yml')) continue;
    const yaml = await source(`.github/workflows/${file}`);
    for (const action of yaml.matchAll(/uses: (Swatinem\/rust-cache@[^\n]+)/g)) assert.equal(action[1], pin);
  }
});

test('ARM contracts reject cache bypass, matrix, flags, ordering and pin mutations', async () => {
  const ci = await source('.github/workflows/ci.yml');
  assertArmCache(ci);
  const arm = job(ci, 'release-platform-build'); const cache = step(arm, cacheName);
  const mutations: [string, string][] = [
    ['remove cache', arm.replace(cache, '')],
    ['cache before toolchain', arm.replace(cache, '').replace('      - name: Install Rust toolchain and release target', cache + '      - name: Install Rust toolchain and release target')],
    ['cache after build', arm.replace(cache, '').replace('      - name: Verify release binary', cache + '      - name: Verify release binary')],
    ['Linux runner', arm.replace('ubuntu-24.04-arm', 'ubuntu-latest')],
    ['Windows runner', arm.replace('windows-11-vs2026-arm', 'windows-latest')],
    ['Linux target', arm.replace('aarch64-unknown-linux-gnu', 'x86_64-unknown-linux-gnu')],
    ['Windows target', arm.replace('aarch64-pc-windows-msvc', 'x86_64-pc-windows-msvc')],
    ['release flag', arm.replace('--release ', '')],
    ['locked flag', arm.replace('--locked ', '')],
    ['target flag', arm.replace(' --target "${{ matrix.target }}"', '')],
    ['binary flag', arm.replace('--bin tapid', '--workspace')],
    ['conditional build', arm.replace('        run: cargo build', "        if: steps.cache.outputs.cache-hit != 'true'\n        run: cargo build")],
    ['key target', arm.replace('key: release-${{ matrix.target }}', 'key: release')],
    ['bin caching', arm.replace("cache-bin: 'false'", "cache-bin: 'true'")],
    ['shared key', arm.replace('          key:', '          shared-key:')],
    ['workspace caching', arm.replace(cache, cache.replace('        with:', "        with:\n          cache-workspace-crates: 'true'"))],
    ['target pollution', arm.replace('    steps:', '    env:\n      CARGO_TARGET_DIR: /shared\n    steps:')],
    ['mutable pin', arm.replace(pin, 'Swatinem/rust-cache@v2')],
  ];
  for (const [name, changed] of mutations) {
    assert.notEqual(changed, arm, `vacuous mutation: ${name}`);
    assert.throws(() => assertArmCache(ci.replace(arm, changed)), undefined, name);
  }
  for (const id of ['test', 'windows-msvc-cross-check', 'nextest', 'coverage', 'security', 'package']) {
    const owner = job(ci, id);
    const changed = owner.replace(pin, 'Swatinem/rust-cache@49a0bdc70d2e1b713ca9e2869b211fcce03d3c1c # v2');
    assert.notEqual(changed, owner);
    assert.throws(() => assertArmCache(ci.replace(owner, changed)), undefined, id);
  }
});

const installerNames = ['Validate Unix developer installer at the checked head', 'Validate Windows developer installer'];
test('Windows consumer validation provisions and cleans up its own network guard', async () => {
  const consumer = job((await source('.github/workflows/ci.yml')).replaceAll('\r\n', '\n'), 'platform-consumer-validation');
  const install = step(consumer, 'Install Windows network guard for consumer validation');
  const cleanup = step(consumer, 'Remove Windows network guard after consumer validation');
  assert.match(install, /if: runner.os == 'Windows'/);
  assert(install.includes('& target/debug/tapid.exe sandbox install\n'));
  assert(install.includes('& target/debug/tapid.exe sandbox status\n'));
  assert(install.includes('if ($LASTEXITCODE -ne 0)'));
  assert(consumer.indexOf(step(consumer, 'Build Tapid binary')) < consumer.indexOf(install));
  assert(consumer.indexOf(install) < consumer.indexOf(step(consumer, 'Verify native read-only child, forwarding and exit codes (Windows)')));
  assert(cleanup.includes("if: always() && runner.os == 'Windows' && steps.consumer-guard.outcome != 'skipped'"));
  assert(cleanup.includes('& target/debug/tapid.exe sandbox uninstall\n'));
  assert(cleanup.includes('if ($LASTEXITCODE -ne 0)'));
  assert(consumer.indexOf(cleanup) > consumer.indexOf(step(consumer, 'Record Windows handoff artifact identity')));
  assert.doesNotMatch(install + cleanup, /continue-on-error|\|\| true/);
});

const compilerEnv = '        env:\n          CARGO_TARGET_DIR: ${{ github.workspace }}/target\n';
const guardNames = [
  'Install Windows network guard for native containment tests',
  'Verify Windows guard namespace removal and rollback',
  'Remove Windows network guard after native tests',
];
const assertGuardPrerequisite = (native: string) => {
  const [install, control, cleanup] = guardNames.map(name => step(native, name));
  for (const owner of [install, control]) {
    assert.match(owner, /\n        if: runner.os == 'Windows'\n        shell: pwsh\n/);
    assert(owner.includes(compilerEnv));
    assert.doesNotMatch(owner, /continue-on-error|cache-hit|\|\| true/);
  }
  assert(install.includes('scripts/dev.ts build -p tapid --bin tapid --locked'));
  assert(install.includes('scripts/dev.ts metadata --no-deps --format-version 1 --locked'));
  assert(install.includes('& $binary sandbox install\n'));
  assert(install.includes('& $binary sandbox status\n'));
  assert(install.includes('if ($LASTEXITCODE -ne 0)'));
  assert(control.includes('guard_owned_namespace_removal -- --ignored'));
  assert(native.indexOf(install) < native.indexOf(control));
  const dependencyAcceptance = step(native, 'Run native Windows dependency acceptance');
  assert(native.indexOf(control) < native.indexOf(dependencyAcceptance));
  assert(native.indexOf(dependencyAcceptance) < native.indexOf(step(native, 'Run tests')));
  assert(native.indexOf(control) < native.indexOf(step(native, 'Run tests')));
  assert(cleanup.includes("if: always() && runner.os == 'Windows' && env.TAPID_CI_GUARD_CLI != ''"));
  assert(cleanup.includes('& $env:TAPID_CI_GUARD_CLI sandbox uninstall\n'));
  assert(native.indexOf(cleanup) > native.indexOf(step(native, 'Run nested integration workspace')));
};

test('Windows guard is mandatory before native tests and removed afterward', async () => {
  const native = job(await source('.github/workflows/ci.yml'), 'test');
  assertGuardPrerequisite(native);
  const install = step(native, guardNames[0]);
  const dependencyAcceptance = step(native, 'Run native Windows dependency acceptance');
  for (const broken of [
    native.replace(install, ''),
    native.replace(install, install.replace("runner.os == 'Windows'", 'false')),
    native.replace(install, '').replace(step(native, 'Run tests'), step(native, 'Run tests') + install),
    native.replace(dependencyAcceptance, '').replace(install, dependencyAcceptance + install),
    native.replace('sandbox install\n', 'sandbox status\n'),
    native.replace(step(native, guardNames[2]), ''),
  ]) assert.throws(() => assertGuardPrerequisite(broken));
});

const assertInstallerCache = (ci: string) => {
  const native = job(ci, 'test');
  assertGuardPrerequisite(native);
  for (const name of installerNames) {
    const install = step(native, name);
    assert(install.includes(compilerEnv), `${name} requires checkout-local compiler env`);
    assert.equal((install.match(/\n        env:/g) || []).length, 1);
  }
  const workers = job(ci, 'workers-consumer');
  assert.match(workers, /    env:\n      CARGO_TARGET_DIR: target\n/);
  assert.equal((workers.match(/CARGO_TARGET_DIR/g) || []).length, 1);
  assert.equal((ci.match(/CARGO_TARGET_DIR/g) || []).length, 5, 'compiler target is confined to the isolated Workers job, two installer and two guard steps');
  // Strip the separately validated guard steps, then normalize the approved Test bootstrap,
  // non-Windows cache condition, pin migration and two installer compiler env blocks.
  // All actual install commands, source-ref, fresh destination, help, uninstall,
  // native tests, standard Node prerequisites and TypeScript helpers retain the merged snapshot.
  // The reviewed native Windows key/write acceptance step is included in this snapshot.
  assertTestBootstrap(ci);
  const ungated = withoutDraftGate(withoutDraftGate(native, draftMatrix, '        os: [ubuntu-latest, macos-latest, windows-latest]\n'), nativeGate, '    runs-on: ${{ matrix.os }}\n');
  const withoutGuard = guardNames.reduce((text, name) => text.replace(step(native, name), ''), ungated);
  const cache = step(withoutGuard, 'Cache Rust build artifacts');
  const original = withoutGuard.replace(cache, cache.replace(testCacheCondition, '')).replace(testCacheInputs, '').replaceAll(compilerEnv, '').replaceAll(pin, 'Swatinem/rust-cache@49a0bdc70d2e1b713ca9e2869b211fcce03d3c1c # v2');
  assert.equal(digest(original), 'f530830f1bfb6c648463c728c67aba74bc522041b4bb1555ac1fc2cf4c48c13a');
};
const assertSourceInstallers = (sh: string, ps: string) => {
  const unixStart = sh.indexOf('if [ "$SOURCE_REF_SET" -eq 1 ]; then');
  const windowsStart = ps.indexOf('if (-not [string]::IsNullOrEmpty($SourceRef)) {');
  assert(unixStart >= 0 && windowsStart >= 0);
  // Freeze only the source branches, including clone/detached checkout/fetch,
  // actual locked Cargo install (default release), fresh root, and cleanup.
  // PATH updates go through update_path and Update-Path, which tolerate failure only for a default install.
  // An explicit Windows PATH failure propagates after reporting that executable installation succeeded.
  assert.equal(digest(sh.slice(unixStart, sh.indexOf('\ncommand -v curl', unixStart))), '92d4883542e2720e31e5e9dd8e0bdc1a835b04289ef4689d49fa82a40f74d77f');
  assert.equal(digest(ps.slice(windowsStart, ps.indexOf('\n$legacyRelease =', windowsStart))), '89f46a63a89463bd7629101506b3fd2486ec37b17a62bc959d815fe20466c09b');
};

test('source installer compiler reuse is step-only without changing real install or handoff provenance', async () => {
  assertInstallerCache(await source('.github/workflows/ci.yml'));
  assertSourceInstallers(await source('scripts/install.sh'), await source('scripts/install.ps1'));
});

test('installer contracts reject widened env, common-dir reuse, source bypass and omitted uninstall', async () => {
  const ci = await source('.github/workflows/ci.yml'); assertInstallerCache(ci);
  const native = job(ci, 'test');
  const mutations: [string, string][] = [];
  for (const name of installerNames) {
    const install = step(native, name);
    for (const [label, changed] of [
      ['missing env', install.replace(compilerEnv, '')],
      ['shared dev path', install.replace('${{ github.workspace }}/target', '${{ github.workspace }}/../target/dev')],
      ['disabled installer', install.replace('        run:', '        continue-on-error: true\n        run:')],
      ['skip installer', install.replace(/if: runner.os[^\n]+/, 'if: false')],
      ['omit uninstall', install.replace('scripts/uninstall.sh', 'scripts/install.sh').replace('scripts\\uninstall.ps1', 'scripts\\install.ps1')],
      ['omit source ref', install.replace('            --source-ref "$TAPID_SOURCE_REF" \\\n', '').replace(' -SourceRef $env:TAPID_SOURCE_REF', '')],
      ['copy existing binary', install.replace('bash "$GITHUB_WORKSPACE/scripts/install.sh"', 'cp target/release/tapid "$install_dir/tapid" #').replace('& "$env:GITHUB_WORKSPACE\\scripts\\install.ps1"', 'Copy-Item target/release/tapid.exe $installDir #')],
    ] as [string, string][]) {
      assert.notEqual(changed, install, `vacuous mutation: ${name} / ${label}`);
      mutations.push([`${name} / ${label}`, ci.replace(install, changed)]);
    }
  }
  mutations.push(
    ['job env', ci.replace(native, native.replaceAll(compilerEnv, '').replace('    env:', '    env:\n      CARGO_TARGET_DIR: ${{ github.workspace }}/target'))],
    ['global env', ci.replaceAll(compilerEnv, '').replace('\nenv:', '\nenv:\n  CARGO_TARGET_DIR: ${{ github.workspace }}/target')],
    ['GITHUB_ENV persistence', ci.replace('          set -euo pipefail', '          echo CARGO_TARGET_DIR=target >> "$GITHUB_ENV"\n          set -euo pipefail')],
    ['handoff producer env', ci.replace('  platform-consumer-validation:\n', '  platform-consumer-validation:\n    env:\n      CARGO_TARGET_DIR: target\n')],
    ['handoff verifier env', ci.replace('  windows-installer-contract:\n', '  windows-installer-contract:\n    env:\n      CARGO_TARGET_DIR: target\n')],
    ['wrong source identity', ci.replace('github.event.pull_request.head.sha || github.sha', 'github.sha')],
  );
  for (const [label, changed] of mutations) {
    assert.notEqual(changed, ci, `vacuous mutation: ${label}`);
    assert.throws(() => assertInstallerCache(changed), undefined, label);
  }
});

test('source installer contracts reject binary substitution, changed ref, root reuse and lost cleanup', async () => {
  const sh = await source('scripts/install.sh'); const ps = await source('scripts/install.ps1');
  assertSourceInstallers(sh, ps);
  const unixMutations = [
    sh.replace('git clone --filter=blob:none --no-checkout', 'git clone --filter=blob:none'),
    sh.replace('checkout --detach "$SOURCE_REF"', 'checkout --detach main'),
    sh.replace('fetch --filter=blob:none origin "$SOURCE_REF"', 'fetch --filter=blob:none origin main'),
    sh.replace('cargo install --path', 'cp target/release/tapid #'),
    sh.replace('--locked --root "$tmp_dir/root"', '--debug --root "$tmp_dir/root"'),
    sh.replace('--root "$tmp_dir/root"', '--root "$HOME/.cargo"'),
    sh.replace('trap cleanup 0 1 2 15', 'trap : 0 1 2 15'),
  ];
  const windowsMutations = [
    ps.replace('& git clone --filter=blob:none --no-checkout', '& git clone --filter=blob:none'),
    ps.replace('checkout --detach $SourceRef', 'checkout --detach main'),
    ps.replace('fetch --filter=blob:none origin $SourceRef', 'fetch --filter=blob:none origin main'),
    ps.replace('& cargo install --path', 'Copy-Item target/release/tapid.exe #'),
    ps.replace('--locked --root $cargoRoot', '--debug --root $cargoRoot'),
    ps.replace('$cargoRoot = Join-Path $tempRoot "root"', '$cargoRoot = Join-Path $env:USERPROFILE ".cargo"'),
    ps.replace('Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue', 'Write-Host no-cleanup'),
    ps.replace('if ($LASTEXITCODE -ne 0) { Fail "cargo build failed" }', 'Write-Host ignore-cargo-failure'),
  ];
  for (const changed of unixMutations) {
    assert.notEqual(changed, sh); assert.throws(() => assertSourceInstallers(changed, ps));
  }
  for (const changed of windowsMutations) {
    assert.notEqual(changed, ps); assert.throws(() => assertSourceInstallers(sh, changed));
  }
});
