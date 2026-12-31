// Chooses which CI lanes a pull request needs from the files it changes.
// Main pushes, manual runs and the full-ci label always select every lane.
// Unknown paths select every lane, so a new file can only make CI do more.
// macOS lanes never enter nativeOs or consumerOs: hosted macOS runners can be
// unavailable for days, so they run in the separate CI macOS workflow and
// neither CI gate nor release preflight waits for them.
import { appendFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';

export type Lanes = { rust: boolean; linux: boolean; macos: boolean; windows: boolean };
export type CiEvent = { event: string; draft: boolean; fullLabel: boolean };
export type Selection = Lanes & {
  full: boolean;
  msvc: boolean;
  extended: boolean;
  nativeOs: string[];
  consumerOs: string[];
  /** The CI macOS workflow runs its native and consumer lanes when this is true. */
  macosLanes: boolean;
  release: boolean;
};

const all: Lanes = { rust: true, linux: true, macos: true, windows: true };
const none: Lanes = { rust: false, linux: false, macos: false, windows: false };
const only = (lanes: Partial<Lanes>): Lanes => ({ ...none, ...lanes });

// First match wins. Shared Rust sources compile into every platform's binary.
// Some Windows modules also compile into tests on every host, so they keep the Ubuntu Rust lanes.
const rules: [RegExp, Lanes][] = [
  // Real-project evaluation has its own scheduled and path-filtered workflow.
  [/^(?:tests\/real-projects\/|\.github\/workflows\/real-projects\.yml$|\.github\/workflows\/musl-check\.yml$)/, none],
  [/^\.github\//, all],
  [/^crates\/[^/]+\/(?:src|tests)\/(?:.*\/)?windows(?:_[^/]*)?(?:\/.*|\.rs)$/, only({ rust: true, windows: true })],
  [/^crates\/[^/]+\/(?:src|tests)\/(?:.*\/)?macos_restricted(?:\/.*|\.rs)$/, only({ macos: true })],
  [/^crates\/[^/]+\/(?:src|tests)\/(?:.*\/)?linux_restricted(?:\/.*|\.rs)$/, only({ rust: true, linux: true })],
  [/^examples\/news-site-consumer\//, only({ linux: true })],
  [/^scripts\/[^/]+\.ps1$/, only({ windows: true })],
  [/^scripts\/(?:install|uninstall)\.sh$/, only({ linux: true, macos: true })],
  [/^tools\/release\/ci_binary\.ts$/, only({ windows: true })],
  [/^docs\/(?:examples|releases)\//, all],
  [/^tools\//, none],
  [/^(?:\.agents|\.claude)\//, none],
  [/^docs\//, none],
  [/^LICENSE$/, none],
  [/\.md$/, none],
];

export function lanesForPath(path: string): Lanes {
  for (const [pattern, lanes] of rules) if (pattern.test(path)) return { ...lanes };
  return { ...all };
}

export function selectCi(paths: string[], { event, draft, fullLabel }: CiEvent): Selection {
  const pullRequest = event === 'pull_request';
  const full = !pullRequest || (!draft && (fullLabel || paths.length === 0));
  const lanes = full ? { ...all } : paths.reduce<Lanes>((selected, path) => {
    const next = lanesForPath(path);
    return { rust: selected.rust || next.rust, linux: selected.linux || next.linux, macos: selected.macos || next.macos, windows: selected.windows || next.windows };
  }, { ...none });
  if (pullRequest && paths.length === 0) Object.assign(lanes, all);
  // Draft pull requests keep the Ubuntu lane and cheap compile checks only.
  const native = { linux: lanes.linux && !(pullRequest && draft), macos: lanes.macos && !(pullRequest && draft), windows: lanes.windows && !(pullRequest && draft) };
  const consumerOs = [native.linux && 'ubuntu-latest', native.windows && 'windows-latest'].filter((os): os is string => Boolean(os));
  return {
    full: full && !(pullRequest && draft),
    rust: lanes.rust,
    msvc: lanes.rust || lanes.windows,
    extended: lanes.rust && !(pullRequest && draft),
    ...native,
    nativeOs: ['ubuntu-latest', ...consumerOs.filter(os => os !== 'ubuntu-latest')],
    consumerOs,
    macosLanes: native.macos,
    // Both ARM release targets build when either Linux or Windows is selected.
    release: native.linux || native.windows,
  };
}

const flag = (name: string, value: string | undefined) => {
  if (value !== 'true' && value !== 'false') throw new Error(`${name} must be true or false`);
  return value === 'true';
};

async function main() {
  const output = process.env.GITHUB_OUTPUT;
  if (!output) throw new Error('GITHUB_OUTPUT is required');
  const event = process.env.CI_EVENT;
  if (!event) throw new Error('CI_EVENT is required');
  const paths = (process.env.CI_CHANGED_PATHS ?? '').split('\n').map(path => path.trim()).filter(Boolean);
  const selected = selectCi(paths, { event, draft: flag('CI_DRAFT', process.env.CI_DRAFT), fullLabel: flag('CI_FULL_LABEL', process.env.CI_FULL_LABEL) });
  const lines = [
    `full=${selected.full}`, `rust=${selected.rust}`, `msvc=${selected.msvc}`, `extended=${selected.extended}`,
    `linux=${selected.linux}`, `macos=${selected.macos}`, `windows=${selected.windows}`,
    `native_os=${JSON.stringify(selected.nativeOs)}`,
    `consumer=${selected.consumerOs.length > 0}`, `consumer_os=${JSON.stringify(selected.consumerOs)}`,
    `macos_lanes=${selected.macosLanes}`,
    `release=${selected.release}`,
  ];
  await appendFile(output, `${lines.join('\n')}\n`);
  console.log(`Changed paths: ${paths.length}`);
  console.log(lines.join('\n'));
}

if (process.argv[1] === fileURLToPath(import.meta.url)) await main();
