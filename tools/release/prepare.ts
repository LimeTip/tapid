import { readRegularFile } from "./regular_file.ts";
import { compareStableVersions, stableVersionParts } from "./versions.ts";
import { execFile } from "node:child_process";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { promisify } from "node:util";
import { pathToFileURL } from "node:url";
import { findCargoLockfiles, planPublication, registryState } from "./publish.ts";
import type { CargoMetadata, Package, RegistryLookup } from "./publish.ts";
import { releaseVersion } from "./release.ts";

const execFileAsync = promisify(execFile);
type Run = (command: string, args: string[]) => Promise<string>;
type History = { sha: string; title: string; pr?: number };

function stable(version: string): bigint[] {
  releaseVersion(`v${version}`, version);
  return stableVersionParts(version)!;
}

function newer(version: string, baseline: string): boolean {
  stable(version); stable(baseline);
  return compareStableVersions(version, baseline)! > 0;
}

export function nextProductVersion(current: string, requested: string, baseline: string = current): string {
  const [major, minor, patch] = stable(baseline);
  if (newer(baseline, current)) throw new Error("main product version must not be older than the public release baseline");
  const version = requested || (newer(current, baseline) ? current : `${major}.${minor}.${patch + 1n}`);
  if (!newer(version, baseline) || newer(current, version)) throw new Error("product version must be newer than the public baseline and not older than main");
  return version;
}

export async function refreshLockfiles(lockfiles: string[], run: Run): Promise<void> {
  for (const lock of [...lockfiles].sort()) {
    if (!/^(?:[A-Za-z0-9_-]+\/)*Cargo\.lock$/.test(lock)) throw new Error(`unsafe lockfile path: ${lock}`);
    const manifest = lock.replace(/Cargo\.lock$/, "Cargo.toml");
    await run("cargo", ["update", "--workspace", "--manifest-path", manifest]);
    await run("cargo", ["metadata", "--no-deps", "--format-version", "1", "--locked", "--manifest-path", manifest]);
  }
}

function markdown(text: string): string {
  return text.replace(/[\r\n\t]/g, " ").replace(/[\\`*_{}\[\]()<>|]/g, (character) => `\\${character}`);
}

export function preparationFiles(version: string, baseline: string, preparedFrom: string, packages: Package[], history: History[]) {
  const previous = baseline.replace(/^v/, "");
  releaseVersion(baseline, previous);
  if (!newer(version, previous)) throw new Error("release baseline must be older than the product version");
  if (!/^[a-f0-9]{40}$/.test(preparedFrom)) throw new Error("preparation source must be a commit SHA");
  if (packages.find((pkg) => pkg.name === "tapid")?.version !== version) throw new Error("publication plan must contain the product version");
  const names = new Set<string>();
  for (const pkg of packages) {
    stable(pkg.version);
    if (!/^[a-z][a-z0-9_-]*$/.test(pkg.name) || names.has(pkg.name)) throw new Error("invalid or duplicate planned package");
    names.add(pkg.name);
  }
  const notesPath = `docs/releases/${version}.md`;
  const commits = history.map(({ sha, title, pr }) => {
    if (!/^[a-f0-9]{40}$/.test(sha) || (pr !== undefined && (!Number.isSafeInteger(pr) || pr < 1))) throw new Error("invalid release history");
    const link = pr ? `https://github.com/LimeTip/tapid/pull/${pr}` : `https://github.com/LimeTip/tapid/commit/${sha}`;
    return `- ${markdown(title)} ([${pr ? `#${pr}` : sha.slice(0, 8)}](${link}))`;
  });
  const notes = [`# Tapid ${version}`, "", `Changes since ${baseline}. Reviewed source notes; publication and platform verification are reported by the release workflow.`, "", "## Changes", "", ...commits, "", "## Platform notes", "", "The macOS Apple Silicon archive, when this release includes it, is cross-compiled on Linux. It is checked for architecture, ad-hoc signature, minimum macOS version and imported libraries, but it was not run on Apple Silicon before release. The signed release record covers it exactly like the other archives.", "", "## Package versions", "", "| Package | Version |", "| --- | --- |", ...packages.map((pkg) => `| \`${pkg.name}\` | \`${pkg.version}\` |`), "", "Supporting crates retain independent versions. The table includes only the planned missing crates.io versions.", ""].join("\n");
  return { notesPath, notes, intent: `${JSON.stringify({ schema: "tapid-release-intent-v1", version, baseline, prepared_from: preparedFrom, notes: notesPath, packages }, null, 2)}\n` };
}

async function validateExistingNotes(notesPath: string): Promise<void> {
  if (!(await readRegularFile(notesPath))?.toString("utf8").trim()) {
    throw new Error(`existing release notes must be a nonempty regular file: ${notesPath}`);
  }
}

export async function prepareRelease(requested: string, baseline: string, options: { directory?: string; run?: Run; lookup?: RegistryLookup } = {}): Promise<void> {
  const directory = options.directory ?? process.cwd();
  const run: Run = options.run ?? (async (command, args) => (await execFileAsync(command, args, { cwd: directory, encoding: "utf8", maxBuffer: 16 * 1024 * 1024 })).stdout.trim());
  const metadata = async () => JSON.parse(await run("cargo", ["metadata", "--no-deps", "--format-version", "1", "--locked"])) as CargoMetadata;
  const before = await metadata();
  const current = before.packages.find((pkg) => pkg.name === "tapid")?.version;
  if (!current) throw new Error("workspace metadata must contain the tapid product version");
  const previous = baseline.replace(/^v/, "");
  releaseVersion(baseline, previous);
  const version = nextProductVersion(current, requested, previous);
  if (await run("git", ["status", "--porcelain"])) throw new Error("preparation requires a clean checkout");
  const preparedFrom = await run("git", ["rev-parse", "HEAD"]);
  if (await run("git", ["cat-file", "-t", `refs/tags/${baseline}`]) !== "tag") throw new Error("baseline must be an annotated tag");
  await run("git", ["merge-base", "--is-ancestor", `refs/tags/${baseline}^{commit}`, "HEAD"]);
  const notesPath = join(directory, `docs/releases/${version}.md`);
  try {
    await validateExistingNotes(notesPath);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
  await run("release-plz", ["update"]);
  const proposed = (await metadata()).packages.find((pkg) => pkg.name === "tapid")?.version;
  if (!proposed || newer(proposed, version)) throw new Error(`version analysis requires ${proposed}; prepare again with that explicit product version`);
  // set-version updates a changelog even when changelog_update=false. Supply a
  // disposable changelog so the tool still owns every Cargo version edit.
  const scratch = await mkdtemp(join(tmpdir(), "tapid-release-version-"));
  try {
    const changelog = join(scratch, "CHANGELOG.md");
    const config = join(scratch, "release-plz.toml");
    await writeFile(changelog, `# Changelog\n\n## [${proposed}]\n\nPrepared release.\n`);
    await writeFile(config, `[[package]]\nname = "tapid"\nchangelog_path = ${JSON.stringify(changelog)}\n`);
    await run("release-plz", ["set-version", `tapid@${version}`, "--config", config]);
  } finally { await rm(scratch, { recursive: true, force: true }); }
  const lockfiles = await findCargoLockfiles(directory);
  await refreshLockfiles(lockfiles, run);
  const plan = await planPublication({ ...(await metadata()), lockfiles }, options.lookup ?? registryState);
  if (plan.blockers.length) throw new Error(`release preparation blocked:\n${plan.blockers.join("\n")}`);
  const log = await run("git", ["log", "--reverse", "--format=%H%x09%s", `${baseline}..HEAD`]);
  const history = log ? log.split("\n").map((line) => {
    const [sha, ...titleParts] = line.split("\t");
    const title = titleParts.join(" ");
    const number = /\(#([1-9][0-9]*)\)$/.exec(title);
    return { sha, title, ...(number ? { pr: Number(number[1]) } : {}) };
  }) : [];
  if (!history.length) throw new Error("no commits since the baseline release");
  const files = preparationFiles(version, baseline, preparedFrom, plan.packages, history);
  await mkdir(join(directory, dirname(files.notesPath)), { recursive: true });
  try {
    await writeFile(notesPath, files.notes, { flag: "wx" });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
    await validateExistingNotes(notesPath);
  }
  await writeFile(join(directory, "docs/releases/intent.json"), files.intent);
  await writeFile(join(directory, "release-preparation.json"), `${JSON.stringify({ version, baseline, packages: plan.packages, notes: files.notesPath }, null, 2)}\n`);
  console.log(`Prepared Tapid ${version}: ${plan.packages.length} package versions`);
}

type ReviewedDocumentation = { contracts: string; prose: string; guide: string };

function replaceExactly(text: string, anchor: string | RegExp, replacement: string, expected: number, description: string): string {
  const pattern = typeof anchor === "string" ? anchor : new RegExp(anchor.source, anchor.flags.includes("g") ? anchor.flags : `${anchor.flags}g`);
  const count = typeof pattern === "string" ? text.split(pattern).length - 1 : [...text.matchAll(pattern)].length;
  if (count !== expected) throw new Error(`release documentation anchor not found ${expected} time(s) (${count}): ${description}`);
  return text.replaceAll(pattern, () => replacement);
}

/** An unpublished version that main already carries is prepared again unchanged, but only if every reviewed place already names it. */
function assertReviewed(next: string, files: ReviewedDocumentation): ReviewedDocumentation {
  const count = (text: string, part: string) => text.split(part).length - 1;
  const complete = count(files.contracts, `"${next}": {"exit_code": 0}}`) === 2
    && count(files.contracts, `"${next}"]`) === 1
    && files.contracts.includes(`and ${next} have reviewed`)
    && count(files.prose, `"${next}"]`) === 1
    && count(files.prose, ` and ${next}`) === 2
    && files.guide.includes(`CLI source version ${next.slice(1)},`);
  if (!complete) throw new Error(`release documentation reviews ${next} incompletely`);
  return files;
}

/**
 * The upgrade journey and agent guide name each released version explicitly, so
 * release preflight refuses a version nobody reviewed. Extending those lists is
 * the same mechanical edit for every release. A missing anchor fails
 * preparation rather than leaving the release pull request to fail in CI.
 */
export function reviewReleaseDocumentation(version: string, files: ReviewedDocumentation): ReviewedDocumentation {
  const next = `v${version}`;
  stable(version);
  const contracts = JSON.parse(files.contracts) as { capabilities?: { id: string; expected_releases?: string[] }[] };
  const expected = contracts.capabilities?.find((entry) => entry.id === "self-upgrade")?.expected_releases;
  const latest = expected?.at(-1);
  if (!latest) throw new Error("release documentation needs the self-upgrade expected_releases list");
  if (latest === next) return assertReviewed(next, files);
  if (!newer(version, latest.replace(/^v/, ""))) throw new Error(`release documentation already reviews ${latest}, which is newer than ${next}`);
  const entry = `"${latest}": {"exit_code": 0}}`;
  let text = replaceExactly(files.contracts, entry, `"${latest}": {"exit_code": 0}, "${next}": {"exit_code": 0}}`, 2, "upgrade release expectations");
  text = replaceExactly(text, `"${latest}"]`, `"${latest}", "${next}"]`, 1, "self-upgrade expected_releases");
  text = replaceExactly(text, ` and ${latest} have reviewed`, `, ${latest} and ${next} have reviewed`, 1, "self-upgrade boundary");
  let prose = replaceExactly(files.prose, `"${latest}"]`, `"${latest}", "${next}"]`, 1, "documentation expected_releases");
  prose = replaceExactly(prose, new RegExp(` and ${latest.replaceAll(".", "\\.")}(?=\\. The published| source tags)`, "g"), `, ${latest} and ${next}`, 2, "documentation journey versions");
  const guide = replaceExactly(files.guide, /CLI source version \d+\.\d+\.\d+,/, `CLI source version ${version},`, 1, "agent guide version");
  return { contracts: text, prose, guide };
}

export async function reviewDocumentationFiles(directory: string, version: string): Promise<void> {
  const paths = { contracts: "docs/examples/contracts.json", prose: "docs/documentation-contracts.md", guide: "docs/agent-guide.md" } as const;
  const current = Object.fromEntries(await Promise.all(Object.entries(paths).map(async ([key, path]) => [key, await readFile(join(directory, path), "utf8")]))) as ReviewedDocumentation;
  const reviewed = reviewReleaseDocumentation(version, current);
  await Promise.all(Object.entries(paths).map(([key, path]) => writeFile(join(directory, path), reviewed[key as keyof ReviewedDocumentation])));
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  const [command, ...args] = process.argv.slice(2);
  if (command !== "prepare" || args.length !== 2) throw new Error("usage: prepare.ts prepare VERSION_OR_EMPTY BASELINE_TAG");
  await prepareRelease(args[0], args[1]);
  const prepared = JSON.parse(await readFile("release-preparation.json", "utf8")) as { version: string };
  await reviewDocumentationFiles(process.cwd(), prepared.version);
}
