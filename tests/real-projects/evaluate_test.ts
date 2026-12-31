// Offline checks for the real-project fixtures and report. The networked run is
// tests/real-projects/evaluate.ts, driven by .github/workflows/real-projects.yml.
import assert from "node:assert/strict";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { delimiter, join } from "node:path";
import test from "node:test";
import { fixturesDir, knownGaps, markdown, parseScript, prependPath, windowsCommand } from "./evaluate.ts";

const projects = readdirSync(fixturesDir, { withFileTypes: true })
  .filter((entry) => entry.isDirectory())
  .map((entry) => entry.name);
const read = (...parts: string[]) => JSON.parse(readFileSync(join(fixturesDir, ...parts), "utf8"));
const exact = /^\d+\.\d+\.\d+$/;

test("the corpus covers a service, a frontend, a bundler and a workspace", () => {
  assert.deepEqual(projects.sort(), ["express-service", "react-ts-app", "vite-react-ts", "workspace-conflicts"]);
});

for (const project of projects) {
  test(`${project} pins exact dependencies and commits an npm v3 lock`, () => {
    const manifest = read(project, "package.json");
    for (const field of ["dependencies", "devDependencies"])
      for (const [name, range] of Object.entries<string>(manifest[field] ?? {}))
        assert.match(range, exact, `${project} ${field}.${name}`);
    const lock = read(project, "package-lock.json");
    assert.equal(lock.lockfileVersion, 3);
    for (const script of ["build", "test", "start"]) assert.ok(manifest.scripts[script], `${project} script ${script}`);
    for (const [path, entry] of Object.entries<any>(lock.packages))
      if (path.includes("node_modules/") && !entry.link)
        assert.match(entry.resolved, /^https:\/\/registry\.npmjs\.org\//, path);
  });
}

test("workspace members select conflicting versions of one dependency", () => {
  const api = read("workspace-conflicts", "packages/api/package.json").dependencies.semver;
  const web = read("workspace-conflicts", "packages/web/package.json").dependencies.semver;
  const root = read("workspace-conflicts", "package.json").devDependencies.semver;
  assert.equal(new Set([api, web, root]).size, 3);
});

test("known gaps name a project, a mode:step and an issue or an explicit unfiled note", () => {
  for (const [project, gaps] of Object.entries(knownGaps)) {
    assert.ok(existsSync(join(fixturesDir, project)), project);
    for (const [step, issue] of Object.entries(gaps)) {
      assert.match(step, /^(import|native):/);
      assert.match(issue, /^(#\d+|unfiled: .+)$/);
    }
  }
});

test("the report lists counts and every step with its result", () => {
  const text = markdown(
    [{ project: "p", mode: "import", steps: [
      { name: "a", status: "pass", ms: 1500 },
      { name: "b", status: "known-gap", ms: 10, issue: "#230", detail: "x | y" },
    ] }],
    { tapidVersion: "tapid 1.2.3", tapidSha256: "a".repeat(64), node: "v22", npm: "10", os: "linux" },
  );
  assert.match(text, /\| p \| import \| 1 \| 0 \| 1 \| 0 \|/);
  assert.match(text, /\| b \| known-gap \(#230\) \| 0\.0 \| x \\\| y \|/);
});

test("every fixture script parses into plain commands without shell syntax", () => {
  assert.deepEqual(parseScript('tsc --noEmit && vite build'), [['tsc', '--noEmit'], ['vite', 'build']]);
  assert.deepEqual(parseScript('node --test "test/*.test.js"'), [['node', '--test', 'test/*.test.js']]);
  for (const project of projects) {
    const scripts = read(project, "package.json").scripts;
    for (const [name, script] of Object.entries<string>(scripts))
      assert.doesNotMatch(script, /[|;<>$`]|\|\|/, `${project} ${name}`);
  }
});

test("windows commands quote words that cmd.exe would split or expand", () => {
  assert.equal(
    windowsCommand(["node", "--test", "test/*.test.js"]),
    'node --test "test/*.test.js"',
  );
  assert.equal(
    windowsCommand(["C:\\Users\\runner work\\tapid.exe", "--version"]),
    '"C:\\Users\\runner work\\tapid.exe" --version',
  );
  assert.equal(windowsCommand(["C:\\a\\tapid.exe", "install"]), "C:\\a\\tapid.exe install");
});

test("prepending a tool directory selects the PATH spelling the platform uses", () => {
  assert.deepEqual(prependPath({ Path: "C:\\bin" }, "D:\\tools", true), { Path: `D:\\tools${delimiter}C:\\bin` });
  assert.deepEqual(prependPath({ Path: "/a", PATH: "/b" }, "/tools", true), { Path: `/tools${delimiter}/a` });
  assert.deepEqual(prependPath({ Path: "/decoy", PATH: "/bin" }, "/tools", false), {
    Path: "/decoy",
    PATH: `/tools${delimiter}/bin`,
  });
  assert.deepEqual(prependPath({}, "/tools", false), { PATH: `/tools${delimiter}` });
});
