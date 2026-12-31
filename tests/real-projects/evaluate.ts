// Real-project evaluation harness: installs ordinary JS/TS projects with npm and Tapid,
// compares the installed dependency graphs, and runs each project's own build/test/start.
// It needs the public npm registry; keep it out of isolated Rust regression tests.
//
// Usage: node --experimental-strip-types tests/real-projects/evaluate.ts \
//          --tapid <binary> [--project <name>]... [--out <dir>] [--modes import,native]
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { arch, platform, release, tmpdir } from "node:os";
import { delimiter, dirname, join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { compare } from "../../scripts/compare-consumer-package-graphs.ts";

type Json = Record<string, any>;
export type Step = {
  name: string;
  status: "pass" | "fail" | "known-gap" | "skipped";
  ms: number;
  detail?: string;
  issue?: string;
};
export type ProjectResult = {
  project: string;
  mode: string;
  steps: Step[];
  graph?: Json;
};

const here = dirname(fileURLToPath(import.meta.url));
export const fixturesDir = join(here, "fixtures");
export const MARKER = "TAPID_REAL_PROJECT_ACCEPTANCE_V1";

// Known gaps are listed per project and step so a failure stays visible but links to
// its owning issue instead of failing the lane. Remove an entry once it is fixed.
export const knownGaps: Record<string, Record<string, string>> = {};

const sha = (path: string) =>
  createHash("sha256").update(readFileSync(path)).digest("hex");

// Windows launches npm, tsc and vite as .cmd shims, which Node refuses to spawn without a
// shell. Fixture scripts contain only plain words, so quoting each word is sufficient.
export function windowsCommand(argv: string[]): string {
  return argv.map((word) => (/^[\w.:\\/=@+-]+$/.test(word) ? word : `"${word}"`)).join(" ");
}

// Windows matches environment names case-insensitively (`Path`) and Node uses the first match,
// so collapse every spelling into one key. POSIX names are exact, so only `PATH` counts there.
export function prependPath(
  env: NodeJS.ProcessEnv,
  dir: string,
  windows = platform() === "win32",
): NodeJS.ProcessEnv {
  const isPath = (name: string) => (windows ? name.toUpperCase() === "PATH" : name === "PATH");
  const keys = Object.keys(env).filter(isPath);
  const current = keys.map((name) => env[name]).find((value) => value !== undefined) ?? "";
  const rest = Object.fromEntries(Object.entries(env).filter(([name]) => !isPath(name)));
  return { ...rest, [keys[0] ?? "PATH"]: `${dir}${delimiter}${current}` };
}

function exec(
  argv: string[],
  cwd: string,
  env: NodeJS.ProcessEnv,
  timeoutMs = 600_000,
): { ok: boolean; output: string } {
  const options = {
    cwd,
    env,
    encoding: "utf8" as const,
    timeout: timeoutMs,
    maxBuffer: 64 * 1024 * 1024,
  };
  const result =
    platform() === "win32"
      ? spawnSync(windowsCommand(argv), { ...options, shell: true })
      : spawnSync(argv[0], argv.slice(1), options);
  const output = `${result.stdout ?? ""}${result.stderr ?? ""}`;
  return { ok: result.status === 0, output: output.trim() };
}

function tail(text: string, lines = 25): string {
  const all = text.split("\n");
  return all.slice(-lines).join("\n");
}

class Run {
  steps: Step[] = [];
  project: string;
  mode: string;
  constructor(project: string, mode: string) {
    this.project = project;
    this.mode = mode;
  }
  step(name: string, body: () => string | void): boolean {
    const start = Date.now();
    const gap = knownGaps[this.project]?.[`${this.mode}:${name}`];
    try {
      const detail = body() || undefined;
      this.steps.push({ name, status: "pass", ms: Date.now() - start, detail });
      return true;
    } catch (error) {
      const detail = tail(String((error as Error).message ?? error));
      this.steps.push({
        name,
        status: gap ? "known-gap" : "fail",
        ms: Date.now() - start,
        detail,
        issue: gap,
      });
      return Boolean(gap) && false;
    }
  }
  skip(name: string, why: string) {
    this.steps.push({ name, status: "skipped", ms: 0, detail: why });
  }
}

function must(
  argv: string[],
  cwd: string,
  env: NodeJS.ProcessEnv,
  timeoutMs?: number,
): string {
  const { ok, output } = exec(argv, cwd, env, timeoutMs);
  if (!ok) throw new Error(`${argv.join(" ")}\n${output}`);
  return output;
}

// Fixture scripts use only `&&`, plain words and double quotes, so they run without a shell.
export function parseScript(script: string): string[][] {
  return script.split("&&").map((part) => {
    const words = [...part.trim().matchAll(/"([^"]*)"|(\S+)/g)];
    return words.map((match) => match[1] ?? match[2]);
  });
}

function mustScript(
  script: string,
  cwd: string,
  env: NodeJS.ProcessEnv,
): string {
  const outputs = parseScript(script).map((argv) => must(argv, cwd, env));
  return outputs.join("\n");
}

function copyProject(name: string, destination: string, withNpmLock: boolean) {
  cpSync(join(fixturesDir, name), destination, {
    recursive: true,
    filter: (source) =>
      !/[\\/](node_modules|dist|\.tmp)([\\/]|$)/.test(source) &&
      (withNpmLock || !/package-lock\.json$/.test(source)),
  });
}

// Runs a root script the way `tapid run` would resolve tools (project-local bins first),
// without containment. Containment is evidenced separately by the runner suites.
function runScript(
  root: string,
  script: string,
  env: NodeJS.ProcessEnv,
): string {
  const bin = join(root, "node_modules", ".bin");
  return mustScript(scriptCommand(root, script), root, prependPath(env, bin));
}

function scriptCommand(root: string, script: string): string {
  const manifest = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
  const command = manifest.scripts?.[script];
  if (!command) throw new Error(`no ${script} script in ${root}`);
  return command;
}

async function startAndProbe(
  root: string,
  env: NodeJS.ProcessEnv,
): Promise<string> {
  const manifest = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
  const command = manifest.scripts.start as string;
  const port = String(30000 + Math.floor(Math.random() * 20000));
  const bin = join(root, "node_modules", ".bin");
  const [program, ...args] = parseScript(command)[0];
  const child = spawn(program, args, {
    cwd: root,
    env: { ...prependPath(env, bin), PORT: port },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let log = "";
  child.stdout.on("data", (chunk) => (log += chunk));
  child.stderr.on("data", (chunk) => (log += chunk));
  const exited = new Promise<number | null>((done) =>
    child.on("close", (code) => done(code)),
  );
  try {
    for (let attempt = 0; attempt < 30; attempt++) {
      if (log.includes(MARKER)) return `marker on stdout`;
      try {
        const response = await fetch(`http://127.0.0.1:${port}/acceptance`);
        if ((await response.text()).includes(MARKER)) return `marker over HTTP`;
      } catch {
        /* not listening yet */
      }
      const settled = await Promise.race([
        exited,
        new Promise((r) => setTimeout(() => r("wait"), 1000)),
      ]);
      if (settled !== "wait") {
        if (log.includes(MARKER)) return `marker on stdout`;
        throw new Error(`start exited ${settled} without marker\n${log}`);
      }
    }
    throw new Error(`no acceptance marker within 30s\n${log}`);
  } finally {
    child.kill();
  }
}

// Installed name@version pairs across every node_modules tree, following links once.
export function installedPairs(root: string): Set<string> {
  const pairs = new Set<string>();
  const seen = new Set<string>();
  const visit = (dir: string) => {
    let real: string;
    try {
      real = realpathSync(dir);
    } catch {
      return;
    }
    if (seen.has(real)) return;
    seen.add(real);
    const manifest = join(real, "package.json");
    if (existsSync(manifest) && real.includes(`${sep}node_modules${sep}`))
      try {
        const { name, version } = JSON.parse(readFileSync(manifest, "utf8"));
        if (name && version) pairs.add(`${name}@${version}`);
      } catch {
        /* not a package */
      }
    for (const entry of readdirSync(real, { withFileTypes: true })) {
      if (entry.name === ".bin" || entry.name === ".package-lock.json") continue;
      const child = join(real, entry.name);
      if (entry.name === "node_modules" || real.endsWith(`${sep}node_modules`) || entry.name.startsWith("@"))
        visit(child);
    }
  };
  const walkMembers = (dir: string) => {
    visit(join(dir, "node_modules"));
    const packages = join(dir, "packages");
    if (existsSync(packages))
      for (const member of readdirSync(packages)) walkMembers(join(packages, member));
  };
  walkMembers(root);
  return pairs;
}

function graphCompare(run: Run, npmRoot: string, tapidRoot: string, out: Json) {
  const manifest = JSON.parse(readFileSync(join(tapidRoot, "package.json"), "utf8"));
  if (manifest.workspaces) {
    // The shared comparator reads registry sources for every package and rejects local
    // workspace links, so workspace parity is the set of installed name@version pairs.
    run.step("graph parity vs npm (installed name@version sets, workspaces)", () => {
      const npm = installedPairs(npmRoot);
      const tapid = installedPairs(tapidRoot);
      const npmOnly = [...npm].filter((p) => !tapid.has(p)).sort();
      const tapidOnly = [...tapid].filter((p) => !npm.has(p)).sort();
      if (npmOnly.length || tapidOnly.length)
        throw new Error(`npm only: ${npmOnly.join(", ")}\ntapid only: ${tapidOnly.join(", ")}`);
      return `${npm.size} identical name@version pairs`;
    });
    return;
  }
  run.step("graph parity vs npm", () => {
    const { report, text, code } = compare(npmRoot, tapidRoot);
    out.graph = report;
    out.graphText = text;
    if (code !== 0) throw new Error(tail(text, 60));
    return `npm ${report.counts.npmReachablePackages} / tapid ${report.counts.tapidReachablePackages} reachable packages, no differences`;
  });
}

export async function evaluate(
  project: string,
  mode: "import" | "native",
  tapid: string,
  work: string,
  baseEnv: NodeJS.ProcessEnv,
): Promise<ProjectResult & { graphText?: string }> {
  const run = new Run(project, mode);
  const out: Json = {};
  const root = join(work, `${project}-${mode}`);
  const npmRoot = join(work, `${project}-${mode}-npm`);
  const home = join(work, `${project}-${mode}-home`);
  mkdirSync(home, { recursive: true });
  const env = {
    ...baseEnv,
    HOME: home,
    USERPROFILE: home,
    XDG_CACHE_HOME: join(home, "cache"),
    XDG_DATA_HOME: join(home, "data"),
    XDG_CONFIG_HOME: join(home, "config"),
    CI: "1",
    NO_COLOR: "1",
  };
  const T = tapid;

  // npm baseline. Scripts are disabled on both sides so the comparison covers the same work.
  copyProject(project, npmRoot, mode === "import");
  const npmOk = run.step("npm baseline install", () => {
    const command =
      mode === "import"
        ? ["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"]
        : ["npm", "install", "--ignore-scripts", "--no-audit", "--no-fund", "--lockfile-version=3"];
    must(command, npmRoot, env);
  });
  if (npmOk) {
    run.step("npm baseline build", () => void runScript(npmRoot, "build", env));
    run.step("npm baseline test", () => void runScript(npmRoot, "test", env));
  }

  copyProject(project, root, mode === "import");
  const manifestBefore = sha(join(root, "package.json"));
  const npmLockBefore =
    mode === "import" ? sha(join(root, "package-lock.json")) : "";

  let installed: boolean;
  if (mode === "import") {
    const imported = run.step("tapid import-package-lock", () => {
      must([T, "import-package-lock", "./package-lock.json"], root, env);
      must([T, "lock", "verify"], root, env);
    });
    installed =
      imported &&
      run.step("tapid install --frozen", () => {
        must([T, "install", "--frozen"], root, env);
      });
  } else {
    installed = run.step("tapid install (native resolution)", () => {
      // Parity with the npm baseline needs the newest matching versions. The default
      // 24 hour release-age cooldown would make this lane depend on the day it runs,
      // and unattended flags cannot weaken the policy, so the fixture opts out in the file.
      writeFileSync(join(root, "tapid.toml"), '[policy.release-age]\nmode = "off"\n');
      must([T, "install"], root, env);
    });
  }
  if (installed) {
    run.step("replay: frozen, then offline frozen, lock unchanged", () => {
      const lock = sha(join(root, "tapid.lock"));
      must([T, "install", "--frozen"], root, env);
      must([T, "install", "--offline", "--frozen"], root, env);
      if (sha(join(root, "tapid.lock")) !== lock)
        throw new Error("tapid.lock changed during replay");
    });
    if (npmOk) {
      // The shared comparator cannot read workspace links, so workspaces compare installed
      // name@version sets in both modes instead of the informational graph drift report.
      const workspaces = Boolean(JSON.parse(readFileSync(join(root, "package.json"), "utf8")).workspaces);
      if (mode === "import" || workspaces) graphCompare(run, npmRoot, root, out);
      else
        run.step("graph drift vs fresh npm resolution (informational)", () => {
          const { report, text } = compare(npmRoot, root);
          out.graph = report;
          out.graphText = text;
          const names = (rows: Json[]) =>
            rows.map((r) => `${r.name}@${r.version}`);
          const only = report.packages ?? {};
          return `reachable npm ${report.counts.npmReachablePackages} / tapid ${report.counts.tapidReachablePackages}; ${tail(text, 6).replace(/\n/g, " | ")}${names(only.npmOnly ?? []).length ? "" : ""}`;
        });
    }
    run.step("app build via Tapid tree", () => void runScript(root, "build", env));
    run.step("app test via Tapid tree", () => void runScript(root, "test", env));
    const started = Date.now();
    try {
      const detail = await startAndProbe(root, env);
      run.steps.push({
        name: "app start via Tapid tree",
        status: "pass",
        ms: Date.now() - started,
        detail,
      });
    } catch (error) {
      run.steps.push({
        name: "app start via Tapid tree",
        status: "fail",
        ms: Date.now() - started,
        detail: tail(String((error as Error).message)),
      });
    }

    if (mode === "import") {
      // Dependency maintenance, then rollback to the retained npm path.
      const manifestPath = join(root, "package.json");
      const original = readFileSync(manifestPath, "utf8");
      let reordered = false;
      run.step("maintenance: tapid add then remove is-number", () => {
        must([T, "add", "is-number@7.0.0", "--project-dir", "."], root, env);
        const added = JSON.parse(readFileSync(manifestPath, "utf8"));
        if (added.dependencies?.["is-number"] === undefined)
          throw new Error("is-number missing from package.json after add");
        must([T, "remove", "is-number", "--project-dir", "."], root, env);
        const removed = JSON.parse(readFileSync(manifestPath, "utf8"));
        const canonical = (value: unknown): string =>
          JSON.stringify(value, (_k, v) =>
            v && typeof v === "object" && !Array.isArray(v)
              ? Object.fromEntries(Object.entries(v).sort(([a], [b]) => (a < b ? -1 : 1)))
              : v,
          );
        if (canonical(removed) !== canonical(JSON.parse(original)))
          throw new Error("package.json differs from original after remove");
        reordered = JSON.stringify(removed) !== JSON.stringify(JSON.parse(original));
        must([T, "install", "--frozen"], root, env);
        return reordered ? "package.json restored semantically; Tapid rewrote key order" : "package.json restored exactly";
      });
      run.step("maintenance: tapid update keeps the app working", () => {
        must([T, "update"], root, env);
        runScript(root, "test", env);
      });
      run.step("rollback: npm lock untouched, npm ci restores app", () => {
        if (sha(join(root, "package-lock.json")) !== npmLockBefore)
          throw new Error("package-lock.json changed while Tapid managed the project");
        writeFileSync(manifestPath, original);
        if (sha(manifestPath) !== manifestBefore)
          throw new Error("could not restore package.json");
        const keep = join(work, `${project}-${mode}-tapid-tree`);
        cpSync(join(root, "node_modules"), keep, { recursive: true, verbatimSymlinks: true });
        rmSync(join(root, "node_modules"), { recursive: true, force: true });
        must(["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"], root, env);
        runScript(root, "build", env);
        runScript(root, "test", env);
      });
    }
  } else {
    for (const name of ["replay", "graph parity", "app build", "app test", "app start"])
      run.skip(name, "install did not succeed");
  }
  return { project, mode, steps: run.steps, graph: out.graph, graphText: out.graphText };
}

export function markdown(results: ProjectResult[], meta: Json): string {
  const lines = [
    "# Real-project evaluation",
    "",
    `Tapid ${meta.tapidVersion} (${meta.tapidSha256.slice(0, 16)}…), Node ${meta.node}, npm ${meta.npm}, ${meta.os}`,
    "",
    "| Project | Mode | Pass | Fail | Known gap | Skipped |",
    "|---|---|---|---|---|---|",
  ];
  const count = (r: ProjectResult, s: Step["status"]) =>
    r.steps.filter((x) => x.status === s).length;
  for (const r of results)
    lines.push(
      `| ${r.project} | ${r.mode} | ${count(r, "pass")} | ${count(r, "fail")} | ${count(r, "known-gap")} | ${count(r, "skipped")} |`,
    );
  for (const r of results) {
    lines.push("", `## ${r.project} (${r.mode})`, "", "| Step | Result | Seconds | Detail |", "|---|---|---|---|");
    for (const s of r.steps)
      lines.push(
        `| ${s.name} | ${s.status}${s.issue ? ` (${s.issue})` : ""} | ${(s.ms / 1000).toFixed(1)} | ${(s.detail ?? "").split("\n")[0].replace(/[\\|]/g, (c) => `\\${c}`).slice(0, 160)} |`,
      );
  }
  return lines.join("\n") + "\n";
}

async function main(): Promise<number> {
  const { values } = parseArgs({
    options: {
      tapid: { type: "string" },
      project: { type: "string", multiple: true },
      out: { type: "string" },
      modes: { type: "string", default: "import,native" },
    },
  });
  if (!values.tapid) throw new Error("--tapid <binary> is required");
  const tapid = resolve(values.tapid);
  const all = readdirSync(fixturesDir, { withFileTypes: true })
    .filter((d) => d.isDirectory())
    .map((d) => d.name)
    .sort();
  const projects = values.project?.length ? values.project : all;
  const modes = values.modes!.split(",") as ("import" | "native")[];
  const work = mkdtempSync(join(tmpdir(), "tapid-real-projects-"));
  const out = resolve(values.out ?? mkdtempSync(join(tmpdir(), "tapid-real-projects-results-")));
  mkdirSync(out, { recursive: true });
  const results: (ProjectResult & { graphText?: string })[] = [];
  for (const project of projects)
    for (const mode of modes) {
      console.error(`== ${project} (${mode})`);
      results.push(await evaluate(project, mode, tapid, work, process.env));
    }
  const meta = {
    tapidVersion: must([tapid, "--version"], work, process.env),
    tapidSha256: sha(tapid),
    node: process.version,
    npm: must(["npm", "--version"], work, process.env),
    os: `${platform()} ${release()} ${arch()}`,
  };
  writeFileSync(
    join(out, "results.json"),
    JSON.stringify({ schemaVersion: 1, meta, results: results.map(({ graphText, ...r }) => r) }, null, 2) + "\n",
  );
  for (const r of results)
    if (r.graphText) writeFileSync(join(out, `${r.project}-${r.mode}-graph.txt`), r.graphText);
  const report = markdown(results, meta);
  writeFileSync(join(out, "report.md"), report);
  process.stdout.write(report);
  if (process.env.GITHUB_STEP_SUMMARY)
    writeFileSync(process.env.GITHUB_STEP_SUMMARY, report, { flag: "a" });
  rmSync(work, { recursive: true, force: true, maxRetries: 3 });
  const failed = results.some((r) => r.steps.some((s) => s.status === "fail"));
  return failed ? 1 : 0;
}

if (process.argv[1] && import.meta.url === new URL(`file://${resolve(process.argv[1])}`).href)
  main().then(
    (code) => (process.exitCode = code),
    (error) => {
      console.error(error);
      process.exitCode = 2;
    },
  );
