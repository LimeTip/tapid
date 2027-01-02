import { strict as assert } from "node:assert";
import { execFileSync } from "node:child_process";
import { mkdir, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { readRegularFile } from "./regular_file.ts";

test("only regular files are read", async () => {
  const root = await mkdtemp(join(tmpdir(), "tapid-regular-file-"));
  try {
    const file = join(root, "file");
    await writeFile(file, "contents");
    assert.equal((await readRegularFile(file))?.toString(), "contents");
    await mkdir(join(root, "directory"));
    assert.equal(await readRegularFile(join(root, "directory")), null);
    await assert.rejects(readRegularFile(join(root, "missing")), { code: "ENOENT" });
    if (process.platform === "win32") return;
    await symlink(file, join(root, "link"));
    assert.equal(await readRegularFile(join(root, "link")), null);
    await symlink(join(root, "missing"), join(root, "dangling"));
    assert.equal(await readRegularFile(join(root, "dangling")), null);
    execFileSync("mkfifo", [join(root, "pipe")]);
    assert.equal(await readRegularFile(join(root, "pipe")), null);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
