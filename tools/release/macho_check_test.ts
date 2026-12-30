import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { ALLOWED_DYLIBS, SANDBOX_SYMBOLS, inspectMacho } from "./macho_check.ts";

// Written out here, not taken from the production allowlist, so dropping a supported library from it fails a test.
const KNOWN_GOOD_LIBRARIES = ["/usr/lib/libSystem.B.dylib", "/usr/lib/libiconv.2.dylib", "/usr/lib/libcharset.1.dylib", "/usr/lib/libsandbox.1.dylib"];

type Options = { cpu?: number; minos?: number; platform?: number; dylibs?: string[]; symbols?: string[]; signature?: "adhoc" | "none" | "certificate" | "unsigned-directory"; rpath?: boolean; dylinker?: string };

function pad(bytes: Buffer, multiple: number): Buffer {
  const length = Math.ceil(bytes.length / multiple) * multiple;
  return Buffer.concat([bytes, Buffer.alloc(length - bytes.length)]);
}

function u32(...values: number[]): Buffer {
  const out = Buffer.alloc(values.length * 4);
  values.forEach((value, index) => out.writeUInt32LE(value >>> 0, index * 4));
  return out;
}

/** A load command whose string starts at `stringOffset` bytes into the command. */
function stringCommand(cmd: number, stringOffset: number, text: string): Buffer {
  const fixed = Buffer.alloc(stringOffset);
  fixed.writeUInt32LE(cmd, 0);
  fixed.writeUInt32LE(stringOffset, 8);
  const body = pad(Buffer.concat([fixed, Buffer.from(`${text}\0`)]), 8);
  body.writeUInt32LE(body.length, 4);
  return body;
}

/** A minimal but structurally valid arm64 executable; options break one property at a time. */
function macho(options: Options = {}): Buffer {
  const dylibs = options.dylibs ?? [...KNOWN_GOOD_LIBRARIES];
  const symbols = options.symbols ?? [...SANDBOX_SYMBOLS];
  const commands: Buffer[] = [stringCommand(0xe, 12, options.dylinker ?? "/usr/lib/dyld")];
  for (const name of dylibs) commands.push(stringCommand(0xc, 24, name));
  commands.push(u32(0x32, 24, options.platform ?? 1, options.minos ?? 11 << 16, 27 << 16, 0));
  if (options.rpath) commands.push(stringCommand(0x8000001c, 12, "@loader_path"));
  const symtabAt = commands.length;
  commands.push(Buffer.alloc(24));
  const signatureAt = options.signature === "none" ? -1 : commands.length;
  if (signatureAt >= 0) commands.push(Buffer.alloc(16));
  const commandsSize = commands.reduce((sum, command) => sum + command.length, 0);
  const headerSize = 32 + commandsSize;

  const strings = Buffer.from(`\0${symbols.join("\0")}\0`);
  const nlist = Buffer.alloc(symbols.length * 16);
  let strx = 1;
  symbols.forEach((name, index) => {
    nlist.writeUInt32LE(strx, index * 16);
    nlist.writeUInt8(0x01, index * 16 + 4); // N_EXT, undefined
    strx += name.length + 1;
  });
  const symoff = headerSize;
  const stroff = symoff + nlist.length;
  const signatureOffset = Math.ceil((stroff + strings.length) / 16) * 16;

  let signature = Buffer.alloc(0);
  if (signatureAt >= 0) {
    const directory = Buffer.alloc(44);
    directory.writeUInt32BE(0xfade0c02, 0);
    directory.writeUInt32BE(directory.length, 4);
    directory.writeUInt32BE(options.signature === "unsigned-directory" ? 0 : 0x20002, 12);
    const wrapper = Buffer.alloc(16);
    wrapper.writeUInt32BE(0xfade0b01, 0);
    wrapper.writeUInt32BE(wrapper.length, 4);
    const blobs = options.signature === "certificate" ? 2 : 1;
    const table = 12 + blobs * 8;
    const superBlob = Buffer.alloc(table);
    superBlob.writeUInt32BE(0xfade0cc0, 0);
    superBlob.writeUInt32BE(blobs, 8);
    superBlob.writeUInt32BE(0, 12);
    superBlob.writeUInt32BE(table, 16);
    if (blobs === 2) { superBlob.writeUInt32BE(0x10000, 20); superBlob.writeUInt32BE(table + directory.length, 24); }
    signature = Buffer.concat(blobs === 2 ? [superBlob, directory, wrapper] : [superBlob, directory]);
    signature.writeUInt32BE(signature.length, 4);
  }

  const symtab = commands[symtabAt];
  symtab.writeUInt32LE(0x2, 0); symtab.writeUInt32LE(24, 4);
  symtab.writeUInt32LE(symoff, 8); symtab.writeUInt32LE(symbols.length, 12);
  symtab.writeUInt32LE(stroff, 16); symtab.writeUInt32LE(strings.length, 20);
  if (signatureAt >= 0) {
    const cmd = commands[signatureAt];
    cmd.writeUInt32LE(0x1d, 0); cmd.writeUInt32LE(16, 4);
    cmd.writeUInt32LE(signatureOffset, 8); cmd.writeUInt32LE(signature.length, 12);
  }
  const header = u32(0xfeedfacf, options.cpu ?? 0x0100000c, 0, 2, commands.length, commandsSize, 0, 0);
  const image = Buffer.concat([header, ...commands, nlist, strings]);
  return Buffer.concat([image, Buffer.alloc(signatureOffset - image.length), signature]);
}

test("a well-formed arm64 executable with the expected imports passes", () => {
  const { problems, report } = inspectMacho(macho());
  assert.deepEqual(problems, []);
  assert.deepEqual(report.dylibs, KNOWN_GOOD_LIBRARIES);
  assert.equal(report.minos, "11.0");
  assert.deepEqual(report.sandboxSymbols, [...SANDBOX_SYMBOLS]);
});

test("every property the release depends on is checked", () => {
  const cases: [string, Options, RegExp][] = [
    ["wrong architecture", { cpu: 0x01000007 }, /arm64/],
    ["unsigned", { signature: "none" }, /no code signature/],
    ["not ad-hoc", { signature: "unsigned-directory" }, /not ad-hoc/],
    ["certificate signature", { signature: "certificate" }, /certificate/],
    ["newer minimum macOS", { minos: 15 << 16 }, /requires macOS 15\.0/],
    ["wrong platform", { platform: 2 }, /not built for macOS/],
    ["extra library", { dylibs: [...ALLOWED_DYLIBS, "/usr/lib/libcurl.4.dylib"] }, /unexpected library: \/usr\/lib\/libcurl/],
    ["non-system library", { dylibs: [...ALLOWED_DYLIBS, "@rpath/libevil.dylib"] }, /unexpected library/],
    ["runtime search path", { rpath: true }, /search path/],
    ["unexpected dynamic linker", { dylinker: "/tmp/dyld" }, /dynamic linker/],
    ["missing sandbox import", { symbols: SANDBOX_SYMBOLS.slice(1) as string[] }, /missing sandbox import: _sandbox_apply/],
    ["extra sandbox import", { symbols: [...SANDBOX_SYMBOLS, "_sandbox_extend"] }, /unexpected sandbox import: _sandbox_extend/],
  ];
  for (const [name, options, expected] of cases) {
    const { problems } = inspectMacho(macho(options));
    assert.ok(problems.some((problem) => expected.test(problem)), `${name}: ${problems.join("; ")}`);
  }
});

test("load commands shorter than their fixed header are reported, not read past", () => {
  const image = (command: Buffer) => Buffer.concat([u32(0xfeedfacf, 0x0100000c, 0, 2, 1, command.length, 0, 0), command, Buffer.alloc(64)]);
  for (const cmd of [0x2, 0x32, 0x1d, 0xe]) {
    const { problems } = inspectMacho(image(u32(cmd, 8)));
    assert.ok(problems.some((problem) => /shorter than its fixed header/.test(problem)), `0x${cmd.toString(16)}: ${problems.join("; ")}`);
  }
});

test("signature blobs must declare lengths that fit inside the signature", () => {
  const start = (image: Buffer) => image.indexOf(Buffer.from([0xfa, 0xde, 0x0c, 0xc0]));
  const short = macho();
  short.writeUInt32BE(8, start(short) + 20 + 4); // CodeDirectory length below its header
  assert.ok(inspectMacho(short).problems.some((problem) => /outside the signature/.test(problem)));
  const empty = macho();
  empty.writeUInt32BE(0xfffff, start(empty) + 4); // SuperBlob length beyond the signature
  assert.ok(inspectMacho(empty).problems.some((problem) => /outside the signature/.test(problem)));
});

test("files that are not arm64 Mach-O executables are rejected without reading past the buffer", () => {
  assert.match(inspectMacho(Buffer.from("\x7fELF")).problems[0], /not a 64-bit/);
  assert.ok(inspectMacho(macho().subarray(0, 200)).problems.length > 0);
});

test("the link stub exports exactly the sandbox functions the runner declares", async () => {
  const runner = await readFile(new URL("../../crates/tapid-runner/src/macos_restricted.rs", import.meta.url), "utf8");
  const declared = [...runner.matchAll(/^\s+fn (sandbox_[a-z_]+)\(/gm)].map((match) => `_${match[1]}`).sort();
  assert.deepEqual(declared, [...SANDBOX_SYMBOLS]);
  const stub = await readFile(new URL("./macos-stubs/libsandbox.tbd", import.meta.url), "utf8");
  const exported = [...stub.matchAll(/_sandbox_[a-z_]+/g)].map((match) => match[0]).sort();
  assert.deepEqual(exported, [...SANDBOX_SYMBOLS]);
  assert.match(stub, /arm64-macos/);
  assert.match(stub, /install-name:\s+'\/usr\/lib\/libsandbox\.1\.dylib'/);
});
