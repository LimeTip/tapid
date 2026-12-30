import { execFile } from "node:child_process";
import { readFile } from "node:fs/promises";
import { pathToFileURL } from "node:url";
import { promisify } from "node:util";

/**
 * Static inspection of the cross-compiled Apple Silicon executable. Nothing in
 * the release workflows can run it, so this is the only automatic evidence that
 * the archive holds a launchable arm64 binary. It does not prove the binary
 * works; the advisory run on an Apple Silicon runner does that when one exists.
 */
export const MAX_MIN_MACOS = { major: 11, minor: 0 };
export const ALLOWED_DYLIBS: readonly string[] = [
  "/usr/lib/libSystem.B.dylib",
  "/usr/lib/libiconv.2.dylib",
  "/usr/lib/libcharset.1.dylib",
  "/usr/lib/libsandbox.1.dylib",
];
/** The private Seatbelt entry points crates/tapid-runner links; the link stub exports exactly these. */
export const SANDBOX_SYMBOLS: readonly string[] = [
  "_sandbox_apply",
  "_sandbox_compile_string",
  "_sandbox_create_params",
  "_sandbox_free_error",
  "_sandbox_free_params",
  "_sandbox_free_profile",
  "_sandbox_set_param",
];

const MH_MAGIC_64 = 0xfeedfacf;
const CPU_TYPE_ARM64 = 0x0100000c;
const MH_EXECUTE = 2;
const LC_SYMTAB = 0x2;
const LC_LOAD_DYLIB = 0xc;
const LC_LOAD_DYLINKER = 0xe;
const LC_CODE_SIGNATURE = 0x1d;
const LC_LOAD_WEAK_DYLIB = 0x80000018;
const LC_RPATH = 0x8000001c;
const LC_REEXPORT_DYLIB = 0x8000001f;
const LC_LAZY_LOAD_DYLIB = 0x20;
const LC_LOAD_UPWARD_DYLIB = 0x80000023;
const LC_BUILD_VERSION = 0x32;
const PLATFORM_MACOS = 1;
const CSMAGIC_EMBEDDED_SIGNATURE = 0xfade0cc0;
const CSMAGIC_CODEDIRECTORY = 0xfade0c02;
const CSMAGIC_BLOBWRAPPER = 0xfade0b01;
const CS_ADHOC = 0x2;
/** Fixed header sizes, in bytes, of the load commands this check reads fields from. */
const MINIMUM_COMMAND_SIZE = new Map<number, number>([[LC_LOAD_DYLINKER, 12], [LC_BUILD_VERSION, 24], [LC_CODE_SIGNATURE, 16], [LC_SYMTAB, 24]]);
const DYLIB_COMMANDS = new Set([LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LAZY_LOAD_DYLIB, LC_LOAD_UPWARD_DYLIB]);

export type MachoReport = { dylibs: string[]; minos: string; sandboxSymbols: string[] };

function cString(bytes: Buffer, start: number, end: number): string {
  const slice = bytes.subarray(start, end);
  const nul = slice.indexOf(0);
  return slice.subarray(0, nul === -1 ? slice.length : nul).toString("utf8");
}

/** Returns every problem found; an empty list means the binary has the expected shape. */
export function inspectMacho(bytes: Buffer): { problems: string[]; report: MachoReport } {
  const problems: string[] = [];
  const report: MachoReport = { dylibs: [], minos: "", sandboxSymbols: [] };
  if (bytes.length < 32 || bytes.readUInt32LE(0) !== MH_MAGIC_64) return { problems: ["not a 64-bit little-endian Mach-O executable"], report };
  if (bytes.readUInt32LE(4) !== CPU_TYPE_ARM64) problems.push("not an arm64 binary");
  if (bytes.readUInt32LE(12) !== MH_EXECUTE) problems.push("not an executable file type");
  const count = bytes.readUInt32LE(16);
  const commandsSize = bytes.readUInt32LE(20);
  if (32 + commandsSize > bytes.length) return { problems: [...problems, "truncated load commands"], report };
  let offset = 32;
  let signature: { offset: number; size: number } | undefined;
  let symtab: { symoff: number; nsyms: number; stroff: number; strsize: number } | undefined;
  let buildVersions = 0;
  for (let i = 0; i < count; i++) {
    if (offset + 8 > 32 + commandsSize) { problems.push("load command overruns the header"); break; }
    const cmd = bytes.readUInt32LE(offset);
    const size = bytes.readUInt32LE(offset + 4);
    if (size < 8 || offset + size > 32 + commandsSize) { problems.push("malformed load command"); break; }
    const minimum = MINIMUM_COMMAND_SIZE.get(cmd) ?? (DYLIB_COMMANDS.has(cmd) ? 24 : 8);
    if (size < minimum) { problems.push(`load command 0x${cmd.toString(16)} is shorter than its fixed header`); break; }
    if (DYLIB_COMMANDS.has(cmd)) {
      const name = cString(bytes, offset + bytes.readUInt32LE(offset + 8), offset + size);
      report.dylibs.push(name);
      if (!ALLOWED_DYLIBS.includes(name) || cmd !== LC_LOAD_DYLIB) problems.push(`unexpected library: ${name}`);
    } else if (cmd === LC_LOAD_DYLINKER) {
      const name = cString(bytes, offset + bytes.readUInt32LE(offset + 8), offset + size);
      if (name !== "/usr/lib/dyld") problems.push(`unexpected dynamic linker: ${name}`);
    } else if (cmd === LC_RPATH) {
      problems.push("unexpected runtime search path");
    } else if (cmd === LC_BUILD_VERSION) {
      buildVersions++;
      const platform = bytes.readUInt32LE(offset + 8);
      const minos = bytes.readUInt32LE(offset + 12);
      const major = minos >>> 16;
      const minor = (minos >>> 8) & 0xff;
      report.minos = `${major}.${minor}`;
      if (platform !== PLATFORM_MACOS) problems.push("not built for macOS");
      if (major > MAX_MIN_MACOS.major || (major === MAX_MIN_MACOS.major && minor > MAX_MIN_MACOS.minor)) problems.push(`requires macOS ${major}.${minor}, newer than ${MAX_MIN_MACOS.major}.${MAX_MIN_MACOS.minor}`);
    } else if (cmd === LC_CODE_SIGNATURE) {
      signature = { offset: bytes.readUInt32LE(offset + 8), size: bytes.readUInt32LE(offset + 12) };
    } else if (cmd === LC_SYMTAB) {
      symtab = { symoff: bytes.readUInt32LE(offset + 8), nsyms: bytes.readUInt32LE(offset + 12), stroff: bytes.readUInt32LE(offset + 16), strsize: bytes.readUInt32LE(offset + 20) };
    }
    offset += size;
  }
  if (buildVersions !== 1) problems.push("expected exactly one build version command");
  if (!report.dylibs.includes("/usr/lib/libSystem.B.dylib")) problems.push("libSystem is not linked");

  if (!signature) {
    problems.push("no code signature; Apple Silicon refuses to run unsigned binaries");
  } else if (signature.offset + signature.size > bytes.length || signature.size < 12) {
    problems.push("code signature is outside the file");
  } else {
    const blob = bytes.subarray(signature.offset, signature.offset + signature.size);
    if (blob.readUInt32BE(0) !== CSMAGIC_EMBEDDED_SIGNATURE) {
      problems.push("code signature is not an embedded signature");
    } else {
      const blobs = blob.readUInt32BE(8);
      let directory = false;
      if (blob.readUInt32BE(4) > blob.length || 12 + blobs * 8 > blob.length) problems.push("code signature index is outside the signature");
      for (let i = 0; i < blobs && 12 + i * 8 + 8 <= blob.length; i++) {
        const at = blob.readUInt32BE(12 + i * 8 + 4);
        if (at + 16 > blob.length || at + blob.readUInt32BE(at + 4) > blob.length || blob.readUInt32BE(at + 4) < 16) { problems.push("code signature blob is outside the signature"); continue; }
        const magic = blob.readUInt32BE(at);
        if (magic === CSMAGIC_CODEDIRECTORY) {
          directory = true;
          if ((blob.readUInt32BE(at + 12) & CS_ADHOC) === 0) problems.push("code signature is not ad-hoc");
        } else if (magic === CSMAGIC_BLOBWRAPPER) {
          problems.push("code signature carries a certificate, expected ad-hoc");
        }
      }
      if (!directory) problems.push("code signature has no code directory");
    }
  }

  if (!symtab) {
    problems.push("no symbol table to check sandbox imports");
  } else if (symtab.symoff + symtab.nsyms * 16 > bytes.length || symtab.stroff + symtab.strsize > bytes.length) {
    problems.push("symbol table is outside the file");
  } else {
    const found = new Set<string>();
    for (let i = 0; i < symtab.nsyms; i++) {
      const entry = symtab.symoff + i * 16;
      const type = bytes.readUInt8(entry + 4);
      const external = (type & 0x01) !== 0;
      const undefinedSymbol = (type & 0x0e) === 0;
      if (!external || !undefinedSymbol) continue;
      const name = cString(bytes, symtab.stroff + bytes.readUInt32LE(entry), symtab.stroff + symtab.strsize);
      if (name.startsWith("_sandbox_")) found.add(name);
    }
    report.sandboxSymbols = [...found].sort();
    for (const name of found) if (!SANDBOX_SYMBOLS.includes(name)) problems.push(`unexpected sandbox import: ${name}`);
    for (const name of SANDBOX_SYMBOLS) if (!found.has(name)) problems.push(`missing sandbox import: ${name}`);
  }
  return { problems, report };
}

const run = promisify(execFile);

/** Reads the executable from a release archive (tapid-VERSION-TARGET.tar.gz) or a plain file. */
export async function readExecutable(path: string): Promise<Buffer> {
  if (!path.endsWith(".tar.gz")) return readFile(path);
  const listing = (await run("tar", ["-tzf", path], { maxBuffer: 1 << 20 })).stdout.split("\n").filter(Boolean);
  if (listing.length !== 1 || listing[0] !== "tapid") throw new Error(`archive must contain only tapid, found: ${listing.join(", ")}`);
  return (await run("tar", ["-xzOf", path, "tapid"], { encoding: "buffer", maxBuffer: 256 << 20 })).stdout;
}

async function main(args: string[]): Promise<number> {
  if (args.length !== 1) {
    console.error("usage: macho_check.ts ARCHIVE_OR_EXECUTABLE");
    return 2;
  }
  const { problems, report } = inspectMacho(await readExecutable(args[0]));
  if (problems.length > 0) {
    for (const problem of problems) console.error(`macho_check: ${problem}`);
    return 1;
  }
  console.log(JSON.stringify(report));
  return 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.exitCode = await main(process.argv.slice(2));
}
