#!/usr/bin/env bash
# Build the Apple Silicon executable on Linux and check its Mach-O shape.
#   cross-build.sh TARGET OUTPUT_DIRECTORY
# Used by the release build and by the pull request check, so both run the same commands.
# zig is unzipped from a SHA-256 pinned download (tools/release/zig-pin.env); no Python or pip runs.
# cargo-zigbuild comes from the crates.io checksum plus its own lockfile.
set -euo pipefail

target="${1:?target}"
out="${2:?output directory}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
scratch="${RUNNER_TEMP:-$(mktemp -d)}"

# shellcheck source=tools/release/zig-pin.env
. "$root/tools/release/zig-pin.env"
curl --proto '=https' --tlsv1.2 -sSfL "$ZIG_WHEEL_URL" -o "$scratch/zig.whl"
echo "$ZIG_WHEEL_SHA256  $scratch/zig.whl" | sha256sum -c -
unzip -q "$scratch/zig.whl" 'ziglang/*' -d "$scratch/zig-dist"
test "$("$scratch/zig-dist/ziglang/zig" version)" = "$ZIG_VERSION"
cargo install cargo-zigbuild --locked --version 0.25.1 --root "$scratch/zigbuild"
export PATH="$scratch/zig-dist/ziglang:$scratch/zigbuild/bin:$PATH"

cd "$root"
# No macOS SDK: only the checked-in libsandbox link stub; macOS supplies the real library at run time.
MACOSX_DEPLOYMENT_TARGET=11.0 RUSTFLAGS="-L $root/tools/release/macos-stubs" \
  cargo zigbuild --release --locked --bin tapid --target "$target"
mkdir -p "$out"
cp "target/$target/release/tapid" "$out/tapid"
# This binary cannot run here; the shape check is early feedback and draft verification repeats it.
node --experimental-strip-types tools/release/macho_check.ts "$out/tapid"
