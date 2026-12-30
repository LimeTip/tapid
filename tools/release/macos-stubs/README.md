# macOS link stubs

`libsandbox.tbd` lets the Linux cross-build link `-lsandbox` for `aarch64-apple-darwin` without an Apple SDK. It is a text stub that lists only the seven `sandbox_*` functions `crates/tapid-runner/src/macos_restricted.rs` declares. It holds no Apple code and is used only at link time; macOS provides the real `/usr/lib/libsandbox.1.dylib` when the binary runs. `tools/release/macho_check_test.ts` fails if the stub and the runner's declarations drift apart.
