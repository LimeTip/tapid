# tapid-manifest

[![CI](https://github.com/LimeTip/tapid/actions/workflows/ci.yml/badge.svg)](https://github.com/LimeTip/tapid/actions/workflows/ci.yml)
[![Crates.io](https://img.shields.io/crates/v/tapid-manifest)](https://crates.io/crates/tapid-manifest)
[![Crates.io downloads](https://img.shields.io/crates/d/tapid-manifest)](https://crates.io/crates/tapid-manifest)
[![Docs.rs](https://docs.rs/tapid-manifest/badge.svg)](https://docs.rs/tapid-manifest)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/LimeTip/tapid/blob/main/LICENSE)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-000000?logo=rust&logoColor=white)](https://www.rust-lang.org/)

Pure parsing, validation, and deterministic serialization for the selected npm-compatible `package.json` fields.

The crate validates `name`, `version`, optional `private`, string-valued dependency maps, string-valued `scripts`, and package executable metadata. `bin` accepts either a string target or an object of command names to relative targets. Commands and targets are validated and exposed in deterministic order. Absolute, traversal, malformed, and unsupported bin values are rejected.

`PackageManifest::parse` reads a project, which may omit `name` and `version`; workspace members need a `name`. `PackageManifest::parse_dependency` reads an installed or copied package, which needs a `name`, and a `version` unless it is private, and ignores its `overrides`. A `description` or `license` that is not a string, such as the license object of older packages, is preserved but not interpreted. `parse` accepts document text and `to_json` emits stable JSON with sorted map keys. Archive extraction, link creation, and process execution are owned by other crates and the CLI.

`ManifestError::diagnostic` accepts the same input and returns the failed field,
map key, expected constraint, and observed JSON type. It does not copy arbitrary
field values. `Workspace::discover_typed` preserves this evidence and the
manifest path in `WorkspaceError::Manifest`; `discover` retains its string-error
interface for existing callers. `WorkspaceError::ManifestRead` retains the path
for manifest metadata, file-type, read, UTF-8, and size-limit failures while
preserving the existing error text.

`with_dependency_kind` adds a dependency to one section and removes declarations of that name from other sections. `update_dependency_kind` changes an existing declaration only in the selected section, preserving overlapping declarations and unrelated fields. It returns an error when that section does not declare the name.

`insert_dependency_kind` inserts or updates only the selected section.
`remove_dependency_kind` removes only that section's existing declaration and
returns an error when absent. Both validate declaration names and preserve other
sections, aliases, and unrelated fields. Requirement semantics remain the caller's
responsibility, as with the existing mutation operations.

`Workspace::discover` reads root and member manifests, checks canonical path containment, and selects members by exact package name. It accepts string, array, and `workspaces.packages` declarations with literal directory paths, `*` within one directory level, `**`, and `!` exclusions. Without `workspaces` it uses `packages` from `pnpm-workspace.yaml`. Unsupported glob syntax fails with a diagnostic. Overlapping patterns are deduplicated, duplicate names are rejected, and manifests must be regular files. Discovery rejects root and member manifests larger than `MAX_MANIFEST_BYTES`, 32 MiB, before parsing and bounds the read itself if a file grows. Folder dependencies such as `file:packages/tool` in the root or a member are discovered as members too; the project itself and folders outside it are `linked_folders` instead. Catalog references in manifests read as the range that `Catalogs` defines. See the [workspace contract](https://github.com/LimeTip/tapid/blob/main/docs/compatibility.md#npm-workspaces) for the exact supported subset.

`dependency_lifecycle_commands` preserves exact script bytes in lifecycle order. It includes the implicit `node-gyp rebuild` install hook when `binding.gyp` exists and neither `preinstall` nor `install` has a nonempty command, unless the package sets `"gypfile": false`. The CLI supplies that filesystem fact; parsing grants no execution permission.

`Workspace::discover_bounded` uses the same discovery rules with limits on candidate
manifests and expansion steps. Patterns, components, directory entries, literal
path expansions, and candidate probes consume steps. Candidate manifests count
before deduplication. Exceeding either budget returns
`WorkspaceError::DiscoveryLimitExceeded` before member parsing. Existing discovery
entry points retain their unrestricted enumeration behavior.

On Unix, manifest opens reject replacement symlinks and do not wait for FIFO
writers. Discovery checks the opened descriptor is a regular file before reading.

`Workspace::discover_bounded_with_member_source` passes each member's exact parsed
UTF-8 source to a borrowed callback. Snapshot consumers can fingerprint those bytes
before a later filesystem read. Discovery discards the source after each member;
the shared workspace model retains only parsed manifests. Callback observations
are partial if discovery fails.
