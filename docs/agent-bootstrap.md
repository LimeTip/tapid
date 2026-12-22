# Agent bootstrap recipes

These recipes prepare a disposable consumer for an agent task. For the clean-consumer check, start with a clean consumer directory and an empty user configuration; do not rely on a maintainer's PATH or warmed cache. They use the published **v0.0.13** interface; they do not claim that unreleased source or later releases have the same behavior. The installer verifies the release record and archive before installing when using the default release endpoints. If release override variables are set, inspect their targets and trust model first; a digest obtained from an untrusted mirror does not establish publisher intent. The commands below also record the installed binary's SHA-256 so the handoff can identify the exact executable. The POSIX recipe creates its task root under the caller's workspace so generated project files remain available to that task. Its isolated temporary HOME and installed binary are created beneath the original user home, which the recipe requires to be outside the workspace; unique task and project names avoid collisions with concurrent workspace members.

## POSIX: clean project and explicit session PATH

Run from the intended task workspace with the original user home outside that workspace. Choose a version only after checking that its release is available for the host platform.

```sh
set -eu
# Run from the intended task workspace. Keep installed binaries and user state
# outside it, while leaving generated project files in the workspace.
WORKSPACE="$PWD"
ORIGINAL_HOME="$HOME"
# Avoid inheriting release endpoint overrides from a developer or agent image.
unset TAPID_RELEASE_RECORD_URL TAPID_RELEASE_BASE_URL TAPID_RELEASE_DISCOVERY_URL TAPID_REPO
TASK_ROOT="$(mktemp -d "$WORKSPACE/.tapid-agent-task.XXXXXX")"
TASK_HOME="$(mktemp -d "$ORIGINAL_HOME/.tapid-agent-home.XXXXXX")"
mkdir -p "$TASK_ROOT/work"
export HOME="$TASK_HOME"
cd "$TASK_ROOT/work"
TAPID_VERSION=v0.0.13
# Use unique names and install directories so sibling tasks do not collide in
# workspace globs or share staged files and binaries.
TASK_ID="${TASK_ROOT##*/}"
PROJECT_DIR="agent-project-$TASK_ID"
TAPID_HOME="$HOME/.local/share/tapid/$TAPID_VERSION/$TASK_ID"
TAPID_BIN="$TAPID_HOME/bin"
mkdir -p "$TAPID_BIN"
curl -fsSL https://tapid.dev/install.sh -o "$TAPID_HOME/install.sh"
sh "$TAPID_HOME/install.sh" --version "$TAPID_VERSION" --install-dir "$TAPID_BIN"
export PATH="$TAPID_BIN:$PATH"
ACTUAL_VERSION="$(tapid --version)"
EXPECTED_VERSION="tapid ${TAPID_VERSION#v}"
[ "$ACTUAL_VERSION" = "$EXPECTED_VERSION" ] || { printf 'version mismatch: expected %s, got %s\n' "$EXPECTED_VERSION" "$ACTUAL_VERSION" >&2; exit 1; }
printf '%s\n' "$ACTUAL_VERSION"
shasum -a 256 "$TAPID_BIN/tapid" 2>/dev/null || sha256sum "$TAPID_BIN/tapid"
mkdir -p "$PROJECT_DIR"
cd "$PROJECT_DIR"
tapid init
```

Compare the printed version with the approved release record. The recipe stops on a version mismatch. The installer verifies the release archive's digest before installation; the printed binary SHA-256 is a separate handoff identifier and is not the archive digest. A recorded digest identifies bytes; by itself it does not establish publisher intent or safety.
Keep the PATH change in this task's shell/session; do not edit startup files for ephemeral workers. Use a unique install directory per task when parallel tasks need
independent binaries; a shared verified store is a separate, deliberate choice.

## Windows PowerShell

Use a new task-owned directory and keep PATH changes in the current process. The hosted installer changes persistent User PATH only when `-ConfigurePath` is supplied; this recipe omits that switch, so its `$env:Path` assignment is process-local. Without `-ConfigurePath`, the installer leaves stored and process PATH unchanged.

```powershell
$ErrorActionPreference = 'Stop'
$version = 'v0.0.13'
# Do not inherit release endpoint overrides from a developer or agent image.
'TAPID_RELEASE_RECORD_URL', 'TAPID_RELEASE_BASE_URL', 'TAPID_RELEASE_DISCOVERY_URL', 'TAPID_REPO' |
  ForEach-Object { Remove-Item "Env:$_" -ErrorAction SilentlyContinue }
$taskId = [guid]::NewGuid().ToString('N')
$installDir = Join-Path $HOME ".local\share\tapid\$version\$taskId"
New-Item -ItemType Directory -Force -Path $installDir | Out-Null
$installer = Join-Path $installDir 'install.ps1'
Invoke-WebRequest -Uri 'https://tapid.dev/install.ps1' -OutFile $installer
& $installer -Version $version -InstallDir $installDir
$env:Path = "$installDir;$env:Path"
$actualVersion = (& (Join-Path $installDir 'tapid.exe') --version).Trim()
if ($LASTEXITCODE -ne 0) { throw "tapid --version failed with exit code $LASTEXITCODE" }
$expectedVersion = "tapid $($version.TrimStart('v'))"
if ($actualVersion -ne $expectedVersion) { throw "version mismatch: expected $expectedVersion, got $actualVersion" }
$actualVersion
Get-FileHash -Algorithm SHA256 (Join-Path $installDir 'tapid.exe')
$projectDir = "agent-project-$taskId"
New-Item -ItemType Directory -Force -Path $projectDir | Out-Null
Set-Location $projectDir
& (Join-Path $installDir 'tapid.exe') init
```

Review the installer result and compare the reported version/digest with trusted
release provenance before proceeding. The installer's integrity verification is
not a malware scan or a guarantee that dependencies are safe.

## Preflight and stop conditions

Before invoking a package-changing command, check all of the following in the
isolated task environment:

- **Network:** whether the task can reach the configured registry and required
  release endpoints. If network is unavailable, prepare the verified cache in an
  approved connected environment; do not silently switch to another registry.
- **Credentials:** whether the required credential variable names are configured
  for the intended registry. Never print values, copy them into an image, or
  persist them in project files or transcripts.
- **Filesystem:** whether the selected project, install directory, and cache are
  task-owned and writable. Preserve existing manager lockfiles and unrelated
  project files; do not point Tapid and another package manager at one
  `node_modules` directory.
- **Required hooks and toolchains:** whether any explicitly approved dependency
  hooks have their required toolchain and platform support. Missing prerequisites
  are a stop condition, not a reason to bypass policy.

Do not disable integrity checks, lifecycle policy, or containment to make a task
continue. After an interrupted or lost response, inspect project state and follow
Tapid's reported recovery action before retrying; never blindly repeat a mutation.
Record the Tapid version, binary digest, project/workspace, lock identity,
operations and outcomes in the task handoff. A no-TTY command may still fail; do
not assume that stdin or prompts provide a recovery channel.

These are bootstrap examples, not proof of CI/container behavior. Validate the
literal recipes in a clean consumer environment before adopting them in an
agent image. The published release, source checkout, registry access, cache
contents, and containment backend are separate prerequisites and must be
reported separately.
