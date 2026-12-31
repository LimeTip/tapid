//! Local source build used by `tapid upgrade` only when a verified signed release
//! record names a version but lists no archive for this platform.
//!
//! The source is the crates.io package `tapid` at exactly the version the signed
//! record names, built with `cargo install --locked` so cargo checks every crate
//! against the registry index. Nothing here can replace the installed executable:
//! it returns an archive for the caller's normal verification, rollback and
//! last-known-good path. Everything it creates lives in one temporary directory
//! that is removed on success, failure, or interruption.
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Instant,
};
use tapid_release_client::Fetcher;

const MINIMUM_RUST: (u64, u64) = (1, 88);
const RUSTUP_DIST: &str = "https://static.rust-lang.org/rustup/dist";
const MAX_RUSTUP_INIT_BYTES: usize = 64 * 1024 * 1024;
const SPARSE_INDEX_URL: &str = "https://index.crates.io/ta/pi/tapid";
const MAX_INDEX_BYTES: usize = 8 * 1024 * 1024;
/// Minimal environment for every build step. Nothing else is inherited, so a
/// caller's RUSTFLAGS, cargo configuration and credentials cannot change the build.
const SYSTEM_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum SourceBuildError {
    /// Apple's Command Line Tools are not installed.
    CommandLineToolsMissing,
    /// crates.io does not list this version (yet). No other source is tried.
    NotPublished {
        version: String,
    },
    Failed(String),
}

impl From<String> for SourceBuildError {
    fn from(message: String) -> Self {
        Self::Failed(message)
    }
}

/// The few caller environment values a build may use; nothing else is inherited.
#[derive(Clone)]
pub(crate) struct HostEnvironment {
    pub(crate) path: String,
    pub(crate) home: Option<String>,
    pub(crate) rustup_home: Option<String>,
}

impl HostEnvironment {
    pub(crate) fn from_process() -> Self {
        Self {
            // rustc, cargo, and xcode-select must not come from installed packages.
            path: std::env::join_paths(tapid_registry_client::host_program_directories(
                std::env::var_os("PATH").as_deref(),
            ))
            .ok()
            .and_then(|path| path.into_string().ok())
            .unwrap_or_default(),
            home: std::env::var("HOME").ok(),
            rustup_home: std::env::var("RUSTUP_HOME").ok(),
        }
    }
}

pub(crate) struct SourceBuild {
    /// A `.tar.gz` holding the built `tapid` executable, in the shape of a release archive.
    pub(crate) archive: Vec<u8>,
    /// The `rustc --version` line of the toolchain that built it.
    pub(crate) toolchain: String,
    /// A private toolchain had to be downloaded; it has been removed again.
    pub(crate) installed_toolchain: bool,
    pub(crate) seconds: u64,
}

/// True when this platform can build from source: macOS targets only.
pub(crate) fn supported_target(target: &str) -> bool {
    target.ends_with("-apple-darwin")
}

/// Extract the first plausible SHA-256 from a `.sha256` file such as `<hash>  rustup-init`.
pub(super) fn parse_sha256_file(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    let token = text.split_whitespace().next()?.to_ascii_lowercase();
    (token.len() == 64
        && token
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    .then_some(token)
}

/// `(major, minor)` and host triple from `rustc -vV` output.
pub(super) fn parse_rustc_verbose(text: &str) -> Option<((u64, u64), String)> {
    let mut release = None;
    let mut host = None;
    for line in text.lines() {
        if let Some(value) = line.strip_prefix("release: ") {
            let mut parts = value.split(['.', '-']);
            release = Some((
                parts.next()?.parse::<u64>().ok()?,
                parts.next()?.parse::<u64>().ok()?,
            ));
        } else if let Some(value) = line.strip_prefix("host: ") {
            host = Some(value.trim().to_owned());
        }
    }
    Some((release?, host?))
}

/// Whether the sparse-index body lists `version` as an unyanked release of `tapid`.
pub(super) fn index_lists_version(body: &[u8], version: &str) -> bool {
    String::from_utf8_lossy(body).lines().any(|line| {
        serde_json::from_str::<serde_json::Value>(line).is_ok_and(|entry| {
            entry["name"] == "tapid" && entry["vers"] == version && entry["yanked"] == false
        })
    })
}

pub(super) fn cargo_install_args(
    version: &str,
    target: &str,
    root: &Path,
    target_dir: &Path,
) -> Vec<String> {
    vec![
        "install".into(),
        "tapid".into(),
        "--version".into(),
        format!("={version}"),
        "--locked".into(),
        "--target".into(),
        target.into(),
        "--root".into(),
        root.display().to_string(),
        "--target-dir".into(),
        target_dir.display().to_string(),
        "--color".into(),
        "never".into(),
    ]
}

pub(super) fn rustup_init_args(target: &str) -> Vec<String> {
    [
        "-y",
        "--no-modify-path",
        "--profile",
        "minimal",
        "--default-toolchain",
        "stable",
        "--default-host",
        target,
    ]
    .map(str::to_owned)
    .to_vec()
}

/// Cleanup for everything a build creates: a private directory, an anchor process
/// that leads one process group for every child, and a detached cleaner. If this
/// process is interrupted or killed, the cleaner notices it is gone, terminates the
/// group and removes the directory. A normal exit does the same without the wait.
struct Scope {
    directory: PathBuf,
    anchor: Child,
    cleaner: Child,
}

const CLEANER: &str = r#"
while kill -0 "$1" 2>/dev/null; do sleep 1; done
kill -s TERM -- "-$2" 2>/dev/null
sleep 2
kill -s KILL -- "-$2" 2>/dev/null
n=0
while [ -e "$3" ] && [ "$n" -lt 30 ]; do rm -rf "$3"; n=$((n+1)); sleep 1; done
"#;

impl Scope {
    fn new(directory: PathBuf) -> Result<Self, String> {
        use std::os::unix::process::CommandExt;
        let mut anchor = Command::new("/bin/sleep")
            .arg("86400")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .map_err(|error| format!("cannot start build supervision: {error}"))?;
        let cleaner = Command::new("/bin/sh")
            .args(["-c", CLEANER, "sh"])
            .arg(std::process::id().to_string())
            .arg(anchor.id().to_string())
            .arg(&directory)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .map_err(|error| {
                let _ = anchor.kill();
                format!("cannot start build cleanup: {error}")
            })?;
        Ok(Self {
            directory,
            anchor,
            cleaner,
        })
    }

    /// A build step in the anchor's process group, with a minimal environment.
    fn command(&self, program: &Path) -> Command {
        use std::os::unix::process::CommandExt;
        let mut command = Command::new(program);
        command
            .env_clear()
            .stdin(Stdio::null())
            // Progress and compiler output are diagnostics; stdout stays clean for --json.
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .current_dir(&self.directory)
            .process_group(self.anchor.id() as i32);
        command
    }

    fn finish(&mut self) {
        let group = format!("-{}", self.anchor.id());
        let _ = Command::new("/bin/kill")
            .args(["-s", "KILL", "--", &group])
            .stderr(Stdio::null())
            .status();
        let _ = self.anchor.wait();
        let _ = fs::remove_dir_all(&self.directory);
        let _ = self.cleaner.kill();
        let _ = self.cleaner.wait();
    }
}

impl Drop for Scope {
    fn drop(&mut self) {
        self.finish();
    }
}

fn private_directory() -> Result<PathBuf, String> {
    use std::os::unix::fs::DirBuilderExt;
    let directory = std::env::temp_dir().join(format!(
        "tapid-source-build-{}-{}",
        std::process::id(),
        crate::filesystem::atomic::unique_nonce()
    ));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .map_err(|error| format!("cannot create private build directory: {error}"))?;
    Ok(directory)
}

fn output_of(mut command: Command) -> Option<String> {
    let output = command.output().ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Apple's Command Line Tools provide the C compiler and linker. Without them the
/// system `cc` shim opens a GUI installer, which an agent cannot answer, so check first.
fn command_line_tools_installed(path: &str) -> bool {
    Command::new("xcode-select")
        .arg("-p")
        .env_clear()
        .env("PATH", path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// A Rust toolchain on `path` that can build for `target` without installing anything.
/// `environment` carries HOME and the rustup/cargo homes that rustup's proxies need.
fn existing_toolchain(path: &str, target: &str, environment: &[(&str, String)]) -> Option<String> {
    let run = |program: &str, argument: &str| {
        let mut command = Command::new(program);
        command.arg(argument).env_clear().env("PATH", path);
        for (key, value) in environment {
            command.env(key, value);
        }
        output_of(command)
    };
    let ((major, minor), host) = parse_rustc_verbose(&run("rustc", "-vV")?)?;
    if (major, minor) < MINIMUM_RUST || host != target {
        return None;
    }
    run("cargo", "--version")?;
    run("rustc", "--version").map(|line| line.trim().to_owned())
}

fn install_private_toolchain<F: Fetcher>(
    fetcher: &mut F,
    scope: &Scope,
    target: &str,
    environment: &[(&str, String)],
) -> Result<(), String> {
    let base = format!("{RUSTUP_DIST}/{target}/rustup-init");
    let expected = fetcher
        .fetch_with_limit(&format!("{base}.sha256"), 4096)
        .map_err(|error| format!("cannot download the rustup-init checksum: {error}"))
        .and_then(|body| {
            parse_sha256_file(&body).ok_or_else(|| "rustup-init checksum file is malformed".into())
        })?;
    let bytes = fetcher
        .fetch_with_limit(&base, MAX_RUSTUP_INIT_BYTES)
        .map_err(|error| format!("cannot download rustup-init: {error}"))?;
    if format!("{:x}", Sha256::digest(&bytes)) != expected {
        return Err("rustup-init does not match its published SHA-256; refusing to run it".into());
    }
    let program = scope.directory.join("rustup-init");
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .open(&program)
            .map_err(|error| format!("cannot stage rustup-init: {error}"))?;
        file.write_all(&bytes)
            .map_err(|error| format!("cannot stage rustup-init: {error}"))?;
    }
    let mut command = scope.command(&program);
    command.args(rustup_init_args(target));
    command.env("PATH", SYSTEM_PATH);
    for (key, value) in environment {
        command.env(key, value);
    }
    let status = command
        .status()
        .map_err(|error| format!("cannot run rustup-init: {error}"))?;
    status
        .success()
        .then_some(())
        .ok_or_else(|| format!("rustup-init failed ({status})"))
}

fn run_step(mut command: Command, what: &str) -> Result<(), String> {
    let status = command
        .status()
        .map_err(|error| format!("cannot run {what}: {error}"))?;
    status
        .success()
        .then_some(())
        .ok_or_else(|| format!("{what} failed ({status})"))
}

/// Build `tapid` `version` for `target` from crates.io. `progress` receives one-line
/// status updates for the caller to show.
pub(crate) fn build<F: Fetcher>(
    fetcher: &mut F,
    host: &HostEnvironment,
    version: &str,
    target: &str,
    progress: &mut dyn FnMut(&str),
) -> Result<SourceBuild, SourceBuildError> {
    if !supported_target(target) {
        return Err(SourceBuildError::Failed(format!(
            "building from source is not supported for {target}"
        )));
    }
    if !command_line_tools_installed(&format!("{}:{SYSTEM_PATH}", host.path)) {
        return Err(SourceBuildError::CommandLineToolsMissing);
    }
    progress("Checking that crates.io has this version");
    let index = fetcher
        .fetch_with_limit(SPARSE_INDEX_URL, MAX_INDEX_BYTES)
        .map_err(|error| format!("cannot reach the crates.io index: {error}"))?;
    if !index_lists_version(&index, version) {
        return Err(SourceBuildError::NotPublished {
            version: version.to_owned(),
        });
    }
    let started = Instant::now();
    let mut scope = Scope::new(private_directory()?)?;
    let directory = scope.directory.clone();
    let home = host
        .home
        .clone()
        .unwrap_or_else(|| directory.display().to_string());
    // A private CARGO_HOME keeps the user's registry cache, credentials and
    // configuration out of the build. Their rustup installation stays in use read-only.
    let cargo_home = directory.join("cargo-home");
    let mut environment: Vec<(&str, String)> = vec![
        ("HOME", home.clone()),
        ("CARGO_HOME", cargo_home.display().to_string()),
        ("TMPDIR", directory.join("tmp").display().to_string()),
        ("CARGO_TERM_COLOR", "never".into()),
    ];
    fs::create_dir(directory.join("tmp")).map_err(|error| error.to_string())?;
    let mut path = format!("{}:{SYSTEM_PATH}", host.path);
    let mut installed_toolchain = false;
    let toolchain = if let Some(found) = existing_toolchain(&path, target, &environment) {
        if let Some(rustup_home) = &host.rustup_home {
            environment.push(("RUSTUP_HOME", rustup_home.clone()));
        }
        found
    } else {
        progress(&format!(
            "No suitable Rust toolchain found; downloading a temporary private one for {target}"
        ));
        let rustup_home = directory.join("rustup-home");
        environment.push(("RUSTUP_HOME", rustup_home.display().to_string()));
        install_private_toolchain(fetcher, &scope, target, &environment)?;
        installed_toolchain = true;
        path = format!("{}:{SYSTEM_PATH}", cargo_home.join("bin").display());
        existing_toolchain(&path, target, &environment)
            .ok_or_else(|| "the private toolchain is unusable after installation".to_owned())?
    };
    progress(&format!(
        "Building tapid {version} with {toolchain}; this can take several minutes"
    ));
    let root = directory.join("root");
    let target_dir = directory.join("target");
    let mut cargo = scope.command(Path::new("cargo"));
    cargo
        .args(cargo_install_args(version, target, &root, &target_dir))
        .env("PATH", &path);
    for (key, value) in &environment {
        cargo.env(key, value);
    }
    run_step(cargo, "cargo install").map_err(|error| {
        SourceBuildError::Failed(format!("{error}; see the build output above"))
    })?;

    let built = root.join("bin/tapid");
    let reported = output_of({
        let mut command = Command::new(&built);
        command.arg("--version").env_clear();
        command
    })
    .ok_or_else(|| "the built executable did not run".to_owned())?;
    if reported.trim() != format!("tapid {version}") {
        return Err(SourceBuildError::Failed(format!(
            "the built executable reports '{}' instead of 'tapid {version}'",
            reported.trim()
        )));
    }
    let archive_path = directory.join("tapid.tar.gz");
    let mut tar = Command::new("tar");
    tar.args(["-czf"])
        .arg(&archive_path)
        .args(["-C"])
        .arg(root.join("bin"))
        .arg("tapid")
        .env("COPYFILE_DISABLE", "1")
        .env("PATH", SYSTEM_PATH);
    run_step(tar, "tar")?;
    let archive = fs::read(&archive_path)
        .map_err(|error| format!("cannot read the built archive: {error}"))?;
    scope.finish();
    Ok(SourceBuild {
        archive,
        toolchain,
        installed_toolchain,
        seconds: started.elapsed().as_secs(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_files_accept_the_published_layouts_only() {
        let hash = "a".repeat(64);
        assert_eq!(
            parse_sha256_file(format!("{hash}  rustup-init\n").as_bytes()),
            Some(hash.clone())
        );
        assert_eq!(
            parse_sha256_file(format!("{}\n", hash.to_uppercase()).as_bytes()),
            Some(hash)
        );
        assert_eq!(parse_sha256_file(b"nothex\n"), None);
        assert_eq!(parse_sha256_file(b""), None);
        assert_eq!(parse_sha256_file(&[0xff, 0xfe]), None);
    }

    #[test]
    fn rustc_output_gives_version_and_host() {
        let text = "rustc 1.88.0 (abc 2025-06-23)\nbinary: rustc\nhost: aarch64-apple-darwin\nrelease: 1.88.0\n";
        assert_eq!(
            parse_rustc_verbose(text),
            Some(((1, 88), "aarch64-apple-darwin".into()))
        );
        let nightly = "host: x86_64-apple-darwin\nrelease: 1.99.0-nightly\n";
        assert_eq!(
            parse_rustc_verbose(nightly),
            Some(((1, 99), "x86_64-apple-darwin".into()))
        );
        assert_eq!(parse_rustc_verbose("release: 1.88.0\n"), None);
        assert_eq!(parse_rustc_verbose("host: x\nrelease: nonsense\n"), None);
    }

    #[test]
    fn only_an_unyanked_exact_version_counts_as_published() {
        let body = br#"{"name":"tapid","vers":"0.0.15","yanked":false}
{"name":"tapid","vers":"0.0.16","yanked":true}
not json
{"name":"other","vers":"0.0.17","yanked":false}
"#;
        assert!(index_lists_version(body, "0.0.15"));
        assert!(!index_lists_version(body, "0.0.16"));
        assert!(!index_lists_version(body, "0.0.17"));
        assert!(!index_lists_version(b"", "0.0.15"));
        assert!(!index_lists_version(body, "0.0"));
    }

    #[test]
    fn cargo_builds_the_exact_locked_version_for_the_real_hardware() {
        let args = cargo_install_args(
            "0.0.16",
            "aarch64-apple-darwin",
            Path::new("/r"),
            Path::new("/t"),
        );
        assert_eq!(
            &args[..8],
            [
                "install",
                "tapid",
                "--version",
                "=0.0.16",
                "--locked",
                "--target",
                "aarch64-apple-darwin",
                "--root"
            ]
        );
        assert!(!args.iter().any(|arg| arg == "--git"
            || arg == "--path"
            || arg == "--registry"
            || arg == "--force"));
        let init = rustup_init_args("aarch64-apple-darwin");
        // A process translated by Rosetta must still install the arm64 toolchain.
        assert!(
            init.windows(2)
                .any(|pair| pair == ["--default-host", "aarch64-apple-darwin"])
        );
        assert!(init.contains(&"--no-modify-path".to_owned()));
    }

    #[test]
    fn only_macos_targets_can_build_from_source() {
        assert!(supported_target("aarch64-apple-darwin"));
        assert!(supported_target("x86_64-apple-darwin"));
        assert!(!supported_target("x86_64-unknown-linux-gnu"));
        assert!(!supported_target("x86_64-pc-windows-msvc"));
    }

    #[test]
    fn an_interrupted_build_leaves_no_directory_or_processes() {
        let directory = std::env::temp_dir().join(format!(
            "tapid-scope-test-{}-{}",
            std::process::id(),
            crate::filesystem::atomic::unique_nonce()
        ));
        fs::create_dir(&directory).unwrap();
        fs::write(directory.join("partial"), b"half-built").unwrap();
        // A stand-in "parent" that is already gone, as after a Ctrl-C.
        let mut parent = Command::new("true").spawn().unwrap();
        parent.wait().unwrap();
        let (mut scope_anchor, anchor_pid) = {
            use std::os::unix::process::CommandExt;
            let child = Command::new("sleep")
                .arg("600")
                .process_group(0)
                .spawn()
                .unwrap();
            let pid = child.id();
            (child, pid)
        };
        let status = {
            use std::os::unix::process::CommandExt;
            Command::new("/bin/sh")
                .args(["-c", CLEANER, "sh"])
                .arg(parent.id().to_string())
                .arg(anchor_pid.to_string())
                .arg(&directory)
                .process_group(0)
                .status()
                .unwrap()
        };
        assert!(status.success());
        assert!(!directory.exists(), "the private directory must be removed");
        // The cleaner terminated the anchor's group.
        assert!(scope_anchor.wait().unwrap().code().is_none());
    }

    // --- end-to-end with fake tools ------------------------------------------------

    use std::{collections::BTreeMap, os::unix::fs::PermissionsExt};

    struct Fake {
        responses: BTreeMap<String, Vec<u8>>,
        calls: Vec<String>,
    }

    impl Fetcher for Fake {
        fn fetch(&mut self, _: &str) -> Result<Vec<u8>, String> {
            panic!("unbounded fetch")
        }
        fn fetch_with_limit(&mut self, url: &str, _: usize) -> Result<Vec<u8>, String> {
            self.calls.push(url.to_owned());
            self.responses
                .get(url)
                .cloned()
                .ok_or_else(|| format!("unexpected URL {url}"))
        }
        fn fetch_metadata_with_limit(
            &mut self,
            _: &str,
            _: usize,
        ) -> Result<Vec<u8>, tapid_release_client::Error> {
            panic!("metadata fetch")
        }
    }

    fn scratch(label: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "tapid-source-test-{label}-{}-{}",
            std::process::id(),
            crate::filesystem::atomic::unique_nonce()
        ));
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn script(path: &Path, body: &str) {
        fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// The body of a fake `cargo` that records its arguments and environment and
    /// "installs" a `tapid` printing `tapid <reported>` into `--root`.
    fn cargo_body(log: &Path, reported: &str) -> String {
        format!(
            r#"case "$1" in
--version) echo "cargo 1.99.0 (fake)"; exit 0 ;;
install)
  printf '%s\n' "$@" > "{log}/cargo-args"
  env > "{log}/cargo-env"
  pwd > "{log}/cargo-cwd"
  while [ "$#" -gt 0 ]; do [ "$1" = --root ] && root="$2"; shift; done
  mkdir -p "$root/bin"
  printf '#!/bin/sh\necho "tapid {reported}"\n' > "$root/bin/tapid"
  chmod 755 "$root/bin/tapid" ;;
esac"#,
            log = log.display()
        )
    }

    fn rustc_body(host: &str) -> String {
        format!(
            r#"case "$1" in
-vV) printf 'rustc 1.99.0 (fake)\nbinary: rustc\nhost: {host}\nrelease: 1.99.0\n' ;;
--version) echo "rustc 1.99.0 (fake)" ;;
esac"#
        )
    }

    fn host(bin: &Path, home: &Path) -> HostEnvironment {
        HostEnvironment {
            path: bin.display().to_string(),
            home: Some(home.display().to_string()),
            rustup_home: Some(home.join("rustup").display().to_string()),
        }
    }

    fn index_for(version: &str) -> Fake {
        Fake {
            responses: [(
                SPARSE_INDEX_URL.to_owned(),
                format!("{{\"name\":\"tapid\",\"vers\":\"{version}\",\"yanked\":false}}\n")
                    .into_bytes(),
            )]
            .into_iter()
            .collect(),
            calls: vec![],
        }
    }

    fn archive_text(archive: &[u8]) -> String {
        let dir = scratch("archive");
        fs::write(dir.join("a.tar.gz"), archive).unwrap();
        let out = Command::new("tar")
            .arg("-xzOf")
            .arg(dir.join("a.tar.gz"))
            .arg("tapid")
            .output()
            .unwrap();
        assert!(out.status.success());
        let text = String::from_utf8(out.stdout).unwrap();
        fs::remove_dir_all(dir).unwrap();
        text
    }

    #[test]
    fn an_existing_toolchain_builds_the_exact_version_in_a_cleaned_environment() {
        let root = scratch("existing");
        let bin = root.join("bin");
        fs::create_dir(&bin).unwrap();
        script(&bin.join("xcode-select"), "exit 0");
        script(&bin.join("rustc"), &rustc_body("aarch64-apple-darwin"));
        script(&bin.join("cargo"), &cargo_body(&root, "0.0.16"));
        let mut fake = index_for("0.0.16");
        let mut lines = vec![];
        let built = build(
            &mut fake,
            &host(&bin, &root),
            "0.0.16",
            "aarch64-apple-darwin",
            &mut |line| lines.push(line.to_owned()),
        )
        .unwrap();
        assert_eq!(built.toolchain, "rustc 1.99.0 (fake)");
        assert!(!built.installed_toolchain);
        assert!(archive_text(&built.archive).contains("tapid 0.0.16"));
        // Only the crates.io index was fetched: no toolchain download, no fallback source.
        assert_eq!(fake.calls, [SPARSE_INDEX_URL]);
        assert!(
            lines
                .iter()
                .any(|line| line.contains("Building tapid 0.0.16"))
        );
        let args = fs::read_to_string(root.join("cargo-args")).unwrap();
        let args: Vec<_> = args.lines().collect();
        assert_eq!(
            &args[..7],
            [
                "install",
                "tapid",
                "--version",
                "=0.0.16",
                "--locked",
                "--target",
                "aarch64-apple-darwin"
            ]
        );
        let environment = fs::read_to_string(root.join("cargo-env")).unwrap();
        let keys: std::collections::BTreeSet<_> = environment
            .lines()
            .filter_map(|line| line.split('=').next())
            .collect();
        for key in [
            "RUSTFLAGS",
            "CARGO_ENCODED_RUSTFLAGS",
            "CARGO_REGISTRY_TOKEN",
            "CARGO_BUILD_TARGET",
            "RUSTC_WRAPPER",
            "SDKROOT",
        ] {
            assert!(!keys.contains(key), "{key} leaked into the build");
        }
        let cargo_home = environment
            .lines()
            .find_map(|line| line.strip_prefix("CARGO_HOME="))
            .unwrap();
        assert!(
            cargo_home.contains("tapid-source-build-"),
            "cargo must use a private home: {cargo_home}"
        );
        // The working directory is the private directory, so a project's .cargo/config.toml is never read.
        assert!(
            fs::read_to_string(root.join("cargo-cwd"))
                .unwrap()
                .contains("tapid-source-build-")
        );
        // This build's private directory (the parent of its CARGO_HOME) is gone, whatever other tests are doing.
        assert!(
            !Path::new(cargo_home).parent().unwrap().exists(),
            "private directory removed"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_binary_reporting_another_version_is_never_returned() {
        let root = scratch("wrong-version");
        let bin = root.join("bin");
        fs::create_dir(&bin).unwrap();
        script(&bin.join("xcode-select"), "exit 0");
        script(&bin.join("rustc"), &rustc_body("aarch64-apple-darwin"));
        script(&bin.join("cargo"), &cargo_body(&root, "0.0.15"));
        let result = build(
            &mut index_for("0.0.16"),
            &host(&bin, &root),
            "0.0.16",
            "aarch64-apple-darwin",
            &mut |_| {},
        );
        match result {
            Err(SourceBuildError::Failed(message)) => {
                assert!(message.contains("instead of 'tapid 0.0.16'"), "{message}")
            }
            other => panic!("unexpected {:?}", other.err()),
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn missing_command_line_tools_stop_before_any_download() {
        let root = scratch("no-clt");
        let bin = root.join("bin");
        fs::create_dir(&bin).unwrap();
        script(&bin.join("xcode-select"), "exit 2");
        let mut fake = index_for("0.0.16");
        let result = build(
            &mut fake,
            &host(&bin, &root),
            "0.0.16",
            "aarch64-apple-darwin",
            &mut |_| {},
        );
        assert_eq!(
            result.err(),
            Some(SourceBuildError::CommandLineToolsMissing)
        );
        assert!(fake.calls.is_empty());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_version_missing_from_crates_io_is_reported_without_another_source() {
        let root = scratch("unpublished");
        let bin = root.join("bin");
        fs::create_dir(&bin).unwrap();
        script(&bin.join("xcode-select"), "exit 0");
        let mut fake = index_for("0.0.15");
        let result = build(
            &mut fake,
            &host(&bin, &root),
            "0.0.16",
            "aarch64-apple-darwin",
            &mut |_| {},
        );
        assert_eq!(
            result.err(),
            Some(SourceBuildError::NotPublished {
                version: "0.0.16".into()
            })
        );
        assert_eq!(
            fake.calls,
            [SPARSE_INDEX_URL],
            "no git, tag or other fallback is consulted"
        );
        // An unreachable index is a failure to check, not a claim that the version is unpublished.
        let mut offline = Fake {
            responses: BTreeMap::new(),
            calls: vec![],
        };
        assert!(matches!(
            build(&mut offline, &host(&bin, &root), "0.0.16", "aarch64-apple-darwin", &mut |_| {}),
            Err(SourceBuildError::Failed(message)) if message.contains("cannot reach the crates.io index")
        ));
        fs::remove_dir_all(root).unwrap();
    }

    fn rustup_init_script(root: &Path) -> String {
        format!(
            r#"printf '%s\n' "$@" > "{root}/rustup-args"
env > "{root}/rustup-env"
mkdir -p "$CARGO_HOME/bin"
cat > "$CARGO_HOME/bin/rustc" <<'EOF'
#!/bin/sh
{rustc}
EOF
cat > "$CARGO_HOME/bin/cargo" <<'EOF'
#!/bin/sh
{cargo}
EOF
chmod 755 "$CARGO_HOME/bin/rustc" "$CARGO_HOME/bin/cargo""#,
            root = root.display(),
            rustc = rustc_body("aarch64-apple-darwin"),
            cargo = cargo_body(root, "0.0.16"),
        )
    }

    fn fake_with_rustup(root: &Path, sha: Option<String>) -> Fake {
        let init = format!("#!/bin/sh\n{}\n", rustup_init_script(root)).into_bytes();
        let digest = sha.unwrap_or_else(|| format!("{:x}", Sha256::digest(&init)));
        let mut fake = index_for("0.0.16");
        let base = "https://static.rust-lang.org/rustup/dist/aarch64-apple-darwin/rustup-init";
        fake.responses.insert(base.into(), init);
        fake.responses.insert(
            format!("{base}.sha256"),
            format!("{digest}  rustup-init\n").into_bytes(),
        );
        fake
    }

    #[test]
    fn without_rust_a_checked_private_toolchain_for_the_real_hardware_is_used_and_removed() {
        let root = scratch("private");
        let bin = root.join("bin");
        fs::create_dir(&bin).unwrap();
        script(&bin.join("xcode-select"), "exit 0");
        // A Rust whose host is Intel, as under Rosetta, cannot build the arm64 binary.
        script(&bin.join("rustc"), &rustc_body("x86_64-apple-darwin"));
        script(&bin.join("cargo"), &cargo_body(&root, "0.0.16"));
        let mut fake = fake_with_rustup(&root, None);
        let built = build(
            &mut fake,
            &host(&bin, &root),
            "0.0.16",
            "aarch64-apple-darwin",
            &mut |_| {},
        )
        .unwrap();
        assert!(built.installed_toolchain);
        assert!(archive_text(&built.archive).contains("tapid 0.0.16"));
        let init_args = fs::read_to_string(root.join("rustup-args")).unwrap();
        for expected in [
            "-y",
            "--no-modify-path",
            "--profile\nminimal",
            "--default-host\naarch64-apple-darwin",
        ] {
            assert!(
                init_args.contains(expected),
                "{expected} missing from {init_args}"
            );
        }
        let init_env = fs::read_to_string(root.join("rustup-env")).unwrap();
        for variable in ["RUSTUP_HOME=", "CARGO_HOME="] {
            let line = init_env
                .lines()
                .find(|line| line.starts_with(variable))
                .unwrap();
            assert!(
                line.contains("tapid-source-build-"),
                "{line} must be private"
            );
        }
        assert!(!init_env.contains("RUSTFLAGS"));
        let private = init_env
            .lines()
            .find_map(|line| line.strip_prefix("CARGO_HOME="))
            .unwrap();
        assert!(
            !Path::new(private).parent().unwrap().exists(),
            "the temporary toolchain is removed"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_rustup_init_that_fails_its_published_checksum_is_never_run() {
        let root = scratch("bad-sha");
        let bin = root.join("bin");
        fs::create_dir(&bin).unwrap();
        script(&bin.join("xcode-select"), "exit 0");
        let mut fake = fake_with_rustup(&root, Some("0".repeat(64)));
        let result = build(
            &mut fake,
            &host(&bin, &root),
            "0.0.16",
            "aarch64-apple-darwin",
            &mut |_| {},
        );
        match result {
            Err(SourceBuildError::Failed(message)) => assert!(
                message.contains("does not match its published SHA-256"),
                "{message}"
            ),
            other => panic!("unexpected {:?}", other.err()),
        }
        assert!(
            !root.join("rustup-args").exists(),
            "the unverified installer must not run"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_scope_removes_its_directory_and_stops_its_children() {
        let directory = private_directory().unwrap();
        let mut scope = Scope::new(directory.clone()).unwrap();
        let mut child = scope
            .command(Path::new("sleep"))
            .arg("600")
            .env("PATH", SYSTEM_PATH)
            .spawn()
            .unwrap();
        scope.finish();
        assert!(!directory.exists());
        assert!(
            child.wait().unwrap().code().is_none(),
            "the build step must be killed with its scope"
        );
    }
}
