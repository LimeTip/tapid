#![cfg(unix)]

use base64::Engine;
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf, process::Command};
use tapid_signatures::{TrustEnvelope, digest as envelope_digest};
use time::{Duration, OffsetDateTime, format_description::well_known::Rfc3339};

fn immutable_creation_time() -> String {
    (OffsetDateTime::now_utc() - Duration::days(3650))
        .format(&Rfc3339)
        .unwrap()
}

fn run_executable_with_retry(command: &mut Command) -> std::process::Output {
    for attempt in 0..5 {
        match command.output() {
            Ok(output) => return output,
            Err(error) if error.kind() == std::io::ErrorKind::ExecutableFileBusy && attempt < 4 => {
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            Err(error) => panic!("failed to execute test binary: {error}"),
        }
    }
    unreachable!("the retry loop always returns or panics");
}

struct Fixture {
    root: PathBuf,
    home: tapid_test_support::TempHome,
}

impl Fixture {
    fn new() -> Self {
        static NEXT_ID: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "tapid-upgrade-cli-{}-{}-{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(root.join("bin")).unwrap();
        fs::create_dir(root.join("release")).unwrap();
        fs::write(root.join("tapid"), b"old executable").unwrap();
        fs::write(root.join(".tapid-managed"), b"tapid-managed-v1\n").unwrap();
        fs::write(root.join("release/tapid"), b"new executable").unwrap();
        assert!(
            Command::new("tar")
                .env("COPYFILE_DISABLE", "1")
                .args(["-czf"])
                .arg(root.join("artifact.tar.gz"))
                .arg("-C")
                .arg(root.join("release"))
                .arg("tapid")
                .status()
                .unwrap()
                .success()
        );
        let bytes = fs::read(root.join("artifact.tar.gz")).unwrap();
        let digest = format!("{:x}", Sha256::digest(&bytes));
        let targets = [
            "aarch64-apple-darwin",
            "aarch64-unknown-linux-gnu",
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-musl",
            "x86_64-unknown-linux-musl",
        ];
        let mut record = String::from("tapid-release-v1\t0.0.11\n");
        for target in targets {
            record.push_str(&format!("{target}\ttapid-0.0.11-{target}.tar.gz\t{}\t{digest}\thttps://downloads.example.com/artifact/{target}\n", bytes.len()));
        }
        fs::write(root.join("release.tsv"), record).unwrap();
        let secret = [7_u8; 32];
        let signing_key = SigningKey::from_bytes(&secret);
        let public_key = signing_key.verifying_key().to_bytes();
        let keyring = serde_json::json!({
            "version": tapid_signatures::KEY_RING_VERSION,
            "keys": [{
                "key_id": "test-release-key",
                "algorithm": tapid_signatures::SIGNATURE_ALGORITHM,
                "public_key": base64::engine::general_purpose::STANDARD.encode(public_key),
                "fingerprint": envelope_digest(&public_key).unwrap(),
            }]
        });
        fs::write(
            root.join("keyring.json"),
            serde_json::to_vec(&keyring).unwrap(),
        )
        .unwrap();
        let record_bytes = fs::read(root.join("release.tsv")).unwrap();
        let created_at = immutable_creation_time();
        let sidecar = TrustEnvelope::unsigned(
            "tapid-release-v1",
            envelope_digest(&record_bytes).unwrap(),
            serde_json::json!({
                "schema": "tapid-release-v1-immutable-signature",
                "created_at": created_at,
            }),
        )
        .sign("test-release-key", &secret)
        .unwrap();
        fs::write(
            root.join("release.tsv.sig"),
            serde_json::to_vec(&sidecar).unwrap(),
        )
        .unwrap();
        fs::write(
            root.join("bin/curl"),
            r#"#!/bin/sh
for url do :; done
printf '%s\n' "$url" >> "$FIXTURE/requests"
case "$url" in
  https://limetip.com/*) if [ -e "$FIXTURE/primary-down" ]; then exit 22; fi ;;
esac
case "$url" in
  https://limetip.com/tapid/releases/v1/latest.tsv|https://custom.test/latest.tsv) /bin/cat "$FIXTURE/release.tsv" ;;
  https://limetip.com/tapid/releases/v1/latest.tsv.sig|https://custom.test/latest.tsv.sig) /bin/cat "$FIXTURE/release.tsv.sig" ;;
  https://github.com/LimeTip/tapid/releases/latest/download/tapid-release-v1.tsv) /bin/cat "$FIXTURE/${GITHUB_RECORD:-release.tsv}" ;;
  https://github.com/LimeTip/tapid/releases/latest/download/tapid-release-v1.tsv.sig) /bin/cat "$FIXTURE/release.tsv.sig" ;;
  */artifact/*) /bin/cat "$FIXTURE/artifact.tar.gz" ;;
  *) echo "unexpected URL" >&2; exit 99 ;;
esac
"#,
        )
        .unwrap();
        fs::set_permissions(root.join("bin/curl"), fs::Permissions::from_mode(0o755)).unwrap();
        Self {
            root,
            home: tapid_test_support::TempHome::new("upgrade-cli").unwrap(),
        }
    }

    fn upgrade(&self, extra: &[&str]) -> std::process::Output {
        self.upgrade_from(extra, &self.root)
    }

    fn upgrade_with_path(&self, path: &std::ffi::OsStr) -> std::process::Output {
        self.upgrade_command(&[], &self.root)
            .env("PATH", path)
            .output()
            .unwrap()
    }

    fn upgrade_from(&self, extra: &[&str], project: &std::path::Path) -> std::process::Output {
        self.upgrade_command(extra, project).output().unwrap()
    }

    fn upgrade_command(&self, extra: &[&str], project: &std::path::Path) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_tapid"));
        command
            .current_dir(project)
            .args(["upgrade", "--destination"])
            .arg(self.root.join("tapid"))
            .args(extra)
            .env_remove("TAPID_STABLE_ENDPOINTS")
            .env_remove("TAPID_RELEASE_KEYRING")
            .env_remove("TAPID_RELEASE_RECORD_URL")
            .env("PATH", self.root.join("bin"))
            .env("FIXTURE", &self.root)
            .env("HOME", self.home.path())
            .env("TAPID_RELEASE_KEYRING", self.root.join("keyring.json"));
        command
    }

    fn resign_record(&self) {
        let record = fs::read(self.root.join("release.tsv")).unwrap();
        let created_at = immutable_creation_time();
        let sidecar = TrustEnvelope::unsigned(
            "tapid-release-v1",
            envelope_digest(&record).unwrap(),
            serde_json::json!({
                "schema": "tapid-release-v1-immutable-signature",
                "created_at": created_at,
            }),
        )
        .sign("test-release-key", &[7_u8; 32])
        .unwrap();
        fs::write(
            self.root.join("release.tsv.sig"),
            serde_json::to_vec(&sidecar).unwrap(),
        )
        .unwrap();
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn repeated_upgrade_reports_already_current_without_replacing_files() {
    use std::os::unix::fs::MetadataExt;
    let fixture = Fixture::new();
    let first = fixture.upgrade(&[]);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert!(String::from_utf8_lossy(&first.stdout).contains("Upgraded Tapid to 0.0.11"));
    let inode = fs::metadata(fixture.root.join("tapid")).unwrap().ino();
    let state = fs::read(fixture.root.join(".tapid-release-state.json")).unwrap();
    let second = fixture.upgrade(&[]);
    assert!(second.status.success());
    let stdout = String::from_utf8_lossy(&second.stdout);
    assert!(
        stdout.contains("Tapid 0.0.11 is already up to date"),
        "{stdout}"
    );
    assert!(!stdout.contains("Upgraded"), "{stdout}");
    assert_eq!(
        fs::metadata(fixture.root.join("tapid")).unwrap().ino(),
        inode
    );
    assert_eq!(
        fs::read(fixture.root.join(".tapid-release-state.json")).unwrap(),
        state
    );
}

#[test]
fn default_discovery_uses_owned_record_without_signed_or_github_probes() {
    let fixture = Fixture::new();
    let output = fixture.upgrade(&[]);
    assert!(output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("curl:"), "{stderr}");
    assert!(
        !String::from_utf8_lossy(&output.stdout)
            .contains("independent signature verification was not performed")
    );
}

#[test]
fn a_package_command_named_curl_cannot_serve_release_metadata() {
    let fixture = Fixture::new();
    let package_bin = fixture.root.join("app/node_modules/.bin");
    fs::create_dir_all(&package_bin).unwrap();
    let marker = fixture.root.join("package-curl-ran");
    fs::write(
        package_bin.join("curl"),
        format!("#!/bin/sh\n: > '{}'\nexit 22\n", marker.display()),
    )
    .unwrap();
    fs::set_permissions(package_bin.join("curl"), fs::Permissions::from_mode(0o755)).unwrap();
    let path = std::env::join_paths([package_bin, fixture.root.join("bin")]).unwrap();
    let output = fixture.upgrade_with_path(&path);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!marker.exists());
}

#[test]
fn already_installed_release_initializes_recovery_without_replacing_executable() {
    use std::os::unix::fs::MetadataExt;
    let fixture = Fixture::new();
    fs::write(fixture.root.join("tapid"), b"new executable").unwrap();
    let inode = fs::metadata(fixture.root.join("tapid")).unwrap().ino();
    let output = fixture.upgrade(&[]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("already up to date"));
    assert_eq!(
        fs::metadata(fixture.root.join("tapid")).unwrap().ino(),
        inode
    );
    let state: serde_json::Value =
        serde_json::from_slice(&fs::read(fixture.root.join(".tapid-release-state.json")).unwrap())
            .unwrap();
    assert_eq!(state["verification"], "signature");
}

#[test]
fn dry_run_leaves_executable_and_recovery_state_untouched() {
    let fixture = Fixture::new();
    let output = fixture.upgrade(&["--dry-run"]);
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("dry-run did not replace"));
    assert_eq!(
        fs::read(fixture.root.join("tapid")).unwrap(),
        b"old executable"
    );
    assert!(!fixture.root.join(".tapid-release-state.json").exists());
}

#[test]
fn cached_recovery_does_not_claim_latest_or_upgrade() {
    let fixture = Fixture::new();
    assert!(fixture.upgrade(&[]).status.success());
    fs::remove_file(fixture.root.join("release.tsv")).unwrap();
    let unchanged = fixture.upgrade(&[]);
    assert!(unchanged.status.success());
    let stdout = String::from_utf8_lossy(&unchanged.stdout);
    assert!(
        stdout.contains("could not check the latest stable release"),
        "{stdout}"
    );
    assert!(
        stdout.contains("already matches the cached release"),
        "{stdout}"
    );
    assert!(
        !stdout.contains("up to date") && !stdout.contains("Upgraded"),
        "{stdout}"
    );

    fs::write(fixture.root.join("tapid"), b"damaged executable").unwrap();
    let restored = fixture.upgrade(&[]);
    if cfg!(target_env = "musl") {
        assert!(!restored.status.success());
        assert!(
            String::from_utf8_lossy(&restored.stderr)
                .contains("cannot recover cached release without target-bound cache metadata")
        );
        assert_eq!(
            fs::read(fixture.root.join("tapid")).unwrap(),
            b"damaged executable"
        );
    } else {
        assert!(
            restored.status.success(),
            "{}",
            String::from_utf8_lossy(&restored.stderr)
        );
        let stdout = String::from_utf8_lossy(&restored.stdout);
        assert!(
            stdout.contains("Restored Tapid 0.0.11 from the cached release"),
            "{stdout}"
        );
        assert!(!stdout.contains("Upgraded"), "{stdout}");
        assert_eq!(
            fs::read(fixture.root.join("tapid")).unwrap(),
            b"new executable"
        );
    }
}

#[test]
fn unavailable_release_without_cache_reports_failure() {
    let fixture = Fixture::new();
    fs::remove_file(fixture.root.join("release.tsv")).unwrap();
    let output = fixture.upgrade(&[]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("release discovery unavailable"));
    assert_eq!(
        fs::read(fixture.root.join("tapid")).unwrap(),
        b"old executable"
    );
}

#[test]
fn identical_executable_still_requires_valid_release_checksum() {
    let fixture = Fixture::new();
    fs::write(fixture.root.join("tapid"), b"new executable").unwrap();
    let record = fs::read_to_string(fixture.root.join("release.tsv")).unwrap();
    let digest = record.lines().nth(1).unwrap().split('\t').nth(3).unwrap();
    fs::write(
        fixture.root.join("release.tsv"),
        record.replace(digest, &"0".repeat(64)),
    )
    .unwrap();
    let output = fixture.upgrade(&[]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("does not bind the record"));
    assert!(!String::from_utf8_lossy(&output.stdout).contains("up to date"));
    assert!(!fixture.root.join(".tapid-release-state.json").exists());
}

#[test]
fn provider_migration_and_major_version_upgrade_need_no_client_changes() {
    let fixture = Fixture::new();
    assert!(fixture.upgrade(&[]).status.success());
    let record = fs::read_to_string(fixture.root.join("release.tsv")).unwrap();
    fs::write(
        fixture.root.join("release.tsv"),
        record
            .replace("0.0.11", "1.0.0")
            .replace("downloads.example.com", "gitlab.example.org"),
    )
    .unwrap();
    fixture.resign_record();
    fs::write(fixture.root.join("tapid"), b"previous version executable").unwrap();
    let output = fixture.upgrade(&[]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("Upgraded Tapid to 1.0.0"));
    let requests = fs::read_to_string(fixture.root.join("requests")).unwrap();
    assert!(requests.contains("https://gitlab.example.org/artifact"));
    assert!(!requests.contains("api.github.com") && !requests.contains("stable.json"));
}

#[test]
fn unreachable_primary_uses_signed_github_release_record() {
    let fixture = Fixture::new();
    fs::write(fixture.root.join("primary-down"), b"").unwrap();
    let output = fixture.upgrade(&[]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("limetip.com was unreachable"), "{stdout}");
    assert!(stdout.contains("Upgraded Tapid to 0.0.11"), "{stdout}");
    let requests = fs::read_to_string(fixture.root.join("requests")).unwrap();
    assert!(requests.contains(
        "https://github.com/LimeTip/tapid/releases/latest/download/tapid-release-v1.tsv.sig"
    ));
}

#[test]
fn fallback_record_still_requires_a_valid_signature() {
    let fixture = Fixture::new();
    fs::write(fixture.root.join("primary-down"), b"").unwrap();
    // A well-formed record the retained sidecar does not bind.
    let record = fs::read_to_string(fixture.root.join("release.tsv"))
        .unwrap()
        .replace("0.0.11", "0.0.12");
    fs::write(fixture.root.join("github.tsv"), record).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_tapid"));
    let output = command
        .current_dir(&fixture.root)
        .args(["upgrade", "--destination"])
        .arg(fixture.root.join("tapid"))
        .env_remove("TAPID_STABLE_ENDPOINTS")
        .env_remove("TAPID_RELEASE_RECORD_URL")
        .env("PATH", fixture.root.join("bin"))
        .env("FIXTURE", &fixture.root)
        .env("GITHUB_RECORD", "github.tsv")
        .env("HOME", fixture.home.path())
        .env("TAPID_RELEASE_KEYRING", fixture.root.join("keyring.json"))
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("does not bind the record"));
    assert!(!String::from_utf8_lossy(&output.stdout).contains("Upgraded"));
}

#[test]
fn invalid_primary_record_does_not_fall_back_to_github() {
    let fixture = Fixture::new();
    fs::write(fixture.root.join("release.tsv"), b"invalid record\n").unwrap();
    assert!(!fixture.upgrade(&[]).status.success());
    let requests = fs::read_to_string(fixture.root.join("requests")).unwrap();
    assert!(
        !requests
            .lines()
            .any(|line| line.starts_with("https://github.com/"))
    );
}

#[test]
fn explicit_record_url_never_falls_back_to_github() {
    let fixture = Fixture::new();
    fs::write(fixture.root.join("primary-down"), b"").unwrap();
    let output = fixture.upgrade(&[
        "--release-url",
        "https://limetip.com/tapid/releases/v1/latest.tsv",
    ]);
    assert!(!output.status.success());
    let requests = fs::read_to_string(fixture.root.join("requests")).unwrap();
    assert!(
        !requests
            .lines()
            .any(|line| line.starts_with("https://github.com/"))
    );
}

#[test]
fn explicit_release_record_url_overrides_default_discovery() {
    let fixture = Fixture::new();
    let output = fixture.upgrade(&["--release-url", "https://custom.test/latest.tsv"]);
    assert!(output.status.success());
    let requests = fs::read_to_string(fixture.root.join("requests")).unwrap();
    assert!(requests.starts_with("https://custom.test/latest.tsv\n"));
    assert!(!requests.contains("limetip.com"));
}

#[test]
fn rejected_record_or_artifact_never_uses_existing_recovery_cache() {
    let fixture = Fixture::new();
    assert!(fixture.upgrade(&[]).status.success());
    let record = fs::read(fixture.root.join("release.tsv")).unwrap();
    let executable = fs::read(fixture.root.join("tapid")).unwrap();
    let state = fs::read(fixture.root.join(".tapid-release-state.json")).unwrap();
    fs::write(fixture.root.join("release.tsv"), b"invalid record\n").unwrap();
    assert!(!fixture.upgrade(&[]).status.success());
    fs::write(fixture.root.join("release.tsv"), record).unwrap();
    fixture.resign_record();
    fs::write(fixture.root.join("artifact.tar.gz"), b"corrupted").unwrap();
    assert!(!fixture.upgrade(&[]).status.success());
    assert_eq!(fs::read(fixture.root.join("tapid")).unwrap(), executable);
    assert_eq!(
        fs::read(fixture.root.join(".tapid-release-state.json")).unwrap(),
        state
    );
}

#[test]
fn earlier_release_is_rejected_after_successful_upgrade() {
    let fixture = Fixture::new();
    assert!(fixture.upgrade(&[]).status.success());
    let record = fs::read_to_string(fixture.root.join("release.tsv")).unwrap();
    fs::write(
        fixture.root.join("release.tsv"),
        record.replace("0.0.11", "0.0.10"),
    )
    .unwrap();
    fixture.resign_record();
    let output = fixture.upgrade(&[]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("ReleaseDowngrade"));
}

#[test]
fn matching_new_install_refreshes_old_recovery_state() {
    let fixture = Fixture::new();
    assert!(fixture.upgrade(&[]).status.success());
    let record = fs::read_to_string(fixture.root.join("release.tsv")).unwrap();
    fs::write(
        fixture.root.join("release.tsv"),
        record.replace("0.0.11", "1.0.0"),
    )
    .unwrap();
    fixture.resign_record();
    let output = fixture.upgrade(&[]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let state: serde_json::Value =
        serde_json::from_slice(&fs::read(fixture.root.join(".tapid-release-state.json")).unwrap())
            .unwrap();
    assert_eq!(state["release_floor"], "1.0.0");
    fs::remove_file(fixture.root.join("release.tsv")).unwrap();
    let cached = fixture.upgrade(&[]);
    assert!(cached.status.success());
    assert!(
        String::from_utf8_lossy(&cached.stdout)
            .contains("Tapid 1.0.0 already matches the cached release")
    );
}

#[test]
fn fresh_self_upgrade_rejects_an_older_release_without_state() {
    let fixture = Fixture::new();
    let install_dir = fixture.root.join("fresh-self");
    fs::create_dir(&install_dir).unwrap();
    let executable = install_dir.join("tapid");
    fs::copy(env!("CARGO_BIN_EXE_tapid"), &executable).unwrap();
    fs::write(install_dir.join(".tapid-managed"), b"tapid-managed-v1\n").unwrap();
    let record = fs::read_to_string(fixture.root.join("release.tsv")).unwrap();
    fs::write(
        fixture.root.join("release.tsv"),
        record.replace("0.0.11", "0.0.10"),
    )
    .unwrap();
    fixture.resign_record();
    let output = run_executable_with_retry(
        Command::new(&executable)
            .arg("upgrade")
            .env_remove("TAPID_RELEASE_RECORD_URL")
            .env_remove("TAPID_STABLE_ENDPOINTS")
            .env_remove("TAPID_RELEASE_KEYRING")
            .env("PATH", fixture.root.join("bin"))
            .env("FIXTURE", &fixture.root)
            .env("TAPID_RELEASE_KEYRING", fixture.root.join("keyring.json")),
    );
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("refusing to downgrade running Tapid")
    );
    assert!(!install_dir.join(".tapid-release-state.json").exists());
}

#[test]
fn signed_same_version_archive_replay_preserves_executable_and_state() {
    let fixture = Fixture::new();
    let first = fixture.upgrade(&[]);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let before = fs::read(fixture.root.join("tapid")).unwrap();
    let state = fs::read(fixture.root.join(".tapid-release-state.json")).unwrap();
    fs::write(
        fixture.root.join("release/tapid"),
        b"different executable for same release",
    )
    .unwrap();
    assert!(
        Command::new("tar")
            .env("COPYFILE_DISABLE", "1")
            .arg("-czf")
            .arg(fixture.root.join("artifact.tar.gz"))
            .arg("-C")
            .arg(fixture.root.join("release"))
            .arg("tapid")
            .status()
            .unwrap()
            .success()
    );
    let bytes = fs::read(fixture.root.join("artifact.tar.gz")).unwrap();
    let digest = format!("{:x}", Sha256::digest(&bytes));
    let record = fs::read_to_string(fixture.root.join("release.tsv")).unwrap();
    let mut lines = record.lines();
    let mut changed = format!("{}\n", lines.next().unwrap());
    for line in lines {
        let fields: Vec<_> = line.split('\t').collect();
        changed.push_str(&format!(
            "{}\t{}\t{}\t{digest}\t{}\n",
            fields[0],
            fields[1],
            bytes.len(),
            fields[4]
        ));
    }
    fs::write(fixture.root.join("release.tsv"), changed).unwrap();
    fixture.resign_record();
    for extra in [vec![], vec!["--dry-run"]] {
        let rejected = fixture.upgrade(&extra);
        assert!(!rejected.status.success());
        assert!(
            String::from_utf8_lossy(&rejected.stderr).contains("same release version"),
            "{}",
            String::from_utf8_lossy(&rejected.stderr)
        );
        assert_eq!(fs::read(fixture.root.join("tapid")).unwrap(), before);
        assert_eq!(
            fs::read(fixture.root.join(".tapid-release-state.json")).unwrap(),
            state
        );
    }
}

#[test]
fn signed_upgrade_selects_the_host_target_through_the_cli() {
    let fixture = Fixture::new();
    let output = fixture.upgrade(&[]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let target = match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => "aarch64-apple-darwin",
        ("macos", "x86_64") => "x86_64-apple-darwin",
        ("linux", "aarch64") if cfg!(target_env = "musl") => "aarch64-unknown-linux-musl",
        ("linux", "x86_64") if cfg!(target_env = "musl") => "x86_64-unknown-linux-musl",
        ("linux", "aarch64") => "aarch64-unknown-linux-gnu",
        ("linux", "x86_64") => "x86_64-unknown-linux-gnu",
        _ => panic!("unsupported test target"),
    };
    let requests = fs::read_to_string(fixture.root.join("requests")).unwrap();
    assert!(
        requests
            .lines()
            .any(|url| url == format!("https://downloads.example.com/artifact/{target}")),
        "CLI did not fetch the signed artifact for {target}: {requests}"
    );
}

#[test]
fn lifecycle_operations_preserve_project_state() {
    let fixture = Fixture::new();
    let project = tapid_test_support::TempProject::new("upgrade-project-preservation").unwrap();
    for (path, bytes) in [
        (
            "package.json",
            b"{\"dependencies\":{\"fixture\":\"1.0.0\"}}\n".as_slice(),
        ),
        ("tapid.lock", b"lockfile sentinel\n"),
        ("node_modules/fixture/index.js", b"export default 42;\n"),
        (".tapid-store/fixture/data", b"verified graph sentinel\n"),
    ] {
        project.write(path, bytes).unwrap();
    }
    fn snapshot(root: &std::path::Path) -> Vec<(PathBuf, Option<Vec<u8>>)> {
        fn visit(
            root: &std::path::Path,
            path: &std::path::Path,
            entries: &mut Vec<(PathBuf, Option<Vec<u8>>)>,
        ) {
            for entry in fs::read_dir(path).unwrap() {
                let path = entry.unwrap().path();
                let directory = path.is_dir();
                entries.push((
                    path.strip_prefix(root).unwrap().to_path_buf(),
                    if directory {
                        None
                    } else {
                        Some(fs::read(&path).unwrap())
                    },
                ));
                if directory {
                    visit(root, &path, entries);
                }
            }
        }
        let mut entries = Vec::new();
        visit(root, root, &mut entries);
        entries.sort();
        entries
    }
    let before = snapshot(project.path());
    for arguments in [&["--dry-run"][..], &[][..], &[][..]] {
        let output = fixture.upgrade_from(arguments, project.path());
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(snapshot(project.path()), before);
    }
    fs::write(fixture.root.join("release.tsv"), b"invalid metadata\n").unwrap();
    assert!(!fixture.upgrade_from(&[], project.path()).status.success());
    assert_eq!(snapshot(project.path()), before);
    fs::remove_file(fixture.root.join("release.tsv")).unwrap();
    fs::write(fixture.root.join("tapid"), b"damaged executable").unwrap();
    let recovery = fixture.upgrade_from(&[], project.path());
    if cfg!(target_env = "musl") {
        assert!(!recovery.status.success());
        assert!(
            String::from_utf8_lossy(&recovery.stderr)
                .contains("cannot recover cached release without target-bound cache metadata")
        );
        assert_eq!(
            fs::read(fixture.root.join("tapid")).unwrap(),
            b"damaged executable"
        );
    } else {
        assert!(
            recovery.status.success(),
            "{}",
            String::from_utf8_lossy(&recovery.stderr)
        );
        assert!(String::from_utf8_lossy(&recovery.stdout).contains("Restored Tapid"));
        assert_eq!(
            fs::read(fixture.root.join("tapid")).unwrap(),
            b"new executable"
        );
    }
    assert_eq!(snapshot(project.path()), before);
}

#[test]
fn json_upgrade_reports_a_machine_readable_result() {
    let fixture = Fixture::new();
    let output = fixture.upgrade(&["--json"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["schema"], "tapid-upgrade-v1");
    assert_eq!(result["status"], "upgraded");
    assert_eq!(result["version"], "0.0.11");
    assert_eq!(result["verification"], "signature");
    assert!(result["source_build"].is_null());
    let again: serde_json::Value =
        serde_json::from_slice(&fixture.upgrade(&["--json"]).stdout).unwrap();
    assert_eq!(again["status"], "already_current");
    let dry: serde_json::Value =
        serde_json::from_slice(&fixture.upgrade(&["--json", "--dry-run"]).stdout).unwrap();
    assert_eq!(dry["status"], "dry_run");
}

#[test]
fn json_upgrade_failure_is_structured_and_leaves_the_executable_alone() {
    let fixture = Fixture::new();
    let output = fixture.upgrade(&[
        "--json",
        "--release-url",
        "https://nowhere.example.test/latest.tsv",
    ]);
    assert_eq!(output.status.code(), Some(1));
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["schema"], "tapid-upgrade-v1");
    assert_eq!(result["status"], "error");
    assert_eq!(result["code"], "upgrade_failed");
    assert!(
        result["message"]
            .as_str()
            .unwrap()
            .contains("release discovery unavailable")
    );
    assert!(result["next_command"].is_null());
    assert_eq!(
        fs::read(fixture.root.join("tapid")).unwrap(),
        b"old executable"
    );
}

#[test]
#[cfg(target_os = "linux")] // the fixture removes the Linux rows, so only a Linux host lacks an archive
fn a_platform_without_a_source_build_keeps_the_plain_missing_binary_message() {
    let fixture = Fixture::new();
    let record = fs::read_to_string(fixture.root.join("release.tsv")).unwrap();
    let kept: String = record
        .lines()
        .filter(|line| !line.contains("-unknown-linux-gnu"))
        .map(|line| format!("{line}\n"))
        .collect();
    fs::write(fixture.root.join("release.tsv"), kept).unwrap();
    fixture.resign_record();
    let output = fixture.upgrade(&["--build-from-source"]);
    assert_eq!(output.status.code(), Some(1));
    // Linux hosts never build from source, even when the flag is given.
    assert!(String::from_utf8_lossy(&output.stderr).contains("this release has no binary for"));
    assert_eq!(
        fs::read(fixture.root.join("tapid")).unwrap(),
        b"old executable"
    );
}
