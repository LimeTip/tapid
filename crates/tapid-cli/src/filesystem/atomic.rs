use sha2::{Digest, Sha256};

pub(crate) const MAX_ARTIFACT_BYTES: usize = 512 * 1024 * 1024;
use std::{
    fs, io,
    path::{Path, PathBuf},
};
use tapid_archive::{ArchiveFormat, ArchiveLimits, extract_to};

pub(crate) fn unique_nonce() -> u128 {
    // Wall-clock resolution can be coarser than concurrent calls, especially on
    // macOS. Keep names distinct even within one clock tick or after clock rollback.
    static LAST_NONCE: std::sync::Mutex<u128> = std::sync::Mutex::new(0);
    let mut last = LAST_NONCE.lock().unwrap_or_else(|error| error.into_inner());
    let clock = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    *last = clock.max(*last + 1);
    *last
}

pub(crate) fn materialize_artifact(name: &str, bytes: &[u8]) -> Result<Vec<u8>, String> {
    if name.ends_with(".zip") {
        return Err(
            "verified Windows zip artifacts are unsupported: refusing unsafe extraction".into(),
        );
    }
    if !name.ends_with(".tar.gz") {
        return Err("verified artifact has an unsupported archive format".into());
    }
    let temp = std::env::temp_dir().join(format!(
        "tapid-artifact-{}-{}",
        std::process::id(),
        unique_nonce()
    ));
    let result = (|| {
        let limits = ArchiveLimits {
            identical_repeats: false,
            ..ArchiveLimits::default()
        };
        extract_to(bytes, ArchiveFormat::TarGz, &temp, limits)
            .map_err(|e| format!("cannot safely extract verified artifact: {e}"))?;
        let mut entries = fs::read_dir(&temp)
            .map_err(|e| e.to_string())?
            .filter_map(|entry| match entry {
                Ok(entry) if entry.file_name() == ".tapid-executable-modes" => None,
                other => Some(other),
            });
        let first = entries.next().transpose().map_err(|e| e.to_string())?;
        let Some(first) = first else {
            return Err("verified artifact does not contain a tapid executable".into());
        };
        if entries.next().is_some() {
            return Err("verified artifact must contain exactly one member named tapid".into());
        }
        let path = first.path();
        let name = path
            .file_name()
            .and_then(|v| v.to_str())
            .unwrap_or_default();
        if name != "tapid" && name != "tapid.exe" {
            return Err("verified artifact must contain exactly one member named tapid".into());
        }
        let metadata = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
        if !metadata.file_type().is_file() {
            return Err("verified artifact tapid member must be a regular file".into());
        }
        fs::read(path).map_err(|e| e.to_string())
    })();
    let _ = fs::remove_dir_all(&temp);
    result
}

pub(crate) fn validate_upgrade_destination(path: &Path) -> Result<(), String> {
    let metadata = fs::symlink_metadata(path).map_err(|e| {
        format!(
            "cannot inspect upgrade destination '{}': {e}",
            path.display()
        )
    })?;
    if !metadata.file_type().is_file() {
        return Err("upgrade destination must be a regular file".into());
    }
    let marker = path
        .parent()
        .unwrap_or(Path::new("."))
        .join(".tapid-managed");
    let marker_metadata = match fs::symlink_metadata(&marker) {
        Ok(metadata) => metadata,
        Err(_) => {
            return Err(format!(
                "refusing to replace unmarked non-Tapid-managed destination '{}'; expected {}",
                path.display(),
                marker.display()
            ));
        }
    };
    if !marker_metadata.file_type().is_file() {
        return Err("Tapid ownership marker must be a regular file".into());
    }
    let marker_bytes = fs::read(&marker).map_err(|e| {
        format!(
            "cannot read Tapid ownership marker '{}': {e}",
            marker.display()
        )
    })?;
    if marker_bytes != b"tapid-managed-v1\n" {
        return Err(format!(
            "refusing to replace unmarked non-Tapid-managed destination '{}'; expected {}",
            path.display(),
            marker.display()
        ));
    }
    Ok(())
}

pub(crate) fn replace_executable(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let temp = path.with_file_name(format!(
        ".tapid-upgrade-{}-{}",
        std::process::id(),
        unique_nonce()
    ));
    write_synced_file(&temp, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(path)
            .map_err(|e| e.to_string())?
            .permissions()
            .mode()
            | 0o111;
        if let Err(error) = fs::set_permissions(&temp, fs::Permissions::from_mode(mode)) {
            let _ = fs::remove_file(&temp);
            return Err(error.to_string());
        }
        fs::rename(&temp, path).map_err(|e| {
            let _ = fs::remove_file(&temp);
            e.to_string()
        })
    }
    #[cfg(windows)]
    {
        let backup = path.with_file_name(format!(
            ".tapid-old-{}-{}",
            std::process::id(),
            unique_nonce()
        ));
        fs::rename(path, &backup).map_err(|e| {
            let _ = fs::remove_file(&temp);
            e.to_string()
        })?;
        match fs::rename(&temp, path) {
            Ok(()) => {
                let _ = fs::remove_file(&backup);
                Ok(())
            }
            Err(error) => {
                let _ = fs::remove_file(path);
                let restore = fs::rename(&backup, path);
                if let Err(restore_error) = restore {
                    return Err(format!(
                        "{error}; could not restore old executable: {restore_error}"
                    ));
                }
                let _ = fs::remove_file(&temp);
                Err(error.to_string())
            }
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = fs::remove_file(&temp);
        Err("executable replacement is unsupported on this operating system".into())
    }
}

fn write_synced_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|error| error.to_string())?;
    crate::filesystem::activation::test_crash_at("lockfile_writing");
    let result = io::Write::write_all(&mut file, bytes).and_then(|_| file.sync_all());
    if let Err(error) = result {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(error.to_string());
    }
    Ok(())
}

/// Inject rename failures only in debug builds so CLI tests can exercise failed rollback.
fn rename_lockfile(from: &Path, to: &Path) -> io::Result<()> {
    if cfg!(debug_assertions) {
        let failure = std::env::var("TAPID_TEST_LOCKFILE_RENAME_FAILURE").unwrap_or_default();
        let replacement = from.extension().is_some_and(|extension| extension == "tmp")
            && matches!(failure.as_str(), "replace" | "replace-and-rollback");
        let rollback = from.extension().is_some_and(|extension| extension == "bak")
            && failure == "replace-and-rollback";
        if replacement || rollback {
            return Err(io::Error::other("injected lockfile rename failure"));
        }
    }
    fs::rename(from, to)
}

/// Commit one lockfile without moving the old destination away or requiring later rollback.
/// The synced staging file is in the destination directory so publication uses one rename.
pub(crate) fn publish_lockfile(path: &Path, contents: &str) -> Result<(), String> {
    let temp = path.with_file_name(format!(
        ".tapid-lock-{}-{}.tmp",
        std::process::id(),
        unique_nonce()
    ));
    publish_lockfile_with_temp(path, contents, &temp)
}

/// Publish using a caller-owned staging path that its recovery journal can identify.
/// The caller must keep it in the destination directory and handle crash leftovers.
pub(crate) fn publish_lockfile_with_temp(
    path: &Path,
    contents: &str,
    temp: &Path,
) -> Result<(), String> {
    write_synced_file(temp, contents.as_bytes())?;
    crate::filesystem::activation::test_crash_at("lockfile_staged");
    if let Err(error) = rename_lockfile(temp, path) {
        let _ = fs::remove_file(temp);
        return Err(error.to_string());
    }
    crate::filesystem::activation::test_crash_at("lockfile_published");
    Ok(())
}

/// Retain a backup for multi-output installation rollback under the caller's recovery journal.
pub(crate) fn replace_lockfile(path: &Path, contents: &str) -> Result<Option<PathBuf>, String> {
    let nonce = format!("{}-{}", std::process::id(), unique_nonce());
    let temp = path.with_file_name(format!(".tapid-lock-{nonce}.tmp"));
    let backup = path.with_file_name(format!(".tapid-lock-{nonce}.bak"));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp)
        .map_err(|e| e.to_string())?;
    io::Write::write_all(&mut file, contents.as_bytes()).map_err(|e| e.to_string())?;
    file.sync_all().map_err(|e| e.to_string())?;
    let had_old = path.exists();
    if had_old {
        fs::rename(path, &backup).map_err(|e| e.to_string())?;
    }
    if let Err(error) = rename_lockfile(&temp, path) {
        if had_old {
            let _ = rename_lockfile(&backup, path);
        }
        let _ = fs::remove_file(&temp);
        return Err(error.to_string());
    }
    Ok(had_old.then_some(backup))
}

pub(crate) fn rollback_lockfile(path: &Path, backup: Option<&Path>) -> Result<(), String> {
    if let Some(backup) = backup {
        let _ = fs::remove_file(path);
        fs::rename(backup, path).map_err(|e| e.to_string())?;
    } else {
        fs::remove_file(path).map_err(|e| e.to_string())?;
    }
    Ok(())
}

pub(crate) fn discard_lockfile_backup(backup: Option<&Path>) -> Result<(), String> {
    if let Some(backup) = backup {
        fs::remove_file(backup).map_err(|e| e.to_string())?;
    }
    Ok(())
}

pub(crate) fn digest_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("sha256-{}", hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::write_synced_file;
    use std::{
        fs,
        time::{SystemTime, UNIX_EPOCH},
    };

    #[test]
    fn temporary_nonces_are_unique_under_concurrent_calls() {
        let batches = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        (0..10_000)
                            .map(|_| super::unique_nonce())
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            workers
                .into_iter()
                .map(|worker| worker.join().unwrap())
                .collect::<Vec<_>>()
        });
        let mut seen = std::collections::HashSet::new();
        for nonce in batches.into_iter().flatten() {
            assert!(seen.insert(nonce), "temporary nonce was reused: {nonce}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn executable_replacement_adds_execute_bits_to_a_non_executable_destination() {
        use super::replace_executable;
        use std::fs::Permissions;
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!(
            "tapid-replace-executable-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::write(&path, b"old").unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o644)).unwrap();

        replace_executable(&path, b"new").unwrap();

        assert_eq!(fs::read(&path).unwrap(), b"new");
        assert_ne!(fs::metadata(&path).unwrap().permissions().mode() & 0o111, 0);
        fs::remove_file(path).unwrap();
    }
    #[test]
    fn synced_file_write_preserves_a_preexisting_file() {
        let path = std::env::temp_dir().join(format!(
            "tapid-synced-file-existing-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::write(&path, b"owned by another process").unwrap();

        let error = write_synced_file(&path, b"replacement").unwrap_err();

        assert!(!error.is_empty());
        assert_eq!(fs::read(&path).unwrap(), b"owned by another process");
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn synced_file_write_persists_the_complete_payload() {
        let path = std::env::temp_dir().join(format!(
            "tapid-synced-file-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));

        write_synced_file(&path, b"new executable").unwrap();

        assert_eq!(fs::read(&path).unwrap(), b"new executable");
        fs::remove_file(path).unwrap();
    }
}
