//! Secure creation of missing write-grant directories beneath the canonical project root.

use super::{ExecutionError, ExecutionErrorCategory, ResolvedSandboxPolicy};
use std::fs;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

pub(super) fn materialize_missing_write_directories(
    policy: &ResolvedSandboxPolicy,
) -> Result<(), ExecutionError> {
    for grant in &policy.write {
        if let super::GrantResolution::MissingWriteDirectory {
            canonical_ancestor,
            relative_target,
        } = &grant.resolution
        {
            let target = canonical_ancestor.join(relative_target);
            securely_create_relative_directories(canonical_ancestor, relative_target)?;
            let canonical = fs::canonicalize(&target).map_err(|error| {
                ExecutionError::new(
                    ExecutionErrorCategory::PolicyViolation,
                    format!(
                        "cannot re-resolve write grant {}: {error}",
                        target.display()
                    ),
                )
            })?;
            if canonical != target || !canonical.starts_with(&policy.project_root) {
                return Err(ExecutionError::new(
                    ExecutionErrorCategory::PolicyViolation,
                    "materialized write grant escaped the canonical project root",
                ));
            }
        }
    }
    Ok(())
}

fn securely_create_relative_directories(
    canonical_ancestor: &Path,
    relative_target: &Path,
) -> Result<(), ExecutionError> {
    let ancestor =
        std::ffi::CString::new(canonical_ancestor.as_os_str().as_bytes()).map_err(|_| {
            ExecutionError::new(
                ExecutionErrorCategory::PolicyViolation,
                "write grant ancestor contains NUL",
            )
        })?;
    // SAFETY: `ancestor` is live and NUL-terminated. The returned fd is immediately owned.
    let initial = unsafe {
        libc::open(
            ancestor.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if initial < 0 {
        return Err(materialize_error(
            canonical_ancestor,
            std::io::Error::last_os_error(),
        ));
    }
    // SAFETY: `initial` is a newly returned owned descriptor.
    let mut directory = unsafe { OwnedFd::from_raw_fd(initial) };
    let mut current = canonical_ancestor.to_path_buf();
    for component in relative_target.components() {
        let std::path::Component::Normal(name) = component else {
            return Err(ExecutionError::new(
                ExecutionErrorCategory::PolicyViolation,
                "write grant materialization requires normal relative components",
            ));
        };
        current.push(name);
        let name = std::ffi::CString::new(name.as_bytes()).map_err(|_| {
            ExecutionError::new(
                ExecutionErrorCategory::PolicyViolation,
                "write grant component contains NUL",
            )
        })?;
        // SAFETY: the directory fd and component string are live. Existing components are
        // accepted, then independently opened with O_NOFOLLOW below.
        if unsafe { libc::mkdirat(directory.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::AlreadyExists {
                return Err(materialize_error(&current, error));
            }
        }
        // SAFETY: live arguments; O_NOFOLLOW and O_DIRECTORY reject symlinks and non-directories.
        let next = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if next < 0 {
            return Err(materialize_error(&current, std::io::Error::last_os_error()));
        }
        // SAFETY: `next` is a newly returned owned descriptor.
        directory = unsafe { OwnedFd::from_raw_fd(next) };
    }
    Ok(())
}

fn materialize_error(path: &Path, error: std::io::Error) -> ExecutionError {
    ExecutionError::new(
        ExecutionErrorCategory::PolicyViolation,
        format!(
            "cannot securely materialize write grant {}: {error}",
            path.display()
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_project(label: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "tapid-materialize-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&path).unwrap();
        fs::canonicalize(path).unwrap()
    }

    #[test]
    fn creates_nested_directories_and_accepts_existing_components() {
        let root = temp_project("create");
        fs::create_dir(root.join("dist")).unwrap();
        securely_create_relative_directories(&root, Path::new("dist/a/b")).unwrap();
        assert!(root.join("dist/a/b").is_dir());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_a_symlink_component_without_creating_outside() {
        use std::os::unix::fs::symlink;
        let root = temp_project("symlink");
        let outside = temp_project("symlink-outside");
        symlink(&outside, root.join("link")).unwrap();
        let error = securely_create_relative_directories(&root, Path::new("link/child"))
            .expect_err("O_NOFOLLOW traversal must reject symlinks");
        assert_eq!(error.category(), ExecutionErrorCategory::PolicyViolation);
        assert!(!outside.join("child").exists());
        fs::remove_dir_all(root).unwrap();
        fs::remove_dir_all(outside).unwrap();
    }

    #[test]
    fn rejects_parent_and_absolute_components() {
        let root = temp_project("traversal");
        for relative in ["../escaped", "/tmp/escaped", "a/../../escaped"] {
            let error = securely_create_relative_directories(&root, Path::new(relative))
                .expect_err(relative);
            assert_eq!(error.category(), ExecutionErrorCategory::PolicyViolation);
        }
        assert!(!root.parent().unwrap().join("escaped").exists());
        fs::remove_dir_all(root).unwrap();
    }
}
