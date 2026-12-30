//! Read-only npm lockfile check for repositories that may not use Tapid yet.
use std::{
    collections::BTreeSet,
    fs, io,
    io::Read,
    path::{Path, PathBuf},
};
use tapid_lockfile::{NpmInventoryError, NpmLockInventory, NpmLockedPackage};

/// In npm's order of precedence within one folder.
const LOCKFILE_NAMES: [&str; 2] = ["npm-shrinkwrap.json", "package-lock.json"];
const SKIPPED_DIRECTORIES: [&str; 2] = ["node_modules", ".git"];
const MAX_LOCKFILE_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug)]
pub(crate) struct CheckReport {
    /// Sorted by path.
    pub(crate) lockfiles: Vec<CheckedLockfile>,
}

#[derive(Debug)]
pub(crate) struct CheckedLockfile {
    /// Relative to the checked folder.
    pub(crate) path: PathBuf,
    pub(crate) result: Result<LockfileFindings, CheckError>,
}

impl CheckedLockfile {
    /// One separator on every platform, so CI rules match everywhere.
    pub(crate) fn display_path(&self) -> String {
        self.path
            .iter()
            .map(|part| part.to_string_lossy())
            .collect::<Vec<_>>()
            .join("/")
    }
}

#[derive(Debug)]
pub(crate) struct LockfileFindings {
    pub(crate) packages: usize,
    /// Packages whose install scripts Tapid denies by default.
    pub(crate) blocked: Vec<NpmLockedPackage>,
}

#[derive(Debug)]
pub(crate) enum CheckError {
    /// A folder could not be listed, so lockfiles below it may be missing.
    Folder(PathBuf, io::Error),
    Missing,
    Unreadable(String),
    Unsupported(NpmInventoryError),
    Invalid(NpmInventoryError),
}

impl CheckError {
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::Folder(..) => "PROJECT_UNAVAILABLE",
            Self::Missing => "NPM_LOCKFILE_MISSING",
            Self::Unreadable(_) => "NPM_LOCKFILE_UNREADABLE",
            Self::Unsupported(_) => "NPM_LOCKFILE_UNSUPPORTED",
            Self::Invalid(_) => "NPM_LOCKFILE_INVALID",
        }
    }
}

impl std::fmt::Display for CheckError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Folder(path, error) => write!(f, "cannot list {}: {error}", path.display()),
            Self::Missing => {
                f.write_str("no package-lock.json or npm-shrinkwrap.json found; nothing checked")
            }
            Self::Unreadable(reason) => f.write_str(reason),
            Self::Unsupported(error) | Self::Invalid(error) => error.fmt(f),
        }
    }
}

impl CheckReport {
    pub(crate) fn blocked(&self) -> usize {
        self.lockfiles
            .iter()
            .filter_map(|lockfile| lockfile.result.as_ref().ok())
            .map(|findings| findings.blocked.len())
            .sum()
    }

    pub(crate) fn errors(&self) -> impl Iterator<Item = &CheckError> {
        self.lockfiles
            .iter()
            .filter_map(|lockfile| lockfile.result.as_ref().err())
    }
}

/// Check every npm lockfile below `root`. A lockfile that cannot be checked is reported
/// beside the others; a folder that cannot be listed fails the whole check.
pub(crate) fn inspect(root: &Path) -> Result<CheckReport, CheckError> {
    let paths = find_lockfiles(root)?;
    if paths.is_empty() {
        return Err(CheckError::Missing);
    }
    Ok(CheckReport {
        lockfiles: paths
            .into_iter()
            .map(|path| CheckedLockfile {
                result: check_lockfile(&root.join(&path)),
                path,
            })
            .collect(),
    })
}

fn find_lockfiles(root: &Path) -> Result<BTreeSet<PathBuf>, CheckError> {
    let mut found = BTreeSet::new();
    let mut pending = vec![PathBuf::new()];
    while let Some(folder) = pending.pop() {
        let absolute = root.join(&folder);
        let failed = |error| CheckError::Folder(absolute.clone(), error);
        let mut names = BTreeSet::new();
        for entry in fs::read_dir(&absolute).map_err(failed)? {
            let entry = entry.map_err(failed)?;
            let name = entry.file_name();
            // The entry's own type: a linked directory is never followed.
            if entry.file_type().map_err(failed)?.is_dir() {
                if !SKIPPED_DIRECTORIES.iter().any(|skipped| name == *skipped) {
                    pending.push(folder.join(name));
                }
            } else {
                names.insert(name);
            }
        }
        if let Some(name) = LOCKFILE_NAMES
            .iter()
            .find(|name| names.contains(std::ffi::OsStr::new(name)))
        {
            found.insert(folder.join(name));
        }
    }
    Ok(found)
}

fn check_lockfile(path: &Path) -> Result<LockfileFindings, CheckError> {
    let input = read_lockfile(path)?;
    let inventory = NpmLockInventory::parse(&input).map_err(|error| match error {
        NpmInventoryError::UnsupportedVersion => CheckError::Unsupported(error),
        NpmInventoryError::Invalid(_) => CheckError::Invalid(error),
    })?;
    Ok(LockfileFindings {
        packages: inventory.packages.len(),
        blocked: inventory
            .packages
            .into_iter()
            .filter(|package| package.has_install_script)
            .collect(),
    })
}

fn read_lockfile(path: &Path) -> Result<String, CheckError> {
    let unreadable = |error: io::Error| CheckError::Unreadable(format!("cannot read it: {error}"));
    // Checked before opening: a link could leave the folder and a pipe could block.
    if !fs::symlink_metadata(path)
        .map_err(unreadable)?
        .file_type()
        .is_file()
    {
        return Err(CheckError::Unreadable(
            "it must be a regular, non-symlink file".into(),
        ));
    }
    let mut input = String::new();
    fs::File::open(path)
        .map_err(unreadable)?
        .take(MAX_LOCKFILE_BYTES + 1)
        .read_to_string(&mut input)
        .map_err(unreadable)?;
    if input.len() as u64 > MAX_LOCKFILE_BYTES {
        return Err(CheckError::Unreadable("it is larger than 64 MiB".into()));
    }
    Ok(input)
}
