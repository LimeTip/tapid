//! Host directories that may supply programs Tapid starts on its own behalf.
use std::{
    ffi::OsStr,
    fs,
    path::{Path, PathBuf},
};

/// Yields `PATH` directories that installed packages do not control, in order.
///
/// Script runners put `node_modules/.bin` first on `PATH`, and a package can publish
/// a command named `git`, `node`, or `curl`. Empty and relative entries can point into
/// the project, so they are skipped too. A directory outside `node_modules` may still
/// link to a globally installed program inside one.
pub fn host_program_directories(path: Option<&OsStr>) -> impl Iterator<Item = PathBuf> {
    path.map(|path| std::env::split_paths(path).collect::<Vec<_>>())
        .unwrap_or_default()
        .into_iter()
        .filter(|directory| {
            directory.is_absolute()
                && !in_node_modules(directory)
                && fs::canonicalize(directory).is_ok_and(|resolved| !in_node_modules(&resolved))
        })
}

fn in_node_modules(path: &Path) -> bool {
    path.components()
        .any(|part| part.as_os_str().eq_ignore_ascii_case("node_modules"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_controlled_and_relative_directories_are_skipped() {
        let project = tapid_test_support::TempProject::new("host-programs").unwrap();
        let root = fs::canonicalize(project.path()).unwrap();
        let system = root.join("system/bin");
        let bin = root.join("app/node_modules/.bin");
        let mixed_case = root.join("other/Node_Modules/.bin");
        for directory in [&system, &bin, &mixed_case] {
            fs::create_dir_all(directory).unwrap();
        }
        let path = std::env::join_paths([
            bin.as_path(),
            &bin.join("../.bin"),
            &mixed_case,
            Path::new("relative"),
            Path::new(""),
            &root.join("missing"),
            &system,
        ])
        .unwrap();
        assert_eq!(
            host_program_directories(Some(&path)).collect::<Vec<_>>(),
            [system]
        );
        assert_eq!(host_program_directories(None).count(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn a_link_to_a_package_bin_directory_is_skipped() {
        let project = tapid_test_support::TempProject::new("host-program-link").unwrap();
        let bin = project.path().join("app/node_modules/.bin");
        let link = project.path().join("tools");
        fs::create_dir_all(&bin).unwrap();
        std::os::unix::fs::symlink(&bin, &link).unwrap();
        assert_eq!(host_program_directories(Some(link.as_os_str())).count(), 0);
    }
}
