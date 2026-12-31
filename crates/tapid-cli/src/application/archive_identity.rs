//! Agreement between a selected registry package and its archive's own manifest.
use super::outcome::{DiagnosticContext, ErrorKind, OperationalError};
use std::path::Path;
use tapid_core::{PackageName, PackageVersion, RegistryOrigin};

/// Refuses an archive that declares another package than the one selected.
///
/// Integrity evidence proves which bytes were selected, not whose they are. Without
/// this check an edited lockfile or registry record can install one package's code
/// under another package's name.
pub(crate) fn verify_archive_identity(
    tree: &Path,
    registry: &RegistryOrigin,
    name: &PackageName,
    version: &PackageVersion,
) -> Result<(), OperationalError> {
    let root = crate::filesystem::tree::package_content_root(tree)
        .map_err(|error| OperationalError::new(ErrorKind::Archive, error))?;
    let bytes = crate::filesystem::read::read_bounded_file(
        &root.join("package.json"),
        tapid_manifest::MAX_MANIFEST_BYTES,
    )
    .map_err(|_| {
        OperationalError::new(
            ErrorKind::Archive,
            format!(
                "archive for {name}@{version} requires a regular package.json no larger than 32 MiB"
            ),
        )
    })?;
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes);
    let manifest: serde_json::Value = serde_json::from_slice(bytes).map_err(|error| {
        OperationalError::from_source(ErrorKind::Archive, error).context(format!(
            "archive for {name}@{version} has an invalid package.json"
        ))
    })?;
    let declared_name = manifest["name"].as_str().unwrap_or_default();
    let declared_version = manifest["version"].as_str().and_then(selected_form);
    if names_package(registry, declared_name, name) && declared_version.as_ref() == Some(version) {
        return Ok(());
    }
    // Only validated identities are echoed: the manifest is attacker-controlled text.
    let observed = declared_name
        .parse::<PackageName>()
        .ok()
        .zip(declared_version)
        .map_or_else(
            || "invalid_package_identity".into(),
            |(name, version)| format!("{name}@{version}"),
        );
    Err(OperationalError::new(
        ErrorKind::Integrity,
        format!("archive identity mismatch: selected {name}@{version}, but the archive declares {observed}"),
    )
    .with_diagnostic(DiagnosticContext::comparison(
        "artifact_identity",
        None,
        format!("{name}@{version}"),
        observed,
    )))
}

fn names_package(registry: &RegistryOrigin, declared: &str, selected: &PackageName) -> bool {
    declared == selected.as_str()
        || registry.as_str() == crate::online::JSR
            && tapid_registry_client::jsr_dependency_name(declared)
                .is_ok_and(|name| name.as_ref() == Some(selected))
}

/// Published manifests may keep a leading `v` or build metadata that registries drop
/// when they name the version.
fn selected_form(declared: &str) -> Option<PackageVersion> {
    let version = declared.trim().trim_start_matches(['=', 'v']);
    version
        .split_once('+')
        .map_or(version, |(version, _)| version)
        .parse()
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verify(registry: &str, name: &str, version: &str, manifest: &str) -> Result<(), String> {
        let project = tapid_test_support::TempProject::new("archive-identity").unwrap();
        project
            .write("package/package.json", manifest.as_bytes())
            .unwrap();
        verify_archive_identity(
            project.path(),
            &registry.parse().unwrap(),
            &name.parse().unwrap(),
            &version.parse().unwrap(),
        )
        .map_err(|error| error.to_string())
    }

    #[test]
    fn archives_must_declare_the_selected_package() {
        const NPM: &str = "https://registry.npmjs.org";
        const JSR: &str = crate::online::JSR;
        for (registry, name, version, manifest) in [
            (NPM, "good", "1.0.0", r#"{"name":"good","version":"1.0.0"}"#),
            (
                NPM,
                "good",
                "1.0.0",
                r#"{"name":"good","version":"v1.0.0"}"#,
            ),
            (
                NPM,
                "@s/good",
                "1.0.0-rc.1",
                r#"{"name":"@s/good","version":"1.0.0-rc.1+5f3a"}"#,
            ),
            (
                NPM,
                "good",
                "1.0.0",
                "\u{feff}{\"name\":\"good\",\"version\":\"1.0.0\"}",
            ),
            (
                JSR,
                "@std/path",
                "1.0.0",
                r#"{"name":"@jsr/std__path","version":"1.0.0"}"#,
            ),
        ] {
            verify(registry, name, version, manifest)
                .unwrap_or_else(|error| panic!("{manifest}: {error}"));
        }
        for (registry, name, version, manifest) in [
            (NPM, "good", "1.0.0", r#"{"name":"evil","version":"1.0.0"}"#),
            (NPM, "good", "1.0.0", r#"{"name":"good","version":"0.9.0"}"#),
            (
                NPM,
                "good",
                "1.0.0",
                r#"{"name":"good","version":"1.0.0-rc.1"}"#,
            ),
            (NPM, "good", "1.0.0", r#"{"name":"good"}"#),
            (NPM, "good", "1.0.0", r#"{"version":"1.0.0"}"#),
            (NPM, "good", "1.0.0", "[]"),
            (NPM, "good", "1.0.0", "not json"),
            (
                NPM,
                "@std/path",
                "1.0.0",
                r#"{"name":"@jsr/std__path","version":"1.0.0"}"#,
            ),
            (
                JSR,
                "@std/path",
                "1.0.0",
                r#"{"name":"@jsr/std__fs","version":"1.0.0"}"#,
            ),
        ] {
            assert!(
                verify(registry, name, version, manifest).is_err(),
                "{manifest}"
            );
        }
    }

    #[test]
    fn untrusted_identity_text_is_not_echoed() {
        let error = verify(
            "https://registry.npmjs.org",
            "good",
            "1.0.0",
            r#"{"name":"evil\u001b[2K","version":"1.0.0"}"#,
        )
        .unwrap_err();
        assert!(error.contains("invalid_package_identity"), "{error}");
        assert!(!error.contains('\u{1b}'), "{error}");
    }
}
