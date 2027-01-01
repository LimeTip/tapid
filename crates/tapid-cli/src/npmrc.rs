//! The project `.npmrc` settings that change which packages npm selects.
use std::{collections::BTreeMap, path::Path};
use tapid_core::RegistryOrigin;

/// Whether the project's `.npmrc` tells npm to ignore the peer requirements of installed
/// packages. Besides this and the registries of scopes, every setting is ignored:
/// the default registry and credentials have their own configuration.
/// A file that cannot be read safely, such as a symlink, counts as absent, so the
/// stricter default applies.
pub(crate) fn legacy_peer_deps(project: &Path) -> bool {
    settings(&read(project))
        .rfind(|(key, _)| *key == "legacy-peer-deps")
        .is_some_and(|(_, value)| value == "true")
}

/// The registry of every scope that the project's `.npmrc` names, or why it is unusable.
///
/// Without these a private package would be looked up on the public registry, where
/// anyone can publish its name if the scope is free. Only addresses are read, never
/// the credentials that npm keeps in the same file.
pub(crate) fn scope_registries(project: &Path) -> BTreeMap<String, Result<RegistryOrigin, String>> {
    settings(&read(project))
        .filter_map(|(key, value)| {
            let scope = key.strip_suffix(":registry")?;
            let registry = value.parse().map_err(|_| {
                format!(
                    "the registry of {scope} in .npmrc must be a plain HTTPS address; set it in tapid.toml instead"
                )
            });
            Some((scope.to_owned(), registry))
        })
        .collect()
}

fn read(project: &Path) -> String {
    crate::filesystem::read::read_bounded_file(&project.join(".npmrc"), 1024 * 1024)
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default()
}

/// Keys and values in file order. A later line wins over an earlier one.
fn settings(text: &str) -> impl DoubleEndedIterator<Item = (&str, &str)> {
    text.lines()
        .map(str::trim)
        // Settings inside an ini section are not npm settings.
        .take_while(|line| !line.starts_with('['))
        .filter(|line| !line.starts_with([';', '#']))
        .map(|line| {
            let (key, value) = line.split_once('=').unwrap_or((line, "true"));
            (key.trim(), unquoted(value.trim()))
        })
        .collect::<Vec<_>>()
        .into_iter()
}

/// The value inside quotes, or the text before a comment.
fn unquoted(value: &str) -> &str {
    ['"', '\'']
        .into_iter()
        .find_map(|quote| value.strip_prefix(quote)?.strip_suffix(quote))
        .unwrap_or_else(|| value.split([';', '#']).next().unwrap_or_default().trim())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setting(text: &str) -> bool {
        let project = tapid_test_support::TempProject::new("npmrc").unwrap();
        project.write(".npmrc", text.as_bytes()).unwrap();
        legacy_peer_deps(project.path())
    }

    #[test]
    fn reads_scope_registries_and_nothing_else_about_registries() {
        let project = tapid_test_support::TempProject::new("npmrc-scopes").unwrap();
        project
            .write(
                ".npmrc",
                b"registry=https://mirror.example\n\
                //gitlab.example/api/v4/:_authToken=secret\n\
                @group:registry=https://old.example\n\
                @group:registry = \"https://gitlab.example/api/v4/packages/npm/\"\n\
                @plain:registry=http://gitlab.example\n\
                @env:registry=${REGISTRY}\n\
                #@off:registry=https://off.example\n\
                [section]\n@late:registry=https://late.example\n",
            )
            .unwrap();
        let scopes = scope_registries(project.path());
        assert_eq!(
            scopes.keys().collect::<Vec<_>>(),
            ["@env", "@group", "@plain"]
        );
        assert_eq!(
            scopes["@group"].as_ref().unwrap().as_str(),
            "https://gitlab.example/api/v4/packages/npm"
        );
        for scope in ["@env", "@plain"] {
            let error = scopes[scope].as_ref().unwrap_err();
            assert!(error.contains("tapid.toml"), "{error}");
        }
    }

    #[test]
    fn reads_the_last_project_wide_value() {
        for enabled in [
            "legacy-peer-deps=true",
            "// text\n; note\n legacy-peer-deps = \"true\" \r\n",
            "legacy-peer-deps",
            "legacy-peer-deps=false\nlegacy-peer-deps=true",
            "legacy-peer-deps=true # note",
            "legacy-peer-deps=true;note",
        ] {
            assert!(setting(enabled), "{enabled}");
        }
        for disabled in [
            "",
            "#legacy-peer-deps=true",
            "legacy-peer-deps=false",
            "legacy-peer-deps=true\nlegacy-peer-deps=false",
            "[other]\nlegacy-peer-deps=true",
            "legacy-peer-deps=false # true",
            "legacy-peer-deps=\"true # note\"",
        ] {
            assert!(!setting(disabled), "{disabled}");
        }
    }
}
