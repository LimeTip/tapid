//! The one project `.npmrc` setting that changes which packages npm selects.
use std::path::Path;

/// Whether the project's `.npmrc` tells npm to ignore the peer requirements of installed
/// packages. Every other setting is ignored: registries and credentials have their own
/// configuration, and a repository must not redirect them here.
/// A file that cannot be read safely, such as a symlink, counts as absent, so the
/// stricter default applies.
pub(super) fn legacy_peer_deps(project: &Path) -> bool {
    crate::filesystem::read::read_bounded_file(&project.join(".npmrc"), 1024 * 1024)
        .is_ok_and(|bytes| setting(&String::from_utf8_lossy(&bytes)))
}

fn setting(text: &str) -> bool {
    let mut enabled = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            // Settings inside an ini section are not npm settings.
            break;
        }
        let (key, value) = line.split_once('=').unwrap_or((line, "true"));
        if key.trim() == "legacy-peer-deps" {
            enabled = unquoted(value.trim()) == "true";
        }
    }
    enabled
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
