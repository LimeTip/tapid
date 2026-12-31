use std::borrow::Cow;

pub(crate) fn parse(spec: &str) -> (&str, &str) {
    let (name, requirement) = split(spec);
    (name, requirement.unwrap_or("*"))
}

/// Reads a package to add. The flag is set when the request leaves the version open,
/// by naming none or `latest`. It then resolves like `*`, which passes over a `latest`
/// that may not be installed yet, and the resolved version decides what is saved.
pub(crate) fn addition(spec: &str) -> (&str, Cow<'_, str>, bool) {
    let open = |requirement: Option<&str>| matches!(requirement, None | Some("latest"));
    let (name, requirement) = split(spec);
    if open(requirement) {
        return (name, "*".into(), true);
    }
    let requirement = requirement.unwrap_or("*");
    if let Some((package, version)) = requirement.strip_prefix("npm:").map(split)
        && !package.is_empty()
        && open(version)
    {
        return (name, format!("npm:{package}@*").into(), true);
    }
    (name, requirement.into(), false)
}

fn split(spec: &str) -> (&str, Option<&str>) {
    let spec = spec.trim();
    for prefix in ["@npm:", "@file:", "@git+"] {
        if let Some((name, target)) = spec.split_once(prefix) {
            let alias_start = name.len() + 1;
            if !name.is_empty() && !target.is_empty() {
                return (name, Some(&spec[alias_start..]));
            }
        }
    }
    let package_start = if spec.starts_with("npm:") || spec.starts_with("jsr:") {
        4
    } else {
        0
    };
    match spec.rfind('@') {
        Some(position) if position > package_start => {
            let requirement = spec[position + 1..].trim();
            (
                spec[..position].trim_end(),
                (!requirement.is_empty()).then_some(requirement),
            )
        }
        _ => (spec, None),
    }
}

#[cfg(test)]
mod tests {
    use super::{addition, parse};
    use proptest::prelude::*;

    #[test]
    fn additions_without_a_version_or_with_latest_are_open() {
        for (spec, name, requirement) in [
            ("foo", "foo", "*"),
            ("foo@", "foo", "*"),
            ("@scope/foo@latest", "@scope/foo", "*"),
            ("jsr:@scope/foo@latest", "jsr:@scope/foo", "*"),
            ("local@npm:@scope/foo", "local", "npm:@scope/foo@*"),
            ("local@npm:foo@latest", "local", "npm:foo@*"),
        ] {
            assert_eq!(addition(spec), (name, requirement.into(), true), "{spec}");
        }
        for (spec, name, requirement) in [
            ("foo@*", "foo", "*"),
            ("foo@next", "foo", "next"),
            ("local@npm:foo@^1", "local", "npm:foo@^1"),
            ("local@file:latest", "local", "file:latest"),
        ] {
            assert_eq!(addition(spec), (name, requirement.into(), false), "{spec}");
        }
    }

    #[test]
    fn preserves_scoped_names_and_registry_prefixes() {
        assert_eq!(parse("@scope/pkg"), ("@scope/pkg", "*"));
        assert_eq!(parse("@scope/pkg@1.2.3"), ("@scope/pkg", "1.2.3"));
        assert_eq!(parse("jsr:@scope/pkg"), ("jsr:@scope/pkg", "*"));
        assert_eq!(parse("npm:@scope/pkg@1.2.3"), ("npm:@scope/pkg", "1.2.3"));
        assert_eq!(parse(" foo@ 1.2.3 "), ("foo", "1.2.3"));
        assert_eq!(parse("foo@ "), ("foo", "*"));
    }

    #[test]
    fn preserves_alias_target_and_range_as_one_declaration() {
        assert_eq!(parse("local@npm:actual@^1"), ("local", "npm:actual@^1"));
        assert_eq!(
            parse("@local/pkg@npm:@actual/pkg@1.2.3"),
            ("@local/pkg", "npm:@actual/pkg@1.2.3")
        );
        assert_eq!(parse("local@npm:actual"), ("local", "npm:actual"));
    }

    proptest! {
        #[test]
        fn trims_and_defaults_requirement_for_generated_package_specs(
            prefix in prop::sample::select(vec!["", "npm:", "jsr:"]),
            name in prop::sample::select(vec!["pkg", "@scope/pkg"]),
            requirement in "[A-Za-z0-9.^~><= -]{0,24}",
        ) {
            let package = format!("{prefix}{name}");
            let spec = format!("  {package}@ {requirement}  ");
            let expected = if requirement.trim().is_empty() { "*" } else { requirement.trim() };
            prop_assert_eq!(parse(&spec), (package.as_str(), expected));
        }

        #[test]
        fn arbitrary_specs_without_at_are_trimmed_and_unconstrained(value in "[^@\\r\\n]{0,64}") {
            let wrapped = format!("  {value}  ");
            prop_assert_eq!(parse(&wrapped), (value.trim(), "*"));
        }
    }
}
