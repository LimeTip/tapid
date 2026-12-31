use crate::{ManifestError, PackageManifest};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    path::{Component, Path, PathBuf},
    str::FromStr,
};
use tapid_core::PackageName;

/// Stands in for the name of a project that declares none.
const UNNAMED_PROJECT: &str = "unnamed-project";

impl PackageManifest {
    /// Parses and validates a UTF-8 `package.json` document of a project.
    ///
    /// npm installs a project that has no name or version, which only publishing needs.
    pub fn parse(input: &str) -> Result<Self, ManifestError> {
        Self::parse_with(input, true)
    }

    /// Parses the `package.json` of an installed dependency.
    ///
    /// npm honors `overrides` only in the root project, and published packages
    /// may carry nested override objects (rollup does). Such fields are ignored
    /// here instead of being validated as a root override map.
    pub fn parse_dependency(input: &str) -> Result<Self, ManifestError> {
        Self::parse_with(input, false)
    }

    fn parse_with(input: &str, root_project: bool) -> Result<Self, ManifestError> {
        let value: Value = serde_json::from_str(input).map_err(ManifestError::InvalidJson)?;
        let object = value.as_object().ok_or(ManifestError::RootMustBeObject)?;
        let private = optional_bool(object, "private")?;
        // Use placeholders in memory and omit them again on serialization. A private
        // package from Git or an archive may omit its version too.
        let declared = |key: &'static str| match object.get(key) {
            None if root_project || (private && key == "version") => Ok(None),
            _ => required_string(object, key).map(Some),
        };
        let name = declared("name")?;
        let version = declared("version")?;
        let mut manifest = Self::new(
            name.unwrap_or(UNNAMED_PROJECT),
            version.unwrap_or("0.0.0"),
            private,
        )?;
        manifest.name_declared = name.is_some();
        manifest.version_declared = version.is_some();
        // Descriptive only. Older packages publish an object or a list as `license`, so
        // another type stays in `extra` instead of being an error.
        manifest.description = descriptive_string(object, "description");
        manifest.license = descriptive_string(object, "license");
        if let Some(value) = object.get("dependencies") {
            manifest.dependencies = parse_string_map(value, "dependencies", true)?;
        }
        if let Some(value) = object.get("devDependencies") {
            manifest.dev_dependencies = parse_string_map(value, "devDependencies", true)?;
        }
        if let Some(value) = object.get("optionalDependencies") {
            manifest.optional_dependencies = parse_string_map(value, "optionalDependencies", true)?;
        }
        if let Some(value) = object.get("peerDependencies") {
            manifest.peer_dependencies = parse_string_map(value, "peerDependencies", true)?;
        }
        if root_project && let Some(value) = object.get("overrides") {
            let object = value
                .as_object()
                .ok_or(ManifestError::ExpectedMap("overrides"))?;
            let (nested, everywhere): (Vec<_>, Vec<_>) = object
                .iter()
                .map(|(name, value)| (name.clone(), value.clone()))
                .partition(|(_, value)| value.is_object());
            manifest.overrides = parse_string_map(
                &Value::Object(everywhere.into_iter().collect()),
                "overrides",
                false,
            )?;
            validate_nested_overrides(nested.iter().map(|(name, value)| (name, value)))?;
            manifest.nested_overrides = nested.into_iter().collect();
        }
        if let Some(value) = object.get("scripts") {
            manifest.scripts = parse_string_map(value, "scripts", false)?;
        }
        if let Some(value) = object.get("bin") {
            manifest.bin = Some(parse_bin(value, &manifest.name)?);
        }
        let known_fields = [
            "name",
            "version",
            "private",
            "dependencies",
            "devDependencies",
            "optionalDependencies",
            "peerDependencies",
            "overrides",
            "scripts",
            "bin",
        ];
        manifest.extra = object
            .iter()
            .filter(|(key, value)| match key.as_str() {
                "description" | "license" => !value.is_string(),
                key => !known_fields.contains(&key),
            })
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        Ok(manifest)
    }
}

fn parse_bin(
    value: &Value,
    package_name: &PackageName,
) -> Result<crate::PackageBin, ManifestError> {
    let mut entries = Vec::new();
    match value {
        Value::String(target) => entries.push((
            package_name
                .to_string()
                .rsplit('/')
                .next()
                .unwrap()
                .to_owned(),
            target.clone(),
        )),
        // An empty map, as big-integer publishes, declares no commands.
        Value::Object(map) => {
            for (command, target) in map {
                entries.push((
                    command.clone(),
                    target
                        .as_str()
                        .ok_or_else(|| ManifestError::ExpectedBinString(command.clone()))?
                        .to_owned(),
                ));
            }
        }
        _ => {
            return Err(ManifestError::InvalidBin {
                command: "<bin>".into(),
                target: value.to_string(),
            });
        }
    }
    let mut targets = entries
        .into_iter()
        .map(|(command, target)| {
            if !valid_command(&command) || !valid_target(&target) {
                return Err(ManifestError::InvalidBin { command, target });
            }
            Ok(crate::BinTarget {
                command,
                target: PathBuf::from(target.trim_start_matches("./")),
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    targets.sort_by(|a, b| a.command.cmp(&b.command));
    Ok(crate::PackageBin {
        package_name: package_name.clone(),
        targets,
    })
}

fn valid_command(value: &str) -> bool {
    !value.is_empty()
        && value != "."
        && value != ".."
        && !value.contains('/')
        && !value.contains('\\')
        && !value.chars().any(|c| c == '\0' || c.is_control())
}

fn valid_target(value: &str) -> bool {
    if value.is_empty() || value.contains('\0') || value.contains('\\') {
        return false;
    }
    let bytes = value.as_bytes();
    let windows_drive = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    if windows_drive || value.starts_with("//") {
        return false;
    }
    let path = Path::new(value);
    !path.is_absolute()
        && path.components().all(|component| {
            !matches!(
                component,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
}

fn required_string<'a>(
    object: &'a serde_json::Map<String, Value>,
    key: &'static str,
) -> Result<&'a str, ManifestError> {
    object
        .get(key)
        .and_then(Value::as_str)
        .ok_or(ManifestError::RequiredString(key))
}
fn optional_bool(
    object: &serde_json::Map<String, Value>,
    key: &'static str,
) -> Result<bool, ManifestError> {
    match object.get(key) {
        None => Ok(false),
        Some(value) => value.as_bool().ok_or(ManifestError::ExpectedBoolean(key)),
    }
}
fn descriptive_string(
    object: &serde_json::Map<String, Value>,
    key: &'static str,
) -> Option<String> {
    object.get(key).and_then(Value::as_str).map(str::to_owned)
}
fn validate_nested_overrides<'a>(
    entries: impl IntoIterator<Item = (&'a String, &'a Value)>,
) -> Result<(), ManifestError> {
    for (key, value) in entries {
        match value {
            Value::String(_) => {}
            Value::Object(children) => validate_nested_overrides(children)?,
            _ => {
                return Err(ManifestError::ExpectedMapValueString {
                    field: "overrides",
                    key: key.clone(),
                });
            }
        }
    }
    Ok(())
}

fn parse_string_map(
    value: &Value,
    field: &'static str,
    validate_names: bool,
) -> Result<BTreeMap<String, String>, ManifestError> {
    let object = value.as_object().ok_or(ManifestError::ExpectedMap(field))?;
    object
        .iter()
        .map(|(name, version)| {
            if validate_names {
                let candidate = name
                    .strip_prefix("jsr:")
                    .or_else(|| name.strip_prefix("npm:"))
                    .unwrap_or(name);
                PackageName::from_str(candidate).map_err(ManifestError::InvalidDependencyName)?;
            }
            let version = version
                .as_str()
                .ok_or(ManifestError::ExpectedMapValueString {
                    field,
                    key: name.clone(),
                })?;
            Ok((name.clone(), version.to_owned()))
        })
        .collect()
}
