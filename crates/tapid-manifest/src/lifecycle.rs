use crate::ManifestError;

/// Discovered commands and whether npm's required native build was synthesized.
#[derive(Debug, Default)]
pub struct DependencyLifecyclePlan {
    commands: Vec<(String, String)>,
    implicit_install: bool,
}
impl DependencyLifecyclePlan {
    pub fn requires_install(&self) -> bool {
        self.implicit_install
    }
    pub fn into_commands(self) -> Vec<(String, String)> {
        self.commands
    }
}

/// Discovers dependency installation and preparation hooks in execution order.
/// Only the script map is validated; unrelated metadata is not interpreted.
pub fn dependency_lifecycle_hooks(input: &str) -> Result<Vec<String>, ManifestError> {
    Ok(dependency_lifecycle_commands(input, false)?
        .into_iter()
        .map(|(hook, _)| hook)
        .collect())
}

/// Returns exact command bytes, including npm's implicit node-gyp install hook.
pub fn dependency_lifecycle_commands(
    input: &str,
    binding_gyp: bool,
) -> Result<Vec<(String, String)>, ManifestError> {
    Ok(dependency_lifecycle_plan(input, binding_gyp)?.into_commands())
}

/// Discovers exact command bytes and identifies the required implicit build.
pub fn dependency_lifecycle_plan(
    input: &str,
    binding_gyp: bool,
) -> Result<DependencyLifecyclePlan, ManifestError> {
    let value: serde_json::Value =
        serde_json::from_str(input).map_err(ManifestError::InvalidJson)?;
    let object = value.as_object().ok_or(ManifestError::RootMustBeObject)?;
    let empty = serde_json::Map::new();
    let scripts = match object.get("scripts") {
        Some(scripts) => scripts
            .as_object()
            .ok_or(ManifestError::ExpectedMap("scripts"))?,
        None => &empty,
    };
    for (key, value) in scripts {
        if !value.is_string() {
            return Err(ManifestError::ExpectedMapValueString {
                field: "scripts",
                key: key.clone(),
            });
        }
    }
    let command = |name: &str| scripts.get(name).and_then(|value| value.as_str());
    let mut commands = [
        "preinstall",
        "install",
        "postinstall",
        "prepublish",
        "preprepare",
        "prepare",
        "postprepare",
    ]
    .into_iter()
    .filter(|name| command(name).is_some_and(|command| !command.trim().is_empty()))
    .map(|name| (name.to_owned(), scripts[name].as_str().unwrap().to_owned()))
    .collect::<Vec<_>>();
    // npm ignores an empty command here, so an empty script does not suppress the build.
    let suppresses_build = |name| command(name).is_some_and(|command| !command.is_empty());
    let implicit_install = binding_gyp
        && object.get("gypfile") != Some(&serde_json::Value::Bool(false))
        && !suppresses_build("install")
        && !suppresses_build("preinstall");
    if implicit_install {
        commands.insert(0, ("install".into(), "node-gyp rebuild".into()));
    }
    Ok(DependencyLifecyclePlan {
        commands,
        implicit_install,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lifecycle_commands_preserve_bytes_and_phase_order() {
        let input = r#"{"scripts":{"postinstall":"last","install":"  exact\ncommand  ","preinstall":"first","prepare":"unsupported","test":"ignored"}}"#;
        assert_eq!(
            dependency_lifecycle_commands(input, true).unwrap(),
            vec![
                ("preinstall".into(), "first".into()),
                ("install".into(), "  exact\ncommand  ".into()),
                ("postinstall".into(), "last".into()),
                ("prepare".into(), "unsupported".into())
            ]
        );
        assert!(dependency_lifecycle_commands(r#"{"scripts":{"install":42}}"#, false).is_err());
    }
    #[test]
    fn binding_gyp_discovers_implicit_install_without_overriding_explicit_hooks() {
        assert!(
            dependency_lifecycle_plan("{}", true)
                .unwrap()
                .requires_install()
        );
        assert!(
            !dependency_lifecycle_plan(r#"{"scripts":{"install":"custom"}}"#, true)
                .unwrap()
                .requires_install()
        );
        assert_eq!(
            dependency_lifecycle_commands("{}", true).unwrap(),
            vec![("install".into(), "node-gyp rebuild".into())]
        );
        // npm treats an empty script as absent and still runs its implicit build.
        for blank in [
            r#"{"scripts":{"install":""}}"#,
            r#"{"scripts":{"preinstall":"","install":""}}"#,
        ] {
            assert!(
                dependency_lifecycle_plan(blank, true)
                    .unwrap()
                    .requires_install()
            );
        }
        // Only a literal `false` turns the implicit build off, and no declared script.
        for (gypfile, expected) in [("false", 1), ("true", 2), ("null", 2), ("\"false\"", 2)] {
            let input =
                format!(r#"{{"gypfile":{gypfile},"scripts":{{"postinstall":"node check"}}}}"#);
            let commands = dependency_lifecycle_commands(&input, true).unwrap();
            assert_eq!(commands.len(), expected, "{gypfile}");
        }
        assert!(
            dependency_lifecycle_commands("{}", false)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            dependency_lifecycle_commands(r#"{"scripts":{"preinstall":"custom"}}"#, true)
                .unwrap()
                .len(),
            1
        );
    }
}
