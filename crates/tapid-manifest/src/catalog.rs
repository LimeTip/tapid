//! Shared version ranges that dependencies name as `catalog:` or `catalog:<name>`.
//!
//! pnpm keeps them in `pnpm-workspace.yaml`, Yarn in `.yarnrc.yml` and Bun in
//! `package.json`. A manifest reads as if it declared the range itself, but is written
//! back with the reference.

use crate::{ManifestError, PackageManifest, WorkspaceError, workspace::read_file};
use saphyr::{LoadableYamlNode, Yaml};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

const PNPM_FILE: &str = "pnpm-workspace.yaml";
const YARN_FILE: &str = ".yarnrc.yml";
/// Files beside the root `package.json` that change what its dependencies mean.
pub const WORKSPACE_FILES: [&str; 2] = [PNPM_FILE, YARN_FILE];

const PROTOCOL: &str = "catalog:";
const DEFAULT: &str = "default";

/// Ranges by catalog and package, with the file that defines each.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Catalogs {
    entries: BTreeMap<String, BTreeMap<String, (String, &'static str)>>,
}

/// What a project's package manager files say about its workspace.
#[derive(Default)]
pub(crate) struct WorkspaceFiles {
    pub(crate) catalogs: Catalogs,
    /// `packages` from `pnpm-workspace.yaml`, used when `package.json` has no `workspaces`.
    pub(crate) pnpm_packages: Option<Vec<String>>,
}

/// The catalog a declaration refers to, or `None` for every other declaration.
fn catalog_name(declaration: &str) -> Option<&str> {
    let name = declaration.strip_prefix(PROTOCOL)?.trim();
    Some(if name.is_empty() { DEFAULT } else { name })
}

impl Catalogs {
    /// Read the catalogs that apply to `root`, the manifest in `project_dir`.
    pub fn read(project_dir: &Path, root: &PackageManifest) -> Result<Self, WorkspaceError> {
        WorkspaceFiles::read(project_dir, root).map(|files| files.catalogs)
    }

    fn add(
        &mut self,
        catalog: &str,
        package: &str,
        range: &str,
        file: &'static str,
    ) -> Result<(), String> {
        let place = format!("catalog '{catalog}' entry '{package}' in {file}");
        let local = ["workspace:", PROTOCOL, "file:", "link:"];
        if local.iter().any(|protocol| range.starts_with(protocol)) {
            return Err(format!("{place} must be a version range, not '{range}'"));
        }
        let entries = self.entries.entry(catalog.to_owned()).or_default();
        if let Some((known, other)) = entries.get(package)
            && known != range
        {
            return Err(format!(
                "{place} is '{range}', but {other} defines it as '{known}'"
            ));
        }
        entries
            .entry(package.to_owned())
            .or_insert_with(|| (range.to_owned(), file));
        Ok(())
    }

    fn add_json(&mut self, value: Option<&Value>) -> Result<(), String> {
        const FILE: &str = "package.json";
        let Some(Value::Object(fields)) = value else {
            return Ok(());
        };
        let mut add = |catalog: &str, entries: &Value| {
            let entries = entries
                .as_object()
                .ok_or_else(|| format!("catalog '{catalog}' in {FILE} must be an object"))?;
            for (package, range) in entries {
                let range = range.as_str().ok_or_else(|| {
                    format!("catalog '{catalog}' entry '{package}' in {FILE} must be a string")
                })?;
                self.add(catalog, package, range, FILE)?;
            }
            Ok::<_, String>(())
        };
        if let Some(entries) = fields.get("catalog") {
            add(DEFAULT, entries)?;
        }
        if let Some(catalogs) = fields.get("catalogs") {
            let catalogs = catalogs
                .as_object()
                .ok_or_else(|| format!("catalogs in {FILE} must be an object"))?;
            for (catalog, entries) in catalogs {
                add(catalog, entries)?;
            }
        }
        Ok(())
    }

    fn add_yaml(&mut self, document: &Yaml<'_>, file: &'static str) -> Result<(), String> {
        if let Some(entries) = document.as_mapping_get("catalog") {
            self.add_yaml_catalog(DEFAULT, entries, file)?;
        }
        if let Some(catalogs) = document
            .as_mapping_get("catalogs")
            .filter(|value| !value.is_null())
        {
            let catalogs = catalogs
                .as_mapping()
                .ok_or_else(|| format!("catalogs in {file} must be a mapping"))?;
            for (catalog, entries) in catalogs {
                let catalog = catalog
                    .as_str()
                    .ok_or_else(|| format!("catalog names in {file} must be strings"))?;
                self.add_yaml_catalog(catalog, entries, file)?;
            }
        }
        Ok(())
    }

    fn add_yaml_catalog(
        &mut self,
        catalog: &str,
        entries: &Yaml<'_>,
        file: &'static str,
    ) -> Result<(), String> {
        if entries.is_null() {
            return Ok(());
        }
        let entries = entries
            .as_mapping()
            .ok_or_else(|| format!("catalog '{catalog}' in {file} must be a mapping"))?;
        for (package, range) in entries {
            let package = package.as_str().ok_or_else(|| {
                format!("package names in catalog '{catalog}' in {file} must be strings")
            })?;
            // `18` and `1.20` are numbers in YAML, and the second would lose its zero.
            let range = range.as_str().ok_or_else(|| {
                format!("catalog '{catalog}' entry '{package}' in {file} must be a string; put the version in quotes")
            })?;
            self.add(catalog, package, range, file)?;
        }
        Ok(())
    }

    fn range(&self, catalog: &str, package: &str) -> Option<&str> {
        // JSR and npm prefixes name a registry, not a different package.
        let package = package
            .strip_prefix("npm:")
            .or_else(|| package.strip_prefix("jsr:"))
            .unwrap_or(package);
        self.entries
            .get(catalog)?
            .get(package)
            .map(|(range, _)| range.as_str())
    }
}

impl WorkspaceFiles {
    pub(crate) fn read(project_dir: &Path, root: &PackageManifest) -> Result<Self, WorkspaceError> {
        let mut files = Self::default();
        let root_error = |message| WorkspaceError::ManifestRead {
            path: project_dir.join("package.json"),
            message,
        };
        files
            .catalogs
            .add_json(root.extra.get("workspaces"))
            .map_err(root_error)?;
        // Bun also reads both keys at the top level.
        let top = ["catalog", "catalogs"]
            .into_iter()
            .filter_map(|key| Some((key.to_owned(), root.extra.get(key)?.clone())))
            .collect();
        files
            .catalogs
            .add_json(Some(&Value::Object(top)))
            .map_err(root_error)?;
        for file in WORKSPACE_FILES {
            let path = project_dir.join(file);
            let error = |message| WorkspaceError::ManifestRead {
                path: path.clone(),
                message,
            };
            let Some(text) = read_optional(&path)? else {
                continue;
            };
            let documents = Yaml::load_from_str(&text)
                .map_err(|reason| error(format!("{file} is not valid YAML: {reason}")))?;
            let Some(document) = documents.first() else {
                continue;
            };
            files.catalogs.add_yaml(document, file).map_err(error)?;
            if file == PNPM_FILE {
                files.pnpm_packages = pnpm_packages(document).map_err(error)?;
            }
        }
        Ok(files)
    }
}

fn pnpm_packages(document: &Yaml<'_>) -> Result<Option<Vec<String>>, String> {
    let Some(packages) = document
        .as_mapping_get("packages")
        .filter(|value| !value.is_null())
    else {
        return Ok(None);
    };
    let invalid = || format!("packages in {PNPM_FILE} must be a list of strings");
    packages
        .as_vec()
        .ok_or_else(invalid)?
        .iter()
        .map(|pattern| pattern.as_str().map(str::to_owned).ok_or_else(invalid))
        .collect::<Result<_, _>>()
        .map(Some)
}

fn read_optional(path: &PathBuf) -> Result<Option<String>, WorkspaceError> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        // `read_file` reports every other problem, including a link.
        _ => read_file(path).map(Some),
    }
}

impl PackageManifest {
    /// Read every `catalog:` declaration as the range it refers to.
    pub fn with_catalogs(mut self, catalogs: &Catalogs) -> Result<Self, ManifestError> {
        let mut found = Vec::new();
        for (kind, dependencies) in self.dependency_sections() {
            for (name, declaration) in dependencies {
                let Some(catalog) = catalog_name(declaration) else {
                    continue;
                };
                let range = catalogs.range(catalog, name).ok_or_else(|| {
                    ManifestError::CatalogEntryMissing {
                        field: kind.field_name(),
                        name: name.clone(),
                        catalog: catalog.to_owned(),
                    }
                })?;
                found.push((kind, name.clone(), declaration.clone(), range.to_owned()));
            }
        }
        for (kind, name, declaration, range) in found {
            self.dependency_section_mut(kind)
                .1
                .insert(name.clone(), range);
            self.catalog_declarations.insert((kind, name), declaration);
        }
        Ok(self)
    }

    /// Whether any range comes from a catalog.
    pub fn uses_catalogs(&self) -> bool {
        !self.catalog_declarations.is_empty()
    }

    /// The `catalog:` text behind a range that came from a catalog.
    pub fn catalog_declaration(&self, kind: crate::DependencyKind, name: &str) -> Option<&str> {
        self.catalog_declarations
            .get(&(kind, name.to_owned()))
            .map(String::as_str)
    }
}

#[cfg(test)]
mod tests {
    use crate::{DependencyKind, Workspace};
    use tapid_test_support::TempProject;

    fn project(files: &[(&str, &str)]) -> TempProject {
        let project = TempProject::new("catalog").unwrap();
        for (path, text) in files {
            project.write(path, text.as_bytes()).unwrap();
        }
        project
    }

    const APP: &str = r#"{"name":"app","version":"1.0.0","dependencies":{"react":"catalog:"},"devDependencies":{"vite":"catalog:build"}}"#;

    #[test]
    fn every_package_manager_s_catalog_gives_the_same_ranges() {
        let bun = r#"{"name":"app","version":"1.0.0","dependencies":{"react":"catalog:"},"devDependencies":{"vite":"catalog:build"},"workspaces":{"packages":[],"catalog":{"react":"^19.1.0"},"catalogs":{"build":{"vite":"^7.0.0"}}}}"#;
        let top = r#"{"name":"app","version":"1.0.0","dependencies":{"react":"catalog:"},"devDependencies":{"vite":"catalog:build"},"catalog":{"react":"^19.1.0"},"catalogs":{"build":{"vite":"^7.0.0"}}}"#;
        let yaml = "catalog:\n  react: ^19.1.0\ncatalogs:\n  build:\n    vite: ^7.0.0\n";
        let default = "catalogs:\n  default:\n    react: ^19.1.0\n  build:\n    vite: ^7.0.0\n";
        for files in [
            vec![("package.json", bun)],
            vec![("package.json", top)],
            vec![("package.json", APP), ("pnpm-workspace.yaml", yaml)],
            vec![("package.json", APP), ("pnpm-workspace.yaml", default)],
            vec![("package.json", APP), (".yarnrc.yml", yaml)],
        ] {
            let project = project(&files);
            let workspace = Workspace::discover(project.path()).unwrap();
            let root = workspace.root();
            assert_eq!(root.dependencies()["react"], "^19.1.0", "{files:?}");
            assert_eq!(root.dev_dependencies()["vite"], "^7.0.0", "{files:?}");
        }
    }

    #[test]
    fn a_manifest_keeps_the_reference_until_its_own_declaration_is_edited() {
        let project = project(&[
            ("package.json", APP),
            (
                "pnpm-workspace.yaml",
                "catalog: {react: ^19.1.0}\ncatalogs: {build: {vite: ^7.0.0}}\n",
            ),
        ]);
        let root = Workspace::discover(project.path()).unwrap().root().clone();
        let edited = root
            .with_dependency("left-pad", "^1.3.0")
            .unwrap()
            .update_dependency_kind(DependencyKind::DevDependencies, "vite", "^8.0.0")
            .unwrap();
        let text = edited.to_json();
        assert!(text.contains(r#""react": "catalog:""#), "{text}");
        assert!(text.contains(r#""vite": "^8.0.0""#), "{text}");
        assert!(text.contains(r#""left-pad": "^1.3.0""#), "{text}");
        let moved = edited
            .with_dependency_kind(DependencyKind::DevDependencies, "react", "^18.0.0")
            .unwrap();
        assert!(!moved.to_json().contains("catalog:"), "{}", moved.to_json());
    }

    #[test]
    fn a_missing_or_unusable_entry_is_an_error() {
        for (yaml, expected) in [
            ("catalog:\n  vue: ^3.0.0\n", "'react'"),
            ("catalog:\n  react: 19\n", "put the version in quotes"),
            (
                "catalog:\n  react: workspace:*\n",
                "must be a version range",
            ),
            (
                "catalog:\n  react: file:../react\n",
                "must be a version range",
            ),
            ("catalog: [react]\n", "must be a mapping"),
            (
                "catalog: {react: ^19.0.0, react: ^18.0.0}\n",
                "not valid YAML",
            ),
            ("catalog:\n  react: \"^19.0.0\n", "not valid YAML"),
            ("packages: app\n", "must be a list of strings"),
            (
                "catalog: {react: ^19.0.0}\ncatalogs: {default: {react: ^18.0.0}}\n",
                "defines it as",
            ),
        ] {
            let project = project(&[("package.json", APP), ("pnpm-workspace.yaml", yaml)]);
            let error = Workspace::discover(project.path()).unwrap_err();
            assert!(error.contains(expected), "{yaml}: {error}");
        }
    }

    #[test]
    fn aliases_cannot_expand_without_bound() {
        let mut yaml = "a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n".to_owned();
        for level in 1..12 {
            let previous = level - 1;
            let list = vec![format!("*a{previous}"); 10].join(", ");
            yaml.push_str(&format!("a{level}: &a{level} [{list}]\n"));
        }
        let project = project(&[("package.json", APP), ("pnpm-workspace.yaml", &yaml)]);
        let error = Workspace::discover(project.path()).unwrap_err();
        assert!(error.contains("not valid YAML"), "{error}");
    }

    #[test]
    fn pnpm_members_are_found_and_share_the_catalog() {
        let member = |name: &str| {
            format!(
                r#"{{"name":"{name}","version":"1.0.0","dependencies":{{"react":"catalog:"}}}}"#
            )
        };
        let project = project(&[
            ("package.json", r#"{"name":"root","private":true}"#),
            (
                "pnpm-workspace.yaml",
                "packages:\n  - .\n  - 'apps/*'\n  - 'packages/**'\n  - '!**/fixtures/**'\ncatalog:\n  react: ^19.1.0\n",
            ),
            ("apps/web/package.json", &member("web")),
            ("packages/ui/package.json", &member("ui")),
            ("packages/group/deep/package.json", &member("deep")),
            ("packages/ui/fixtures/broken/package.json", "not JSON"),
            ("packages/ui/node_modules/x/package.json", "not JSON"),
            ("packages/.cache/x/package.json", "not JSON"),
        ]);
        let workspace = Workspace::discover(project.path()).unwrap();
        let names = workspace
            .members()
            .iter()
            .map(|member| {
                assert_eq!(member.manifest().dependencies()["react"], "^19.1.0");
                member.name()
            })
            .collect::<Vec<_>>();
        assert_eq!(names, ["deep", "ui", "web"]);
    }

    #[test]
    fn package_json_workspaces_win_over_the_pnpm_list() {
        let project = project(&[
            (
                "package.json",
                r#"{"name":"root","version":"1.0.0","workspaces":["a"]}"#,
            ),
            ("pnpm-workspace.yaml", "packages: [b]\n"),
            ("a/package.json", r#"{"name":"a","version":"1.0.0"}"#),
            ("b/package.json", r#"{"name":"b","version":"1.0.0"}"#),
        ]);
        let workspace = Workspace::discover(project.path()).unwrap();
        assert_eq!(workspace.members().len(), 1);
        assert_eq!(workspace.members()[0].name(), "a");
    }
}
