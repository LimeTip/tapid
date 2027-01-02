use crate::ManifestError;
use serde::Serialize;
use std::{collections::BTreeMap, path::PathBuf};
use tapid_core::{PackageName, PackageVersion};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum DependencyKind {
    Dependencies,
    DevDependencies,
    OptionalDependencies,
    PeerDependencies,
}

impl DependencyKind {
    pub fn field_name(self) -> &'static str {
        match self {
            Self::Dependencies => "dependencies",
            Self::DevDependencies => "devDependencies",
            Self::OptionalDependencies => "optionalDependencies",
            Self::PeerDependencies => "peerDependencies",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackageManifest {
    pub(crate) name: PackageName,
    /// False when a project omitted `name`; `name` is then a placeholder.
    pub(crate) name_declared: bool,
    pub(crate) version: PackageVersion,
    /// False when a project omitted `version`; `version` is then a placeholder.
    pub(crate) version_declared: bool,
    pub(crate) private: bool,
    pub(crate) description: Option<String>,
    pub(crate) license: Option<String>,
    pub(crate) dependencies: BTreeMap<String, String>,
    pub(crate) dev_dependencies: BTreeMap<String, String>,
    pub(crate) optional_dependencies: BTreeMap<String, String>,
    pub(crate) peer_dependencies: BTreeMap<String, String>,
    pub(crate) overrides: BTreeMap<String, String>,
    pub(crate) nested_overrides: BTreeMap<String, serde_json::Value>,
    pub(crate) scripts: BTreeMap<String, String>,
    pub(crate) bin: Option<PackageBin>,
    pub(crate) extra: BTreeMap<String, serde_json::Value>,
    /// The `catalog:` text of declarations whose section holds the catalog's range.
    pub(crate) catalog_declarations: BTreeMap<(DependencyKind, String), String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BinTarget {
    pub command: String,
    pub target: PathBuf,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackageBin {
    pub package_name: PackageName,
    pub(crate) targets: Vec<BinTarget>,
}

impl PackageBin {
    pub fn targets(&self) -> &[BinTarget] {
        &self.targets
    }
    pub fn command_names(&self) -> Vec<&str> {
        self.targets
            .iter()
            .map(|target| target.command.as_str())
            .collect()
    }
}

impl PackageManifest {
    pub fn new(name: &str, version: &str, private: bool) -> Result<Self, ManifestError> {
        Ok(Self {
            name: name.parse().map_err(ManifestError::InvalidPackageName)?,
            version: version
                .parse()
                .map_err(ManifestError::InvalidPackageVersion)?,
            name_declared: true,
            version_declared: true,
            private,
            description: None,
            license: None,
            dependencies: BTreeMap::new(),
            dev_dependencies: BTreeMap::new(),
            optional_dependencies: BTreeMap::new(),
            peer_dependencies: BTreeMap::new(),
            overrides: BTreeMap::new(),
            nested_overrides: BTreeMap::new(),
            scripts: BTreeMap::new(),
            bin: None,
            extra: BTreeMap::new(),
            catalog_declarations: BTreeMap::new(),
        })
    }

    pub fn name(&self) -> &PackageName {
        &self.name
    }
    pub fn version(&self) -> PackageVersion {
        self.version.clone()
    }
    pub fn is_private(&self) -> bool {
        self.private
    }
    pub fn description(&self) -> Option<&str> {
        self.description.as_deref()
    }
    pub fn license(&self) -> Option<&str> {
        self.license.as_deref()
    }
    pub fn dependencies(&self) -> &BTreeMap<String, String> {
        &self.dependencies
    }

    /// Add or update a regular dependency while preserving deterministic output.
    pub fn with_dependency(self, name: &str, requirement: &str) -> Result<Self, ManifestError> {
        self.set_dependency(DependencyKind::Dependencies, name, requirement)
    }

    /// Add a dependency to the selected section, removing declarations in other sections.
    pub fn with_dependency_kind(
        self,
        kind: DependencyKind,
        name: &str,
        requirement: &str,
    ) -> Result<Self, ManifestError> {
        self.set_dependency(kind, name, requirement)
    }

    /// Insert or update only the selected section, preserving overlapping declarations.
    pub fn insert_dependency_kind(
        mut self,
        kind: DependencyKind,
        name: &str,
        requirement: &str,
    ) -> Result<Self, ManifestError> {
        Self::validate_dependency_name(name)?;
        self.catalog_declarations.remove(&(kind, name.to_owned()));
        self.dependency_section_mut(kind)
            .1
            .insert(name.to_owned(), requirement.to_owned());
        Ok(self)
    }

    /// Remove an existing declaration only from the selected section.
    pub fn remove_dependency_kind(
        mut self,
        kind: DependencyKind,
        name: &str,
    ) -> Result<Self, ManifestError> {
        Self::validate_dependency_name(name)?;
        self.catalog_declarations.remove(&(kind, name.to_owned()));
        let (field, dependencies) = self.dependency_section_mut(kind);
        dependencies
            .remove(name)
            .ok_or_else(|| ManifestError::DependencyNotDeclared {
                field,
                name: name.to_owned(),
            })?;
        Ok(self)
    }

    fn validate_dependency_name(name: &str) -> Result<(), ManifestError> {
        name.strip_prefix("npm:")
            .or_else(|| name.strip_prefix("jsr:"))
            .unwrap_or(name)
            .parse::<PackageName>()
            .map(|_| ())
            .map_err(ManifestError::InvalidPackageName)
    }

    /// Update an existing declaration in one section, preserving all other sections.
    pub fn update_dependency_kind(
        mut self,
        kind: DependencyKind,
        name: &str,
        requirement: &str,
    ) -> Result<Self, ManifestError> {
        self.catalog_declarations.remove(&(kind, name.to_owned()));
        let (field, dependencies) = self.dependency_section_mut(kind);
        let declared =
            dependencies
                .get_mut(name)
                .ok_or_else(|| ManifestError::DependencyNotDeclared {
                    field,
                    name: name.to_owned(),
                })?;
        *declared = requirement.trim().to_owned();
        Ok(self)
    }

    pub(crate) fn dependency_section_mut(
        &mut self,
        kind: DependencyKind,
    ) -> (&'static str, &mut BTreeMap<String, String>) {
        let section = match kind {
            DependencyKind::Dependencies => &mut self.dependencies,
            DependencyKind::DevDependencies => &mut self.dev_dependencies,
            DependencyKind::OptionalDependencies => &mut self.optional_dependencies,
            DependencyKind::PeerDependencies => &mut self.peer_dependencies,
        };
        (kind.field_name(), section)
    }

    fn set_dependency(
        mut self,
        kind: DependencyKind,
        name: &str,
        requirement: &str,
    ) -> Result<Self, ManifestError> {
        Self::validate_dependency_name(name)?;
        self.catalog_declarations
            .retain(|(_, declared), _| declared != name);
        for dependencies in [
            &mut self.dependencies,
            &mut self.dev_dependencies,
            &mut self.optional_dependencies,
            &mut self.peer_dependencies,
        ] {
            dependencies.remove(name);
        }
        let (_, dependencies) = self.dependency_section_mut(kind);
        dependencies.insert(name.to_owned(), requirement.trim().to_owned());
        Ok(self)
    }

    /// Remove a dependency from every manifest section.
    pub fn without_dependency(mut self, name: &str) -> Result<Self, ManifestError> {
        Self::validate_dependency_name(name)?;
        self.catalog_declarations
            .retain(|(_, declared), _| declared != name);
        for dependencies in [
            &mut self.dependencies,
            &mut self.dev_dependencies,
            &mut self.optional_dependencies,
            &mut self.peer_dependencies,
        ] {
            dependencies.remove(name);
        }
        Ok(self)
    }

    /// Iterate declarations by section; callers choose which kinds participate.
    pub fn dependency_sections(
        &self,
    ) -> impl Iterator<Item = (DependencyKind, &BTreeMap<String, String>)> {
        [
            (DependencyKind::Dependencies, &self.dependencies),
            (DependencyKind::DevDependencies, &self.dev_dependencies),
            (
                DependencyKind::OptionalDependencies,
                &self.optional_dependencies,
            ),
            (DependencyKind::PeerDependencies, &self.peer_dependencies),
        ]
        .into_iter()
    }

    pub fn dependency_kind(&self, name: &str) -> Option<DependencyKind> {
        self.dependency_sections()
            .find_map(|(kind, dependencies)| dependencies.contains_key(name).then_some(kind))
    }
    pub fn dev_dependencies(&self) -> &BTreeMap<String, String> {
        &self.dev_dependencies
    }
    pub fn optional_dependencies(&self) -> &BTreeMap<String, String> {
        &self.optional_dependencies
    }
    pub fn peer_dependencies(&self) -> &BTreeMap<String, String> {
        &self.peer_dependencies
    }
    /// Overrides that apply to every package, by package name.
    pub fn overrides(&self) -> &BTreeMap<String, String> {
        &self.overrides
    }
    /// Overrides that apply below one package, by its selector. Each value is an object
    /// whose own values are ranges or further objects.
    pub fn nested_overrides(&self) -> &BTreeMap<String, serde_json::Value> {
        &self.nested_overrides
    }
    pub fn scripts(&self) -> &BTreeMap<String, String> {
        &self.scripts
    }
    pub fn bin(&self) -> Option<&PackageBin> {
        self.bin.as_ref()
    }

    pub fn to_json(&self) -> String {
        if !self.catalog_declarations.is_empty() {
            let mut declared = self.clone();
            for ((kind, name), text) in std::mem::take(&mut declared.catalog_declarations) {
                declared.dependency_section_mut(kind).1.insert(name, text);
            }
            return declared.to_json();
        }
        let document = ManifestDocument {
            name: self.name_declared.then(|| self.name.to_string()),
            version: self.version_declared.then(|| self.version.to_string()),
            private: self.private,
            description: self.description.as_deref(),
            license: self.license.as_deref(),
            dependencies: (!self.dependencies.is_empty()).then_some(&self.dependencies),
            dev_dependencies: (!self.dev_dependencies.is_empty()).then_some(&self.dev_dependencies),
            optional_dependencies: (!self.optional_dependencies.is_empty())
                .then_some(&self.optional_dependencies),
            peer_dependencies: (!self.peer_dependencies.is_empty())
                .then_some(&self.peer_dependencies),
            overrides: (!self.overrides.is_empty() || !self.nested_overrides.is_empty()).then(
                || {
                    let everywhere = self
                        .overrides
                        .iter()
                        .map(|(name, range)| (name.as_str(), range.clone().into()));
                    let nested = self
                        .nested_overrides
                        .iter()
                        .map(|(name, value)| (name.as_str(), value.clone()));
                    everywhere.chain(nested).collect()
                },
            ),
            scripts: (!self.scripts.is_empty()).then_some(&self.scripts),
            bin: self.bin.as_ref().map(|bin| {
                bin.targets
                    .iter()
                    .map(|target| {
                        (
                            target.command.clone(),
                            target.target.to_string_lossy().into_owned(),
                        )
                    })
                    .collect()
            }),
            extra: &self.extra,
        };
        format!(
            "{}\n",
            serde_json::to_string_pretty(&document).expect("manifest is serializable")
        )
    }
}

#[derive(Serialize)]
struct ManifestDocument<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<String>,
    private: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    license: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dependencies: Option<&'a BTreeMap<String, String>>,
    #[serde(rename = "devDependencies", skip_serializing_if = "Option::is_none")]
    dev_dependencies: Option<&'a BTreeMap<String, String>>,
    #[serde(
        rename = "optionalDependencies",
        skip_serializing_if = "Option::is_none"
    )]
    optional_dependencies: Option<&'a BTreeMap<String, String>>,
    #[serde(rename = "peerDependencies", skip_serializing_if = "Option::is_none")]
    peer_dependencies: Option<&'a BTreeMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    overrides: Option<BTreeMap<&'a str, serde_json::Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scripts: Option<&'a BTreeMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bin: Option<BTreeMap<String, String>>,
    #[serde(flatten)]
    extra: &'a BTreeMap<String, serde_json::Value>,
}
