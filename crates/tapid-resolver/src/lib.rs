//! Pure, deterministic resolution of normalized registry metadata.
#![deny(unsafe_code)]

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    str::FromStr,
};
use tapid_core::{PackageName, PackageSource, PackageVersion, PeerContext};
use tapid_registry_client::{RegistryPackageId, RegistrySnapshot};

mod override_selector;
pub use override_selector::OverrideSelector;

#[cfg(test)]
thread_local! {
    static REQUIREMENT_BASE_PARSE_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn reset_requirement_base_parse_count() {
    REQUIREMENT_BASE_PARSE_COUNT.with(|count| count.set(0));
}

#[cfg(test)]
fn requirement_base_parse_count() -> usize {
    REQUIREMENT_BASE_PARSE_COUNT.with(std::cell::Cell::get)
}

/// A validated npm version range or dist-tag, optionally bound to an alias target.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Requirement {
    /// Canonical trimmed source requirement used for deterministic diagnostics.
    pub raw: String,
    alias: Option<PackageName>,
    tag: Option<String>,
    clauses: Vec<RequirementClause>,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum RequirementClause {
    AnyStable,
    Comparators(Vec<RequirementComparator>),
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct RequirementComparator {
    op: RequirementOperator,
    base: RequirementBase,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum RequirementOperator {
    Exact,
    Caret,
    Tilde,
    Greater,
    GreaterEqual,
    Less,
    LessEqual,
}

/// One registry-qualified dependency constraint.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Dependency {
    /// Registry from which candidates must be selected.
    pub registry: PackageSource,
    /// Package name constrained by this dependency.
    pub name: PackageName,
    /// Supported version requirement for the package.
    pub requirement: Requirement,
    /// Independent requirement scope, such as one workspace member. `None` is the project root.
    pub scope: Option<String>,
}
impl Dependency {
    /// Creates a registry-qualified dependency constraint.
    pub fn new(registry: PackageSource, name: PackageName, requirement: Requirement) -> Self {
        Self {
            registry,
            name,
            requirement,
            scope: None,
        }
    }

    /// Resolves this constraint independently of every other scope, so scopes may select
    /// different versions of one package. Scoped bindings are reported separately.
    pub fn in_scope(mut self, scope: impl Into<String>) -> Self {
        self.scope = Some(scope.into());
        self
    }
}

impl FromStr for Requirement {
    type Err = ResolveError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let raw = s.trim();
        if let Some(spec) = raw.strip_prefix("npm:") {
            let (name, range) = match spec.rfind('@').filter(|index| *index > 0) {
                Some(index) => (&spec[..index], &spec[index + 1..]),
                None => (spec, "*"),
            };
            let name = name
                .parse::<PackageName>()
                .map_err(|_| ResolveError::UnsupportedRange(raw.into()))?;
            let range = range.trim();
            if range.is_empty() || range.starts_with("npm:") {
                return Err(ResolveError::UnsupportedRange(raw.into()));
            }
            let mut requirement = range
                .parse::<Requirement>()
                .map_err(|_| ResolveError::UnsupportedRange(raw.into()))?;
            requirement.raw = raw.into();
            requirement.alias = Some(name);
            return Ok(requirement);
        }
        if raw.is_empty() {
            return Ok(Self {
                raw: raw.into(),
                alias: None,
                tag: None,
                clauses: vec![RequirementClause::AnyStable],
            });
        }
        if raw != "x"
            && raw != "X"
            && raw.as_bytes()[0].is_ascii_alphabetic()
            && raw
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
            && parse_x_range(raw).is_none()
            && parse_requirement_base(RequirementOperator::Exact, raw).is_none()
        {
            return Ok(Self {
                raw: raw.into(),
                alias: None,
                tag: Some(raw.into()),
                clauses: Vec::new(),
            });
        }
        // A clause that is not a version range matches nothing. npm ignores it when another
        // clause can match, as in `>=3.0.0 || insiders`.
        // An empty clause would match every version, so it is rejected as a likely mistake.
        let clauses = raw.split("||").filter_map(parse_clause).collect::<Vec<_>>();
        if clauses.is_empty() || raw.split("||").any(|clause| clause.trim().is_empty()) {
            return Err(ResolveError::UnsupportedRange(raw.into()));
        }
        Ok(Self {
            raw: raw.into(),
            alias: None,
            tag: None,
            clauses,
        })
    }
}

fn parse_clause(clause: &str) -> Option<RequirementClause> {
    let clause = clause.trim();
    if clause == "*" || clause.eq_ignore_ascii_case("x") {
        return Some(RequirementClause::AnyStable);
    }
    if let Some(comparators) = parse_x_range(clause) {
        return Some(if comparators.is_empty() {
            RequirementClause::AnyStable
        } else {
            RequirementClause::Comparators(comparators)
        });
    }
    let tokens = clause.split_whitespace().collect::<Vec<_>>();
    if let [lower, "-", upper] = tokens[..] {
        let mut comparators = parse_bound(RequirementOperator::GreaterEqual, lower)?;
        comparators.extend(parse_bound(RequirementOperator::LessEqual, upper)?);
        return Some(RequirementClause::Comparators(comparators));
    }
    let mut comparators = Vec::new();
    let mut tokens = tokens.into_iter();
    while let Some(token) = tokens.next() {
        let (op, value) = match separated_operator(token) {
            Some(op) => (op, tokens.next()?),
            None => requirement_token(token),
        };
        comparators.extend(parse_bound(op, value)?);
    }
    Some(RequirementClause::Comparators(comparators))
}

/// Comparators for one operator and a full, partial, or wildcard version.
fn parse_bound(op: RequirementOperator, value: &str) -> Option<Vec<RequirementComparator>> {
    if let Some(comparators) = parse_x_bound(op, value) {
        return Some(comparators);
    }
    let base = parse_requirement_base(op, value)?;
    Some(vec![RequirementComparator { op, base }])
}

impl Requirement {
    // Account for the representation retained for matching and cloning, even
    // when a caller edits the public diagnostic text independently.
    fn retained_bytes(&self) -> usize {
        let mut bytes = self
            .raw
            .len()
            .saturating_add(self.dist_tag().map_or(0, str::len))
            .saturating_add(self.alias.as_ref().map_or(0, |name| name.as_str().len()))
            .saturating_add(
                self.clauses
                    .len()
                    .saturating_mul(size_of::<RequirementClause>()),
            );
        for clause in &self.clauses {
            if let RequirementClause::Comparators(comparators) = clause {
                bytes = bytes.saturating_add(
                    comparators
                        .len()
                        .saturating_mul(size_of::<RequirementComparator>()),
                );
                for comparator in comparators {
                    bytes = bytes
                        .saturating_add(comparator.base.version.prerelease().map_or(0, str::len));
                }
            }
        }
        bytes
    }

    /// Actual registry name for an npm alias, or the declared dependency name.
    pub fn package_name<'a>(&'a self, declared: &'a PackageName) -> &'a PackageName {
        self.alias.as_ref().unwrap_or(declared)
    }

    pub fn is_alias(&self) -> bool {
        self.alias.is_some()
    }
    /// Mutable registry tag, resolved only against fetched metadata.
    pub fn dist_tag(&self) -> Option<&str> {
        self.tag.as_deref()
    }

    /// Matches a candidate using the tags explicitly assigned to that version.
    pub fn matches_tagged_version(
        &self,
        version: &PackageVersion,
        tags: &BTreeSet<String>,
    ) -> bool {
        self.dist_tag()
            .map_or_else(|| self.matches(version), |tag| tags.contains(tag))
    }

    /// The matching version tagged `latest`, or else the highest matching version.
    pub fn best_match<'a>(
        &self,
        versions: impl IntoIterator<Item = (&'a PackageVersion, &'a BTreeSet<String>)>,
    ) -> Option<&'a PackageVersion> {
        versions
            .into_iter()
            .filter(|(version, tags)| self.matches_tagged_version(version, tags))
            .max_by_key(|(version, tags)| (tags.contains(LATEST_TAG), *version))
            .map(|(version, _)| version)
    }

    /// Validates a pinned selection after the consumer has checked the exact manifest digest.
    /// A tag is never re-resolved during lock replay.
    pub fn matches_locked_version(&self, version: &PackageVersion) -> bool {
        self.tag.is_some() || self.matches(version)
    }

    /// Returns whether an exact version satisfies this validated requirement.
    pub fn matches(&self, version: &PackageVersion) -> bool {
        matches_requirement(version, self)
    }
}

fn parse_x_range(clause: &str) -> Option<Vec<RequirementComparator>> {
    let (op, value) = requirement_token(clause);
    parse_x_bound(op, value)
}

fn parse_x_bound(op: RequirementOperator, value: &str) -> Option<Vec<RequirementComparator>> {
    let value = value.strip_prefix('v').unwrap_or(value);
    let value = if let Some((version, build)) = value.split_once('+') {
        semver::BuildMetadata::new(build).ok()?;
        version
    } else {
        value
    };
    let parts = value.split('.').collect::<Vec<_>>();
    let wildcard_at = parts
        .iter()
        .position(|part| matches!(part.to_ascii_lowercase().as_str(), "x" | "*"));
    let wildcard_at = wildcard_at?;
    if parts[wildcard_at..]
        .iter()
        .any(|part| !matches!(part.to_ascii_lowercase().as_str(), "x" | "*"))
    {
        return None;
    }
    if parts[..wildcard_at].iter().any(|part| {
        part.is_empty()
            || !part.bytes().all(|b| b.is_ascii_digit())
            || (part.len() > 1 && part.starts_with('0'))
    }) {
        return None;
    }
    let supported_op = matches!(
        op,
        RequirementOperator::Exact
            | RequirementOperator::Caret
            | RequirementOperator::Tilde
            | RequirementOperator::Greater
            | RequirementOperator::GreaterEqual
            | RequirementOperator::Less
            | RequirementOperator::LessEqual
    );
    if !supported_op {
        return None;
    }
    if wildcard_at == 0 {
        return Some(match op {
            RequirementOperator::Greater | RequirementOperator::Less => {
                vec![RequirementComparator {
                    op: RequirementOperator::Less,
                    base: RequirementBase {
                        version: PackageVersion::stable(0, 0, 0),
                        precision: RequirementPrecision::Full,
                    },
                }]
            }
            _ => Vec::new(),
        });
    }

    let prefix = parts[..wildcard_at].join(".");
    let lower = parse_requirement_base(RequirementOperator::GreaterEqual, &prefix)?;
    let lower_comparator = RequirementComparator {
        op: RequirementOperator::GreaterEqual,
        base: lower.clone(),
    };
    let partial_upper = RequirementBase {
        version: partial_upper_bound(&lower.version, lower.precision)?,
        precision: RequirementPrecision::Full,
    };
    let less_than = |base| RequirementComparator {
        op: RequirementOperator::Less,
        base,
    };

    Some(match op {
        RequirementOperator::Greater => vec![RequirementComparator {
            op: RequirementOperator::GreaterEqual,
            base: partial_upper,
        }],
        RequirementOperator::GreaterEqual => vec![lower_comparator],
        RequirementOperator::Less => vec![less_than(lower)],
        RequirementOperator::LessEqual => vec![less_than(partial_upper)],
        RequirementOperator::Caret => vec![
            lower_comparator,
            less_than(RequirementBase {
                version: caret_upper_bound(&lower)?,
                precision: RequirementPrecision::Full,
            }),
        ],
        RequirementOperator::Tilde | RequirementOperator::Exact => {
            vec![lower_comparator, less_than(partial_upper)]
        }
    })
}

fn separated_operator(token: &str) -> Option<RequirementOperator> {
    match token {
        "^" => Some(RequirementOperator::Caret),
        "~" | "~>" => Some(RequirementOperator::Tilde),
        ">" => Some(RequirementOperator::Greater),
        ">=" => Some(RequirementOperator::GreaterEqual),
        "<" => Some(RequirementOperator::Less),
        "<=" => Some(RequirementOperator::LessEqual),
        "=" => Some(RequirementOperator::Exact),
        _ => None,
    }
}

fn requirement_token(token: &str) -> (RequirementOperator, &str) {
    for (prefix, op) in [
        (">=", RequirementOperator::GreaterEqual),
        ("<=", RequirementOperator::LessEqual),
        (">", RequirementOperator::Greater),
        ("<", RequirementOperator::Less),
        ("^", RequirementOperator::Caret),
        ("~>", RequirementOperator::Tilde),
        ("~", RequirementOperator::Tilde),
        ("=", RequirementOperator::Exact),
    ] {
        if let Some(value) = token.strip_prefix(prefix) {
            return (op, value);
        }
    }
    (RequirementOperator::Exact, token)
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct RequirementBase {
    version: PackageVersion,
    precision: RequirementPrecision,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum RequirementPrecision {
    Full,
    Major,
    Minor,
}

fn parse_requirement_base(op: RequirementOperator, value: &str) -> Option<RequirementBase> {
    #[cfg(test)]
    REQUIREMENT_BASE_PARSE_COUNT.with(|count| count.set(count.get() + 1));

    let value = value.strip_prefix('v').unwrap_or(value);
    if let Ok(mut version) = semver::Version::parse(value) {
        version.build = semver::BuildMetadata::EMPTY;
        return Some(RequirementBase {
            version: version.to_string().parse().ok()?,
            precision: RequirementPrecision::Full,
        });
    }
    let components = value.split('.').collect::<Vec<_>>();
    if !matches!(components.len(), 1 | 2)
        || components.iter().any(|component| {
            component.is_empty()
                || !component.bytes().all(|byte| byte.is_ascii_digit())
                || (component.len() > 1 && component.starts_with('0'))
        })
        || !(matches!(
            op,
            RequirementOperator::Exact
                | RequirementOperator::Tilde
                | RequirementOperator::Greater
                | RequirementOperator::GreaterEqual
                | RequirementOperator::Less
                | RequirementOperator::LessEqual
        ) || op == RequirementOperator::Caret && matches!(components.len(), 1 | 2))
    {
        return None;
    }
    let major = components[0].parse().ok()?;
    let minor = components
        .get(1)
        .map_or(Some(0), |value| value.parse().ok())?;
    Some(RequirementBase {
        version: PackageVersion::stable(major, minor, 0),
        precision: if components.len() == 1 {
            RequirementPrecision::Major
        } else {
            RequirementPrecision::Minor
        },
    })
}

/// Normalized metadata supplied by a registry adapter. The resolver never fetches it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackageVersionMetadata {
    /// Registry package name for this version record.
    pub name: PackageName,
    /// Exact canonical version represented by this record.
    pub version: PackageVersion,
    /// Registry dist-tags that point to this exact version.
    pub dist_tags: BTreeSet<String>,
    /// Dependency requirements declared by this exact version.
    pub dependencies: BTreeMap<PackageName, Requirement>,
    /// Peer requirements declared by this exact version. These are never merged
    /// into `dependencies` and are retained for context validation.
    pub peer_dependencies: BTreeMap<PackageName, Requirement>,
    /// Peer requirements explicitly marked optional by the registry.
    pub optional_peer_dependencies: BTreeSet<PackageName>,
}

/// Normalized deterministic package records belonging to one registry origin.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegistryMetadata {
    /// Registry origin shared by every package record.
    pub registry: PackageSource,
    /// Records sorted by package name and descending version after normalization.
    pub packages: Vec<PackageVersionMetadata>,
}
impl RegistryMetadata {
    /// Sorts records deterministically and rejects duplicate exact identities.
    pub fn normalize(
        registry: PackageSource,
        mut packages: Vec<PackageVersionMetadata>,
    ) -> Result<Self, ResolveError> {
        validate_metadata([(&registry, packages.as_slice())])?;
        packages.sort_by(|a, b| a.name.cmp(&b.name).then(b.version.cmp(&a.version)));
        let mut tags = BTreeSet::new();
        for package in &packages {
            for tag in &package.dist_tags {
                if !tags.insert((package.name.clone(), tag.clone())) {
                    return Err(ResolveError::DuplicateMetadata {
                        package: format!("{registry}:{}@{tag}", package.name),
                    });
                }
            }
        }
        for pair in packages.windows(2) {
            if pair[0].name == pair[1].name && pair[0].version == pair[1].version {
                return Err(ResolveError::DuplicateMetadata {
                    package: format!("{}:{}@{}", registry, pair[0].name, pair[0].version),
                });
            }
        }
        Ok(Self { registry, packages })
    }
}

/// Network-mode constraints applied to pure resolution.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ResolutionOptions {
    /// Requires all candidates to be supplied by the caller without fetching.
    pub offline: bool,
    /// Rejects fresh resolution because frozen mode requires lockfile replay.
    pub frozen: bool,
}

/// The registry tag for the version that publishers offer by default.
pub const LATEST_TAG: &str = "latest";

/// Exact version preferences from a previous graph, scoped by registry, local
/// root name, and actual package name. Preferences never override declared
/// version requirements.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ResolutionPreferences {
    /// Previously selected versions, including transitive versions.
    pub versions: BTreeSet<(PackageSource, PackageName, PackageVersion)>,
    /// Roots that use highest-version selection while retaining transitive preferences.
    /// Each is limited to the scope that declares it, as in [`Dependency::scope`].
    pub refresh_roots: BTreeSet<(Option<String>, PackageSource, PackageName, PackageName)>,
    /// Previously selected direct bindings, ahead of other locked versions.
    pub roots: BTreeMap<(PackageSource, PackageName, PackageName), PackageVersion>,
    /// Versions tagged `latest` that may not be selected, for example because they are
    /// too new. Versions below them precede versions above them, which the publisher has
    /// not made the default.
    pub withheld_latest: BTreeMap<(PackageSource, PackageName), PackageVersion>,
}

/// Exact package identities, root selections, and parent-to-child edges for a graph.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Resolution {
    /// Every exact package identity selected in deterministic order.
    pub selected: Vec<RegistryPackageId>,
    /// Exact identities selected for direct manifest dependencies.
    pub roots: Vec<RegistryPackageId>,
    /// Local root names bound to exact actual package identities.
    ///
    /// Scoped dependencies appear here only when they do not conflict: the unscoped
    /// binding wins, otherwise a name bound to one identity by every scope that declares it.
    pub root_bindings: BTreeMap<(PackageSource, PackageName), RegistryPackageId>,
    /// Local names bound to exact identities by each scope. Unscoped roots are not repeated.
    pub scoped_bindings: BTreeMap<(String, PackageSource, PackageName), RegistryPackageId>,
    /// Exact dependency edges used by lockfile and linker construction.
    pub dependencies: Vec<ResolvedDependency>,
    /// Peer providers bound to each selected package identity.
    pub peer_contexts: BTreeMap<RegistryPackageId, PeerContext>,
    /// Packages selected only because a required peer had no provider.
    pub automatic_peers: BTreeSet<RegistryPackageId>,
    /// Peers of indirect dependencies whose provider is outside the declared range.
    pub peer_conflicts: Vec<PeerConflict>,
}

/// An indirect dependency that runs with a peer version its author did not declare.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PeerConflict {
    /// Package that declares the peer.
    pub package: RegistryPackageId,
    /// Declared peer name.
    pub peer: PackageName,
    /// Declared peer range.
    pub requirement: String,
    /// Version that the surrounding packages or the project use.
    pub provider: RegistryPackageId,
}

/// Exact parent-to-child target selected for one dependency edge.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ResolvedDependency {
    /// Exact parent identity that declares this edge.
    pub parent: RegistryPackageId,
    /// Dependency name as declared by the parent.
    pub dependency: PackageName,
    /// Exact child identity selected for this parent edge.
    pub child: RegistryPackageId,
}

/// The declaration whose requirements failed candidate selection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RequirementOrigin {
    /// Local dependency name, distinct from an alias's actual package name.
    pub name: PackageName,
    /// None means a caller-supplied root requirement.
    pub package: Option<Box<RegistryPackageId>>,
}

/// Structured deterministic failures from requirement parsing and graph selection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ResolveError {
    MetadataLimitExceeded,
    InvalidRequirement(String),
    UnsupportedRange(String),
    UnsupportedMode(&'static str),
    RegistryRouting(String),
    DuplicateMetadata {
        package: String,
    },
    MissingMetadata {
        packages: Vec<(String, String)>,
    },
    MissingCandidate {
        origin: Box<RequirementOrigin>,
        registry: String,
        name: String,
        requirement: String,
        available: Vec<String>,
    },
    Conflict {
        origin: Box<RequirementOrigin>,
        registry: String,
        name: String,
        requirements: Vec<String>,
        available: Vec<String>,
    },
    PeerDependency {
        package: Box<RegistryPackageId>,
        peer: String,
        requirement: String,
        provider: Option<Box<RegistryPackageId>>,
    },
}
impl fmt::Display for ResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MetadataLimitExceeded => {
                f.write_str("the dependencies need more registry metadata than tapid accepts")
            }
            // Debug quotes and escapes text that failed validation.
            Self::InvalidRequirement(raw) | Self::UnsupportedRange(raw) => {
                write!(
                    f,
                    "{raw:?} is not a supported version, range or tag, such as 1.2.3, ^1.2.0 or latest"
                )
            }
            Self::UnsupportedMode(reason) => f.write_str(reason),
            Self::RegistryRouting(reason) => f.write_str(reason),
            Self::DuplicateMetadata { package } => {
                write!(f, "the registry metadata lists {package} more than once")
            }
            Self::MissingMetadata { packages } => {
                for (index, (registry, name)) in packages.iter().enumerate() {
                    let separator = if index == 0 { "" } else { "; " };
                    write!(f, "{separator}package {name} was not found on {registry}")?;
                }
                Ok(())
            }
            Self::MissingCandidate {
                origin,
                registry,
                name,
                requirement,
                available,
            } => {
                let package = display_package(registry, name);
                let range = display_range(requirement);
                let tagged = requirement
                    .parse::<Requirement>()
                    .is_ok_and(|requirement| requirement.dist_tag().is_some());
                if tagged {
                    write!(f, "{package} has no version tagged {range}")?;
                } else {
                    write!(f, "no version of {package} matches {range}")?;
                }
                write_evidence(f, available, origin)
            }
            Self::Conflict {
                origin,
                registry,
                name,
                requirements,
                available,
            } => {
                let ranges: Vec<_> = requirements.iter().map(|raw| display_range(raw)).collect();
                write!(
                    f,
                    "no single version of {} matches all of: {}",
                    display_package(registry, name),
                    ranges.join(", ")
                )?;
                write_evidence(f, available, origin)
            }
            Self::PeerDependency {
                package,
                peer,
                requirement,
                provider,
            } => {
                write!(
                    f,
                    "{}@{} needs {peer} {} as a peer dependency, but the project ",
                    package.name,
                    package.version,
                    display_range(requirement)
                )?;
                match provider {
                    Some(provider) => write!(f, "has {peer} {}", provider.version),
                    None => write!(f, "does not have {peer}"),
                }
            }
        }
    }
}
impl std::error::Error for ResolveError {}

/// Names the registry only when it is not the one a reader would assume.
fn display_package(registry: &str, name: &str) -> String {
    if registry == "https://registry.npmjs.org" {
        name.to_owned()
    } else {
        format!("{name} from {registry}")
    }
}

/// The range on one line, without the `npm:` alias target that names the package.
fn display_range(raw: &str) -> String {
    let range = match raw.strip_prefix("npm:") {
        Some(target) => match target.rfind('@').filter(|index| *index > 0) {
            Some(index) => &target[index + 1..],
            None => "*",
        },
        None => raw,
    };
    range.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn write_evidence(
    f: &mut fmt::Formatter<'_>,
    available: &[String],
    origin: &RequirementOrigin,
) -> fmt::Result {
    let newest = newest_versions(available, 3);
    if !newest.is_empty() {
        write!(f, " (newest: {})", newest.join(", "))?;
    }
    if let Some(parent) = &origin.package {
        write!(f, "; {}@{} needs it", parent.name, parent.version)?;
    }
    Ok(())
}

/// The highest of the `available` versions of a [`ResolveError`], newest first.
/// Prereleases are listed only when there is nothing else.
pub fn newest_versions(available: &[String], count: usize) -> Vec<&str> {
    let stable = |version: &&str| !version.split('+').next().unwrap_or(version).contains('-');
    let newest = || available.iter().rev().map(String::as_str);
    let mut versions: Vec<_> = newest().filter(stable).take(count).collect();
    if versions.is_empty() {
        versions = newest().take(count).collect();
    }
    versions
}

/// Resolve a transitive graph from normalized metadata. No network or filesystem access occurs.
pub fn resolve_graph(
    ds: &[Dependency],
    metadata: &[RegistryMetadata],
    options: ResolutionOptions,
) -> Result<Resolution, ResolveError> {
    resolve_graph_with_routing(ds, metadata, options, |parent, _| Ok(parent.clone()))
}

/// Resolves a graph while selecting each transitive package's registry from its
/// parent registry and dependency name. Root identities remain caller-selected.
pub fn resolve_graph_with_routing<F>(
    ds: &[Dependency],
    metadata: &[RegistryMetadata],
    options: ResolutionOptions,
    registry_for_dependency: F,
) -> Result<Resolution, ResolveError>
where
    F: FnMut(&PackageSource, &PackageName) -> Result<PackageSource, String>,
{
    resolve_graph_with_preferences(
        ds,
        metadata,
        options,
        registry_for_dependency,
        &ResolutionPreferences::default(),
    )
}

/// Resolves with exact version preferences. A preference never overrides range
/// satisfaction or registry identity; compatible preferred versions win before
/// the normal highest-version rule, for both roots and transitive dependencies.
pub fn resolve_graph_with_preferences<F>(
    ds: &[Dependency],
    metadata: &[RegistryMetadata],
    options: ResolutionOptions,
    mut registry_for_dependency: F,
    preferred: &ResolutionPreferences,
) -> Result<Resolution, ResolveError>
where
    F: FnMut(&PackageSource, &PackageName) -> Result<PackageSource, String>,
{
    resolve_graph_with_targets(
        ds,
        metadata,
        options,
        |parent, name| registry_for_dependency(parent, name).map(|source| (source, name.clone())),
        preferred,
    )
}

/// Resolves source-qualified targets while preserving each declared runtime binding.
/// Adapters may map generated transport names to logical package identities.
pub fn resolve_graph_with_targets<F>(
    ds: &[Dependency],
    metadata: &[RegistryMetadata],
    options: ResolutionOptions,
    mut target_for_dependency: F,
    preferred: &ResolutionPreferences,
) -> Result<Resolution, ResolveError>
where
    F: FnMut(&PackageSource, &PackageName) -> Result<(PackageSource, PackageName), String>,
{
    if options.frozen {
        return Err(ResolveError::UnsupportedMode(
            "frozen resolution requires a lockfile replay input",
        ));
    }
    if options.offline && metadata.is_empty() {
        return Err(ResolveError::UnsupportedMode(
            "offline resolution requires a cached snapshot",
        ));
    }
    let mut bytes = validate_metadata(
        metadata
            .iter()
            .map(|item| (&item.registry, item.packages.as_slice())),
    )?;
    if ds.len() > 100_000 {
        return Err(ResolveError::MetadataLimitExceeded);
    }
    for dependency in ds {
        bytes = bytes
            .saturating_add(dependency.registry.as_str().len())
            .saturating_add(dependency.name.as_str().len())
            .saturating_add(dependency.requirement.retained_bytes());
        if bytes > limits::BYTES {
            return Err(ResolveError::MetadataLimitExceeded);
        }
    }
    let candidate_index = candidate_index(metadata);
    let mut root_constraints = RootConstraints::new();
    for dependency in ds {
        root_constraints
            .entry((
                dependency.scope.clone(),
                dependency.registry.clone(),
                dependency.name.clone(),
                dependency
                    .requirement
                    .package_name(&dependency.name)
                    .clone(),
            ))
            .or_default()
            .insert(dependency.requirement.clone());
    }

    // Requirements and the packages that make them only accumulate, and both come from
    // finite metadata, so this ends.
    let mut automatic = AutomaticPeers::new();
    let mut narrowed = NarrowedRoots::new();
    loop {
        match resolve_attempt(
            &root_constraints,
            &candidate_index,
            &mut target_for_dependency,
            preferred,
            &automatic,
            &narrowed,
        )? {
            Attempt::Resolved(resolution) => return Ok(resolution),
            Attempt::NarrowRoots(roots) => {
                for (key, requirements) in roots {
                    narrowed.entry(key).or_default().extend(requirements);
                }
            }
            Attempt::MissingPeers(missing) => {
                for (key, requirements) in missing {
                    let known = automatic.entry(key).or_default();
                    for (requirement, requirers) in requirements {
                        known.entry(requirement).or_default().extend(requirers);
                    }
                }
            }
        }
    }
}

type RootConstraints =
    BTreeMap<(Option<String>, PackageSource, PackageName, PackageName), BTreeSet<Requirement>>;

/// Required peers that nothing in the graph provides, by their target package. Each
/// requirement keeps the packages that make it, with the name they declare.
type AutomaticPeers = BTreeMap<
    (PackageSource, PackageName),
    BTreeMap<Requirement, BTreeMap<RegistryPackageId, PackageName>>,
>;

/// Peer ranges that a direct dependency must also satisfy, by its registry, local name,
/// and actual name. Each was checked to leave the root's declared range a candidate.
type NarrowedRoots = BTreeMap<(PackageSource, PackageName, PackageName), BTreeSet<Requirement>>;

enum Attempt {
    Resolved(Resolution),
    NarrowRoots(NarrowedRoots),
    MissingPeers(AutomaticPeers),
}

/// Requirements that these added packages have for other automatic peers and that are
/// not recorded yet.
fn unrecorded_requirements<F>(
    added: &[RegistryPackageId],
    packages: &BTreeMap<RegistryPackageId, PackageVersionMetadata>,
    automatic: &AutomaticPeers,
    target_for_dependency: &mut F,
) -> Result<AutomaticPeers, ResolveError>
where
    F: FnMut(&PackageSource, &PackageName) -> Result<(PackageSource, PackageName), String>,
{
    let mut unrecorded = AutomaticPeers::new();
    for id in added {
        let package = &packages[id];
        for (peer, requirement) in &package.peer_dependencies {
            if package.optional_peer_dependencies.contains(peer)
                || package.dependencies.contains_key(peer)
            {
                continue;
            }
            let target = target_for_dependency(&id.registry, requirement.package_name(peer))
                .map_err(ResolveError::RegistryRouting)?;
            let Some(known) = automatic.get(&target) else {
                continue;
            };
            if !known
                .get(requirement)
                .is_some_and(|requirers| requirers.contains_key(id))
            {
                unrecorded
                    .entry(target)
                    .or_default()
                    .entry(requirement.clone())
                    .or_default()
                    .insert(id.clone(), peer.clone());
            }
        }
    }
    Ok(unrecorded)
}

/// Resolves the graph with the given automatic peers and narrowed roots, or reports
/// what to add to them.
fn resolve_attempt<F>(
    root_constraints: &RootConstraints,
    candidate_index: &CandidateIndex<'_>,
    target_for_dependency: &mut F,
    preferred: &ResolutionPreferences,
    automatic: &AutomaticPeers,
    narrowed: &NarrowedRoots,
) -> Result<Attempt, ResolveError>
where
    F: FnMut(&PackageSource, &PackageName) -> Result<(PackageSource, PackageName), String>,
{
    let mut selected = BTreeSet::new();
    let mut selected_packages = BTreeMap::new();
    let mut roots = Vec::new();
    let mut unscoped_bindings = BTreeMap::new();
    let mut scoped_bindings = BTreeMap::new();
    let mut queue = Vec::new();
    let mut missing_metadata = BTreeSet::new();
    let fresh = ResolutionPreferences {
        withheld_latest: preferred.withheld_latest.clone(),
        ..ResolutionPreferences::default()
    };
    for ((scope, registry, local_name, name), mut requirements) in root_constraints.clone() {
        requirements.extend(
            narrowed
                .get(&(registry.clone(), local_name.clone(), name.clone()))
                .into_iter()
                .flatten()
                .cloned(),
        );
        let preferred = if preferred.refresh_roots.contains(&(
            scope.clone(),
            registry.clone(),
            local_name.clone(),
            name.clone(),
        )) {
            &fresh
        } else {
            preferred
        };
        let package = match select_package(
            &registry,
            &name,
            &requirements,
            candidate_index,
            preferred,
            preferred
                .roots
                .get(&(registry.clone(), local_name.clone(), name.clone())),
            || RequirementOrigin {
                name: local_name.clone(),
                package: None,
            },
        ) {
            Ok(package) => package,
            Err(ResolveError::MissingCandidate { .. })
                if !candidate_index.contains_key(&(registry.clone(), name.clone())) =>
            {
                missing_metadata.insert((registry.to_string(), name.to_string()));
                continue;
            }
            Err(error) => return Err(error),
        };
        let id = RegistryPackageId::from_source(registry.clone(), name, package.version.clone());
        selected.insert(id.clone());
        selected_packages.insert(id.clone(), package);
        roots.push(id.clone());
        let bound = match scope {
            Some(scope) => {
                scoped_bindings.insert((scope, registry.clone(), local_name.clone()), id.clone())
            }
            None => unscoped_bindings.insert((registry.clone(), local_name.clone()), id.clone()),
        };
        // One local name may not mean different packages, but scopes may pick versions.
        if let Some(previous) = bound.filter(|previous| previous != &id) {
            return Err(ResolveError::RegistryRouting(format!(
                "conflicting root binding for {local_name}: {previous} and {id}"
            )));
        }
        queue.push(id);
    }

    let mut dependencies = BTreeSet::new();
    let mut expanded = BTreeSet::new();
    let mut automatic_providers = BTreeMap::new();
    let mut automatic_peers = BTreeSet::new();
    // Added packages whose dependencies are not resolved yet.
    let mut added = Vec::new();
    loop {
        let Some(parent) = queue.pop() else {
            // The declared graph is complete, so its versions can serve these peers. A
            // requirement can come from an added version that a later one replaced, so
            // only peers of packages in this graph are added.
            let in_graph = |requirers: &BTreeMap<RegistryPackageId, PackageName>| {
                requirers.keys().any(|id| selected.contains(id))
            };
            let unserved = |target: &(PackageSource, PackageName),
                            requirements: &BTreeMap<Requirement, _>| {
                requirements
                    .keys()
                    .filter(|range| {
                        !automatic_providers.contains_key(&(target.clone(), (*range).clone()))
                    })
                    .cloned()
                    .collect::<BTreeSet<_>>()
            };
            let next = automatic.iter().find_map(|(target, requirements)| {
                if missing_metadata.contains(&(target.0.to_string(), target.1.to_string())) {
                    return None;
                }
                let all = unserved(target, requirements);
                let current = all
                    .iter()
                    .filter(|range| in_graph(&requirements[*range]))
                    .cloned()
                    .collect::<BTreeSet<_>>();
                (!current.is_empty()).then_some((target, requirements, all, current))
            });
            let Some((target, requirements, all, current)) = next else {
                if added.is_empty() {
                    break;
                }
                // One added package can narrow the range of another. Learn that before
                // the dependencies of a version that will be replaced can fail.
                let unrecorded = unrecorded_requirements(
                    &added,
                    &selected_packages,
                    automatic,
                    target_for_dependency,
                )?;
                if !unrecorded.is_empty() {
                    return Ok(Attempt::MissingPeers(unrecorded));
                }
                queue.append(&mut added);
                continue;
            };
            let (registry, name) = target;
            if !candidate_index.contains_key(target) {
                missing_metadata.insert((registry.to_string(), name.to_string()));
                continue;
            }
            // Requirements of packages that are not in the graph yet still guide the
            // choice, but only those of packages in the graph can rule out every version.
            // Those get one version where possible, and otherwise one for each range.
            let mut groups = vec![all.clone()];
            while let Some(ranges) = groups.pop() {
                let existing = selected_packages
                    .iter()
                    .filter(
                        |(id, package): &(&RegistryPackageId, &PackageVersionMetadata)| {
                            &id.registry == registry
                                && &id.name == name
                                && ranges.iter().all(|range| {
                                    range.matches_tagged_version(
                                        &package.version,
                                        &package.dist_tags,
                                    )
                                })
                        },
                    )
                    .map(|(id, _)| id.clone())
                    .max_by(|left, right| left.version.cmp(&right.version));
                let provider = if let Some(existing) = existing {
                    existing
                } else {
                    match select_package(
                        registry,
                        name,
                        &ranges,
                        candidate_index,
                        preferred,
                        None,
                        || {
                            let (requirer, declared) = ranges
                                .iter()
                                .flat_map(|range| &requirements[range])
                                .find(|(id, _)| selected.contains(*id))
                                .expect("a package in the graph requires this peer");
                            RequirementOrigin {
                                name: declared.clone(),
                                package: Some(Box::new(requirer.clone())),
                            }
                        },
                    ) {
                        Ok(package) => {
                            let id = RegistryPackageId::from_source(
                                registry.clone(),
                                name.clone(),
                                package.version.clone(),
                            );
                            selected.insert(id.clone());
                            selected_packages.insert(id.clone(), package);
                            automatic_peers.insert(id.clone());
                            added.push(id.clone());
                            id
                        }
                        Err(_) if ranges != current && ranges == all => {
                            groups.push(current.clone());
                            continue;
                        }
                        Err(ResolveError::Conflict { .. }) if ranges.len() > 1 => {
                            groups.extend(ranges.into_iter().map(|range| BTreeSet::from([range])));
                            continue;
                        }
                        Err(error) => return Err(error),
                    }
                };
                for range in ranges {
                    automatic_providers.insert((target.clone(), range), provider.clone());
                }
            }
            continue;
        };
        if !expanded.insert(parent.clone()) {
            continue;
        }
        let package_dependencies = selected_packages
            .get(&parent)
            .expect("selected package metadata")
            .dependencies
            .clone();
        for (dependency, requirement) in package_dependencies {
            let actual_name = requirement.package_name(&dependency).clone();
            let (registry, actual_name) = target_for_dependency(&parent.registry, &actual_name)
                .map_err(ResolveError::RegistryRouting)?;
            let requirements = BTreeSet::from([requirement]);
            let child_package = match select_package(
                &registry,
                &actual_name,
                &requirements,
                candidate_index,
                preferred,
                None,
                || RequirementOrigin {
                    name: dependency.clone(),
                    package: Some(Box::new(parent.clone())),
                },
            ) {
                Ok(package) => package,
                Err(ResolveError::MissingCandidate { .. })
                    if !candidate_index.contains_key(&(registry.clone(), actual_name.clone())) =>
                {
                    missing_metadata.insert((registry.to_string(), actual_name.to_string()));
                    continue;
                }
                Err(error) => return Err(error),
            };
            let child = RegistryPackageId::from_source(
                registry,
                actual_name,
                child_package.version.clone(),
            );
            dependencies.insert(ResolvedDependency {
                parent: parent.clone(),
                dependency: dependency.clone(),
                child: child.clone(),
            });
            if selected.insert(child.clone()) {
                selected_packages.insert(child.clone(), child_package);
                queue.push(child);
            }
        }
    }

    if !missing_metadata.is_empty() {
        return Err(ResolveError::MissingMetadata {
            packages: missing_metadata.into_iter().collect(),
        });
    }

    roots.sort();
    roots.dedup();
    let mut root_bindings = unscoped_bindings.clone();
    let mut scoped_ids: BTreeMap<(PackageSource, PackageName), BTreeSet<RegistryPackageId>> =
        BTreeMap::new();
    for ((_, registry, local_name), id) in &scoped_bindings {
        scoped_ids
            .entry((registry.clone(), local_name.clone()))
            .or_default()
            .insert(id.clone());
    }
    for ((registry, local_name), ids) in scoped_ids {
        let actual = unscoped_bindings
            .get(&(registry.clone(), local_name.clone()))
            .into_iter()
            .chain(&ids)
            .map(|id| id.name.clone())
            .collect::<BTreeSet<_>>();
        if actual.len() > 1 {
            return Err(ResolveError::RegistryRouting(format!(
                "conflicting root binding for {local_name}"
            )));
        }
        if !unscoped_bindings.contains_key(&(registry.clone(), local_name.clone()))
            && ids.len() == 1
        {
            root_bindings.insert((registry, local_name), ids.into_iter().next().unwrap());
        }
    }
    let mut root_providers: BTreeMap<PackageName, Vec<&RegistryPackageId>> = BTreeMap::new();
    for ((_, local_name), root) in &root_bindings {
        root_providers
            .entry(local_name.clone())
            .or_default()
            .push(root);
    }
    let mut parents_of: BTreeMap<&RegistryPackageId, BTreeSet<&RegistryPackageId>> =
        BTreeMap::new();
    let mut children_of: BTreeMap<&RegistryPackageId, Vec<(&PackageName, &RegistryPackageId)>> =
        BTreeMap::new();
    for edge in &dependencies {
        parents_of
            .entry(&edge.child)
            .or_default()
            .insert(&edge.parent);
        children_of
            .entry(&edge.parent)
            .or_default()
            .push((&edge.dependency, &edge.child));
    }
    let mut peer_contexts = BTreeMap::new();
    let mut peer_edges = Vec::new();
    let mut missing_peers = AutomaticPeers::new();
    let mut narrow = NarrowedRoots::new();
    let mut peer_conflicts = Vec::new();
    let mut incompatible = None;
    for (id, package) in &selected_packages {
        let direct = roots.binary_search(id).is_ok();
        let mut context = PeerContext::default();
        for (peer, requirement) in &package.peer_dependencies {
            let candidates = root_providers.get(peer);
            let mut provider = None;
            let mut provider_target = None;
            for candidate in candidates.into_iter().flatten() {
                let actual_name = if requirement.is_alias() {
                    requirement.package_name(peer)
                } else {
                    &candidate.name
                };
                let (peer_registry, peer_name) = target_for_dependency(&id.registry, actual_name)
                    .map_err(ResolveError::RegistryRouting)?;
                if candidate.registry != peer_registry {
                    continue;
                }
                provider_target = Some(peer_name);
                if provider.replace(*candidate).is_some() {
                    return Err(ResolveError::RegistryRouting(format!(
                        "ambiguous root peer binding for {peer}"
                    )));
                }
            }
            if candidates.is_none() {
                // Preserve route validation even when no local provider exists.
                target_for_dependency(&id.registry, requirement.package_name(peer))
                    .map_err(ResolveError::RegistryRouting)?;
            }
            let satisfies = |provider: &RegistryPackageId| {
                selected_packages.get(provider).is_some_and(|metadata| {
                    requirement.matches_tagged_version(&provider.version, &metadata.dist_tags)
                })
            };
            let optional = package.optional_peer_dependencies.contains(peer);
            let root_provider = provider;
            provider = root_provider
                .filter(|root| satisfies(root) && provider_target.as_ref() == Some(&root.name));
            // Without a usable direct root provider, npm resolves a peer from the
            // requiring package's own parents: the parent itself or a sibling
            // dependency, then from the parent's own parents and so on up the tree.
            // Every path must agree, because one package identity carries a single
            // peer context.
            let mut nearby = false;
            let mut incompatible_nearby = None;
            if provider.is_none() && (root_provider.is_none() || !direct) {
                // Each parent supplies its nearest provider: its own dependency of that
                // name first, then the parent itself. A parent with none contributes
                // nothing. A required peer looks past such a parent to its ancestors;
                // an optional one is left unbound instead.
                let mut found = BTreeSet::new();
                let mut visited = BTreeSet::new();
                let mut pending = parents_of.get(id).into_iter().flatten().collect::<Vec<_>>();
                while let Some(parent) = pending.pop() {
                    if !visited.insert(*parent) {
                        continue;
                    }
                    let siblings = children_of
                        .get(parent)
                        .into_iter()
                        .flatten()
                        .filter(|(name, _)| *name == peer)
                        .map(|(_, child)| *child);
                    let mut nearest = None;
                    for candidate in siblings.chain((&parent.name == peer).then_some(*parent)) {
                        let actual_name = if requirement.is_alias() {
                            requirement.package_name(peer)
                        } else {
                            &candidate.name
                        };
                        let (peer_registry, peer_name) =
                            target_for_dependency(&id.registry, actual_name)
                                .map_err(ResolveError::RegistryRouting)?;
                        if candidate.registry == peer_registry && candidate.name == peer_name {
                            nearest = Some(candidate);
                            break;
                        }
                    }
                    match nearest {
                        Some(nearest) => {
                            found.insert(nearest);
                        }
                        None if !optional => {
                            pending.extend(parents_of.get(*parent).into_iter().flatten());
                        }
                        None => {}
                    }
                }
                // Where only some paths supply a usable provider, the package uses that
                // one everywhere: it is linked beside the package on the other paths too.
                let (usable, unusable): (Vec<_>, Vec<_>) =
                    found.into_iter().partition(|found| satisfies(found));
                // An optional peer only extends the package, so any version in its range
                // will do. A required one can hold state that must not be shared wrongly.
                // The same holds when none is in range: they would still be split.
                if !optional && (usable.len() > 1 || usable.is_empty() && unusable.len() > 1) {
                    return Err(ResolveError::RegistryRouting(format!(
                        "ambiguous peer provider for {peer} required by {id}: its parents select different providers"
                    )));
                }
                provider = usable.last().copied();
                nearby = provider.is_some();
                incompatible_nearby = unusable.into_iter().max();
            }
            // The project's range may allow another version that this package accepts too.
            if provider.is_none()
                && (direct || !optional)
                && let Some(root) = root_provider
            {
                let mut keys = root_constraints
                    .iter()
                    .filter(|((_, registry, local, name), _)| {
                        registry == &root.registry && local == peer && name == &root.name
                    })
                    .peekable();
                let key = (root.registry.clone(), peer.clone(), root.name.clone());
                // Asking again for a range that this attempt already has changes nothing.
                let asked = narrowed
                    .get(&key)
                    .is_some_and(|requirements| requirements.contains(requirement));
                let compatible = !asked
                    && keys.peek().is_some()
                    && (!requirement.is_alias() || requirement.package_name(peer) == &root.name)
                    && keys.all(|(_, declared)| {
                        let requirements = declared
                            .iter()
                            .chain(narrowed.get(&key).into_iter().flatten())
                            .chain(narrow.get(&key).into_iter().flatten())
                            .chain([requirement])
                            .cloned()
                            .collect();
                        select_package(
                            &root.registry,
                            &root.name,
                            &requirements,
                            candidate_index,
                            preferred,
                            None,
                            || RequirementOrigin {
                                name: peer.clone(),
                                package: Some(Box::new(id.clone())),
                            },
                        )
                        .is_ok()
                    });
                if compatible {
                    narrow.entry(key).or_default().insert(requirement.clone());
                    continue;
                }
            }
            if provider.is_none() && !direct {
                // A parent that supplies the peer, or that shares its own host with this
                // package, leaves no place for another version. npm warns and continues.
                let parents = parents_of.get(id).into_iter().flatten();
                let host_is_fixed = parents.clone().any(|parent| {
                    &parent.name == peer
                        || children_of
                            .get(parent)
                            .into_iter()
                            .flatten()
                            .any(|(name, _)| *name == peer)
                        || selected_packages[*parent]
                            .peer_dependencies
                            .contains_key(peer)
                });
                // Only the version may differ: an alias asks for one particular package.
                let same_package = |root: &&RegistryPackageId| {
                    optional || provider_target.as_ref() == Some(&root.name)
                };
                if let Some(host) = incompatible_nearby.or(root_provider.filter(same_package))
                    && (optional || host_is_fixed)
                {
                    peer_conflicts.push(PeerConflict {
                        package: id.clone(),
                        peer: peer.clone(),
                        requirement: requirement.raw.clone(),
                        provider: host.clone(),
                    });
                    if optional {
                        continue;
                    }
                    provider = Some(host);
                    nearby = incompatible_nearby.is_some();
                }
            }
            if provider.is_none() && root_provider.is_none() && optional {
                continue;
            }
            // Nothing in the graph provides this required peer, so it is added, as npm
            // does. A direct dependency that does not accept the project's own version is
            // an error, and so is a peer that the project declares from another source.
            if provider.is_none() && (candidates.is_none() || root_provider.is_some() && !direct) {
                let target = target_for_dependency(&id.registry, requirement.package_name(peer))
                    .map_err(ResolveError::RegistryRouting)?;
                let known = automatic.get(&target).is_some_and(|requirements| {
                    requirements
                        .get(requirement)
                        .is_some_and(|requirers| requirers.contains_key(id))
                });
                match automatic_providers
                    .get(&(target.clone(), requirement.clone()))
                    .filter(|_| known)
                {
                    Some(added) => {
                        provider = Some(added);
                        nearby = true;
                    }
                    None => {
                        missing_peers
                            .entry(target)
                            .or_default()
                            .entry(requirement.clone())
                            .or_default()
                            .insert(id.clone(), peer.clone());
                        continue;
                    }
                }
            }

            let Some(provider) = provider else {
                // Narrowing another root can still replace this package or its provider.
                incompatible.get_or_insert_with(|| ResolveError::PeerDependency {
                    package: Box::new(id.clone()),
                    peer: peer.to_string(),
                    requirement: requirement.raw.clone(),
                    provider: root_provider.cloned().map(Box::new),
                });
                continue;
            };
            if nearby {
                // Link the provider where the requiring package can resolve it.
                peer_edges.push(ResolvedDependency {
                    parent: id.clone(),
                    dependency: peer.clone(),
                    child: provider.clone(),
                });
            }
            context = context.with(peer.clone(), provider.version.clone());
        }
        peer_contexts.insert(id.clone(), context);
    }
    if !narrow.is_empty() {
        return Ok(Attempt::NarrowRoots(narrow));
    }
    if let Some(error) = incompatible {
        return Err(error);
    }
    if !missing_peers.is_empty() {
        return Ok(Attempt::MissingPeers(missing_peers));
    }
    dependencies.extend(peer_edges);
    if !automatic.is_empty() {
        // An added peer can lose its last user when a later requirement replaces the
        // version that needed it.
        let mut children = BTreeMap::<_, Vec<_>>::new();
        for edge in &dependencies {
            children.entry(&edge.parent).or_default().push(&edge.child);
        }
        let mut reached = BTreeSet::new();
        let mut pending = roots.iter().collect::<Vec<_>>();
        while let Some(id) = pending.pop() {
            if reached.insert(id.clone()) {
                pending.extend(children.get(id).into_iter().flatten());
            }
        }
        selected.retain(|id| reached.contains(id));
        dependencies.retain(|edge| reached.contains(&edge.parent));
        peer_contexts.retain(|id, _| reached.contains(id));
        automatic_peers.retain(|id| reached.contains(id));
        peer_conflicts.retain(|conflict: &PeerConflict| reached.contains(&conflict.package));
    }

    Ok(Attempt::Resolved(Resolution {
        selected: selected.into_iter().collect(),
        roots,
        root_bindings,
        scoped_bindings,
        dependencies: dependencies.into_iter().collect(),
        peer_contexts,
        automatic_peers,
        peer_conflicts,
    }))
}

// Accident and abuse bounds for one resolution, across all fetched packages.
// Every published version counts, not only selected ones, so popular graphs are
// large: `firebase` alone needs 121,000 versions, 504,000 declarations and 68 MB,
// and `gatsby` more than 144,000, 1,150,000 and 155 MB (December 2026).
#[cfg(not(test))]
mod limits {
    pub(super) const VERSIONS: usize = 500_000;
    pub(super) const DECLARATIONS: usize = 5_000_000;
    pub(super) const BYTES: usize = 512 * 1024 * 1024;
}
// Unit tests cross each bound, which would take gigabytes at the shipped values.
// `tests/metadata_bounds.rs` covers those.
#[cfg(test)]
mod limits {
    pub(super) const VERSIONS: usize = 100_000;
    pub(super) const DECLARATIONS: usize = 1_000_000;
    pub(super) const BYTES: usize = 64 * 1024 * 1024;
}

type CandidateIndex<'a> = BTreeMap<(PackageSource, PackageName), Vec<&'a PackageVersionMetadata>>;

// Check before sorting, indexing, cloning selected records, or expanding edges.
// Both normalize and resolve enforce this because RegistryMetadata is editable.
fn validate_metadata<'a>(
    metadata: impl IntoIterator<Item = (&'a PackageSource, &'a [PackageVersionMetadata])>,
) -> Result<usize, ResolveError> {
    let mut packages = 0usize;
    let mut relationships = 0usize;
    let mut bytes = 0usize;
    for (registry, records) in metadata {
        packages = packages.saturating_add(records.len());
        bytes = bytes.saturating_add(registry.as_str().len());
        if packages > limits::VERSIONS || bytes > limits::BYTES {
            return Err(ResolveError::MetadataLimitExceeded);
        }
        for record in records {
            relationships = relationships
                .saturating_add(record.dependencies.len())
                .saturating_add(record.peer_dependencies.len())
                .saturating_add(record.optional_peer_dependencies.len())
                .saturating_add(record.dist_tags.len());
            if relationships > limits::DECLARATIONS {
                return Err(ResolveError::MetadataLimitExceeded);
            }
            bytes = bytes
                .saturating_add(record.name.as_str().len())
                .saturating_add(record.version.prerelease().map_or(0, str::len));
            for (name, requirement) in record.dependencies.iter().chain(&record.peer_dependencies) {
                bytes = bytes
                    .saturating_add(name.as_str().len())
                    .saturating_add(requirement.retained_bytes());
            }
            for name in &record.optional_peer_dependencies {
                bytes = bytes.saturating_add(name.as_str().len());
            }
            for tag in &record.dist_tags {
                bytes = bytes.saturating_add(tag.len());
            }
            if bytes > limits::BYTES {
                return Err(ResolveError::MetadataLimitExceeded);
            }
        }
    }
    Ok(bytes)
}

fn candidate_index(metadata: &[RegistryMetadata]) -> CandidateIndex<'_> {
    let mut index = CandidateIndex::new();
    for registry in metadata {
        for package in &registry.packages {
            index
                .entry((registry.registry.clone(), package.name.clone()))
                .or_default()
                .push(package);
        }
    }
    index
}

fn select_package(
    registry: &PackageSource,
    name: &PackageName,
    requirements: &BTreeSet<Requirement>,
    candidates: &CandidateIndex<'_>,
    preferred: &ResolutionPreferences,
    preferred_root: Option<&PackageVersion>,
    origin: impl FnOnce() -> RequirementOrigin,
) -> Result<PackageVersionMetadata, ResolveError> {
    let matching = candidates
        .get(&(registry.clone(), name.clone()))
        .map(Vec::as_slice)
        .unwrap_or_default();
    let withheld_latest = preferred
        .withheld_latest
        .get(&(registry.clone(), name.clone()));
    let package = matching
        .iter()
        .copied()
        .filter(|package| {
            requirements.iter().all(|requirement| {
                requirement.matches_tagged_version(&package.version, &package.dist_tags)
            })
        })
        .max_by_key(|package| {
            (
                preferred_root == Some(&package.version),
                preferred.versions.contains(&(
                    registry.clone(),
                    name.clone(),
                    package.version.clone(),
                )),
                package.dist_tags.contains(LATEST_TAG),
                withheld_latest.is_none_or(|latest| &package.version < latest),
                &package.version,
            )
        })
        .cloned();
    package.ok_or_else(|| {
        let requirements: Vec<_> = requirements
            .iter()
            .map(|requirement| requirement.raw.clone())
            .collect();
        let available = available(matching);
        if requirements.len() > 1 {
            ResolveError::Conflict {
                origin: Box::new(origin()),
                registry: registry.to_string(),
                name: name.to_string(),
                requirements,
                available,
            }
        } else {
            ResolveError::MissingCandidate {
                origin: Box::new(origin()),
                registry: registry.to_string(),
                name: name.to_string(),
                requirement: requirements.into_iter().next().unwrap_or_default(),
                available,
            }
        }
    })
}

fn available(candidates: &[&PackageVersionMetadata]) -> Vec<String> {
    let mut versions = candidates
        .iter()
        .map(|package| &package.version)
        .collect::<Vec<_>>();
    versions.sort();
    versions.dedup();
    versions.into_iter().map(ToString::to_string).collect()
}

fn partial_upper_bound(
    base: &PackageVersion,
    precision: RequirementPrecision,
) -> Option<PackageVersion> {
    match precision {
        RequirementPrecision::Full => None,
        RequirementPrecision::Major => base
            .major()
            .checked_add(1)
            .map(|major| PackageVersion::stable(major, 0, 0)),
        RequirementPrecision::Minor => base
            .minor()
            .checked_add(1)
            .map(|minor| PackageVersion::stable(base.major(), minor, 0))
            .or_else(|| {
                base.major()
                    .checked_add(1)
                    .map(|major| PackageVersion::stable(major, 0, 0))
            }),
    }
}

fn caret_upper_bound(base: &RequirementBase) -> Option<PackageVersion> {
    if base.precision == RequirementPrecision::Major || base.version.major() > 0 {
        base.version
            .major()
            .checked_add(1)
            .map(|major| PackageVersion::stable(major, 0, 0))
    } else if base.precision == RequirementPrecision::Minor || base.version.minor() > 0 {
        base.version
            .minor()
            .checked_add(1)
            .map(|minor| PackageVersion::stable(0, minor, 0))
    } else {
        base.version
            .patch()
            .checked_add(1)
            .map(|patch| PackageVersion::stable(0, 0, patch))
    }
}

fn matches_requirement(version: &PackageVersion, requirement: &Requirement) -> bool {
    requirement.clauses.iter().any(|clause| match clause {
        RequirementClause::AnyStable => version.prerelease().is_none(),
        RequirementClause::Comparators(comparators) => {
            let prerelease_is_eligible = version.prerelease().is_none()
                || comparators.iter().any(|comparator| {
                    let base = &comparator.base.version;
                    base.prerelease().is_some()
                        && version.major() == base.major()
                        && version.minor() == base.minor()
                        && version.patch() == base.patch()
                });
            prerelease_is_eligible
                && comparators.iter().all(|comparator| {
                    let base = &comparator.base.version;
                    match comparator.op {
                        RequirementOperator::Exact => match comparator.base.precision {
                            RequirementPrecision::Full => version == base,
                            RequirementPrecision::Major => {
                                version >= base && version.major() == base.major()
                            }
                            RequirementPrecision::Minor => {
                                version >= base
                                    && version.major() == base.major()
                                    && version.minor() == base.minor()
                            }
                        },
                        RequirementOperator::Caret => caret_upper_bound(&comparator.base)
                            .map(|upper| version >= base && version < &upper)
                            .unwrap_or_else(|| {
                                if comparator.base.precision == RequirementPrecision::Major
                                    || base.major() > 0
                                {
                                    version >= base && version.major() == base.major()
                                } else if comparator.base.precision == RequirementPrecision::Minor
                                    || base.minor() > 0
                                {
                                    version >= base
                                        && version.major() == base.major()
                                        && version.minor() == base.minor()
                                } else {
                                    version == base
                                }
                            }),
                        RequirementOperator::Tilde => {
                            version >= base
                                && version.major() == base.major()
                                && (comparator.base.precision == RequirementPrecision::Major
                                    || version.minor() == base.minor())
                        }
                        RequirementOperator::Greater => {
                            if comparator.base.precision == RequirementPrecision::Full {
                                version > base
                            } else {
                                partial_upper_bound(base, comparator.base.precision)
                                    .is_some_and(|upper| version >= &upper)
                            }
                        }
                        RequirementOperator::GreaterEqual => version >= base,
                        RequirementOperator::Less => match comparator.base.precision {
                            RequirementPrecision::Full => version < base,
                            RequirementPrecision::Major => version.major() < base.major(),
                            RequirementPrecision::Minor => {
                                (version.major(), version.minor()) < (base.major(), base.minor())
                            }
                        },
                        RequirementOperator::LessEqual => match comparator.base.precision {
                            RequirementPrecision::Full => version <= base,
                            RequirementPrecision::Major => version.major() <= base.major(),
                            RequirementPrecision::Minor => {
                                (version.major(), version.minor()) <= (base.major(), base.minor())
                            }
                        },
                    }
                })
        }
    })
}

/// Compatibility entry point for metadata snapshots without dependency maps.
pub fn resolve(
    ds: &[Dependency],
    snapshots: &[RegistrySnapshot],
    options: ResolutionOptions,
) -> Result<Resolution, ResolveError> {
    let metadata = snapshots
        .iter()
        .map(|snapshot| RegistryMetadata {
            registry: snapshot.registry().clone().into(),
            packages: snapshot
                .packages()
                .values()
                .flatten()
                .map(|p| PackageVersionMetadata {
                    name: p.identity.name.clone(),
                    version: p.identity.version.clone(),
                    dist_tags: BTreeSet::new(),
                    dependencies: BTreeMap::new(),
                    peer_dependencies: BTreeMap::new(),
                    optional_peer_dependencies: BTreeSet::new(),
                })
                .collect(),
        })
        .collect::<Vec<_>>();
    resolve_graph(ds, &metadata, options)
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
