//! Application results, independent of terminal or wire rendering.
use std::{
    error::Error,
    fmt,
    path::{Path, PathBuf},
};

const MAX_DIAGNOSTIC_BYTES: usize = 4096;

mod diagnostic;
mod lifecycle;
pub(crate) use diagnostic::{
    CandidateExclusions, Declaration, DependencyCategory, DiagnosticContext, DiagnosticPackage,
    ExcludedCandidate, ExcludedPackage, ExclusionReason, RequirementDiagnostic,
};
pub(crate) use lifecycle::LifecycleReport;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ErrorKind {
    SecurityEvidenceUnavailable,
    KnownMalware,
    InvalidRequest,
    Project,
    ProjectChanged,
    Manifest,
    Lockfile,
    LockfileMissing,
    LockManifestMismatch,
    RegistryConfiguration,
    RegistryCredentialMissing,
    RegistryMetadata,
    RegistryMetadataUnavailable,
    RegistryTransport,
    Resolution,
    PeerDependency,
    Integrity,
    Archive,
    Store,
    StoreUnavailable,
    StoreBusy,
    ProjectBusy,
    Materialization,
    Transaction,
    Recovery,
    InvalidData,
}

impl ErrorKind {
    #[cfg(test)]
    pub(crate) const ALL: [Self; 24] = [
        Self::InvalidRequest,
        Self::Project,
        Self::ProjectChanged,
        Self::Manifest,
        Self::Lockfile,
        Self::LockfileMissing,
        Self::LockManifestMismatch,
        Self::RegistryConfiguration,
        Self::RegistryCredentialMissing,
        Self::RegistryMetadata,
        Self::RegistryMetadataUnavailable,
        Self::RegistryTransport,
        Self::Resolution,
        Self::PeerDependency,
        Self::Integrity,
        Self::Archive,
        Self::Store,
        Self::StoreUnavailable,
        Self::StoreBusy,
        Self::ProjectBusy,
        Self::Materialization,
        Self::Transaction,
        Self::Recovery,
        Self::InvalidData,
    ];

    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::SecurityEvidenceUnavailable => "POLICY_SECURITY_EVIDENCE_UNAVAILABLE",
            Self::KnownMalware => "POLICY_KNOWN_MALWARE",
            Self::InvalidRequest => "INVALID_REQUEST",
            Self::Project => "PROJECT_UNAVAILABLE",
            Self::ProjectChanged => "PROJECT_CHANGED",
            Self::Manifest => "MANIFEST_INVALID",
            Self::Lockfile => "LOCKFILE_INVALID",
            Self::LockfileMissing => "LOCKFILE_MISSING",
            Self::LockManifestMismatch => "LOCK_MANIFEST_MISMATCH",
            Self::RegistryConfiguration => "REGISTRY_CONFIGURATION_INVALID",
            Self::RegistryCredentialMissing => "REGISTRY_AUTH_MISSING",
            Self::RegistryMetadata => "REGISTRY_METADATA_INVALID",
            Self::RegistryMetadataUnavailable => "REGISTRY_METADATA_UNAVAILABLE",
            Self::RegistryTransport => "REGISTRY_TRANSPORT_FAILED",
            Self::Resolution => "RESOLUTION_FAILED",
            Self::PeerDependency => "PEER_DEPENDENCY_UNSATISFIED",
            Self::Integrity => "INTEGRITY_MISMATCH",
            Self::Archive => "ARCHIVE_INVALID",
            Self::Store => "STORE_FAILED",
            Self::StoreUnavailable => "STORE_CONTENT_UNAVAILABLE",
            Self::StoreBusy => "STORE_BUSY",
            Self::ProjectBusy => "PROJECT_BUSY",
            Self::Materialization => "MATERIALIZATION_FAILED",
            Self::Transaction => "TRANSACTION_FAILED",
            Self::Recovery => "RECOVERY_FAILED",
            Self::InvalidData => "INVALID_DATA",
        }
    }
}

/// URLs in untrusted metadata can carry userinfo, query, or fragment credentials. Strip
/// those values before limiting the diagnostic; classification uses typed kinds.
pub(crate) fn sanitize(message: &str) -> String {
    let mut result = String::new();
    let mut rest = message;
    while let Some(start) = rest
        .as_bytes()
        .windows(7)
        .enumerate()
        .find_map(|(index, prefix)| {
            (prefix.eq_ignore_ascii_case(b"http://")
                || prefix.eq_ignore_ascii_case(b"https:/")
                    && rest.as_bytes().get(index + 7) == Some(&b'/'))
            .then_some(index)
        })
    {
        result.push_str(&rest[..start]);
        rest = &rest[start..];
        let end = rest
            .find(|c: char| c.is_whitespace() || matches!(c, '\"' | '\'' | '<' | '>'))
            .unwrap_or(rest.len());
        let url = &rest[..end];
        // A validated lock key contains a registry origin followed by |name@version.
        // Its @ is package syntax, and source validation already excludes userinfo.
        if url.parse::<tapid_lockfile::LockfilePackageKey>().is_ok() {
            result.push_str(url);
            rest = &rest[end..];
            continue;
        }
        let prefix_len = if url.as_bytes()[..7].eq_ignore_ascii_case(b"https:/") {
            8
        } else {
            7
        };
        result.push_str(&url[..prefix_len]);
        let address = &url[prefix_len..];
        let authority_end = address.find(['/', '?', '#']).unwrap_or(address.len());
        let authority = &address[..authority_end];
        if let Some(at) = authority.rfind('@') {
            result.push_str("[redacted]@");
            result.push_str(&authority[at + 1..]);
        } else {
            result.push_str(authority);
        }
        let suffix = &address[authority_end..];
        if let Some(query) = suffix.find(['?', '#']) {
            result.push_str(&suffix[..query]);
            result.push_str(&suffix[query..query + 1]);
            result.push_str("[redacted]");
        } else {
            result.push_str(suffix);
        }
        rest = &rest[end..];
    }
    result.push_str(rest);
    result
}

fn bounded(message: String) -> String {
    let mut message = sanitize(&message);
    if message.len() > MAX_DIAGNOSTIC_BYTES {
        let mut end = MAX_DIAGNOSTIC_BYTES - 3;
        while !message.is_char_boundary(end) {
            end -= 1;
        }
        message.truncate(end);
        message.push_str("...");
    }
    message
}

pub(crate) struct OperationalError {
    pub(crate) kind: ErrorKind,
    message: String,
    source: Option<Box<dyn Error + Send + Sync>>,
    pub(crate) diagnostic: Option<Box<DiagnosticContext>>,
    next_step: Option<String>,
}

impl OperationalError {
    pub(crate) fn new(kind: ErrorKind, message: impl fmt::Display) -> Self {
        Self {
            kind,
            message: bounded(message.to_string()),
            source: None,
            diagnostic: None,
            next_step: None,
        }
    }

    pub(crate) fn from_source(kind: ErrorKind, source: impl Error + Send + Sync + 'static) -> Self {
        Self {
            kind,
            message: bounded(source.to_string()),
            diagnostic: DiagnosticContext::from_error(&source).map(Box::new),
            source: Some(Box::new(source)),
            next_step: None,
        }
    }

    pub(crate) fn with_diagnostic(mut self, diagnostic: DiagnosticContext) -> Self {
        self.diagnostic = Some(Box::new(diagnostic));
        self
    }

    pub(crate) fn at_edit(mut self, index: usize) -> Self {
        let indices = &mut self
            .diagnostic
            .get_or_insert_with(Default::default)
            .edit_indices;
        indices.push(index);
        indices.sort_unstable();
        indices.dedup();
        self
    }

    pub(crate) fn for_package(mut self, package: DiagnosticPackage) -> Self {
        self.diagnostic.get_or_insert_with(Default::default).package = Some(package);
        self
    }

    pub(crate) fn at_manifest(mut self, path: &Path) -> Self {
        let diagnostic = self.diagnostic.get_or_insert_with(Default::default);
        diagnostic
            .declaration
            .get_or_insert_with(|| Declaration::manifest(path, String::new()));
        self
    }

    pub(crate) fn at_dependency(
        mut self,
        path: &Path,
        section: &str,
        name: &str,
        requirement: &str,
    ) -> Self {
        let diagnostic = self.diagnostic.get_or_insert_with(Default::default);
        let declaration = Declaration::manifest(path, Declaration::pointer(section, name));
        diagnostic.declaration = Some(declaration.clone());
        diagnostic.requirements.push(RequirementDiagnostic {
            local_name: Some(name.to_owned()),
            requirement: requirement.to_owned(),
            package: None,
            declaration: Some(declaration),
        });
        self
    }

    /// A missing file reads better as a fact than as an operating system error.
    pub(crate) fn from_read(kind: ErrorKind, error: std::io::Error, path: &Path) -> Self {
        let name = path.file_name().unwrap_or(path.as_os_str());
        let name = Path::new(name).display();
        let missing = error.kind() == std::io::ErrorKind::NotFound;
        let mut result = Self::from_source(kind, error);
        if let (true, Some(directory)) = (missing, path.parent()) {
            let directory = if directory.as_os_str().is_empty() {
                "the current folder".into()
            } else {
                directory.to_string_lossy()
            };
            result.message = bounded(format!("there is no {name} in {directory}"));
            return result;
        }
        result.context(format!("cannot read {name}"))
    }

    /// Adds facts after the message, which states the problem itself.
    pub(crate) fn with_details(mut self, details: impl fmt::Display) -> Self {
        self.message = bounded(format!("{}; {details}", self.message));
        self
    }

    /// Says what the person can do, where the kind of error alone does not tell.
    /// People read this; the versioned JSON results do not carry it.
    pub(crate) fn with_next_step(mut self, next_step: impl fmt::Display) -> Self {
        self.next_step = Some(bounded(next_step.to_string()));
        self
    }

    pub(crate) fn next_step(&self) -> Option<&str> {
        self.next_step.as_deref()
    }

    pub(crate) fn context(mut self, context: impl fmt::Display) -> Self {
        self.message = bounded(format!("{context}: {}", self.message));
        self
    }
}

// Legacy private validation helpers still return text. Callers assign a more
// specific category at capability boundaries when the source is available.
impl From<String> for OperationalError {
    fn from(message: String) -> Self {
        Self::new(ErrorKind::InvalidData, message)
    }
}
impl From<&str> for OperationalError {
    fn from(message: &str) -> Self {
        Self::new(ErrorKind::InvalidData, message)
    }
}
impl From<tapid_resolver::ResolveError> for OperationalError {
    fn from(error: tapid_resolver::ResolveError) -> Self {
        let kind = match error {
            tapid_resolver::ResolveError::PeerDependency { .. } => ErrorKind::PeerDependency,
            _ => ErrorKind::Resolution,
        };
        let next_step = resolution_next_step(&error);
        let mut result = Self::from_source(kind, error);
        result.next_step = next_step.map(bounded);
        result
    }
}

fn resolution_next_step(error: &tapid_resolver::ResolveError) -> Option<String> {
    use tapid_resolver::ResolveError;
    let change_parent = |parent: &str, name: &str| {
        format!(
            "Use another version of {parent}, or set a version of {name} in \"overrides\" in package.json."
        )
    };
    Some(match error {
        ResolveError::MissingMetadata { .. } => {
            "Check the name. If the package is private, configure its registry in tapid.toml."
                .to_owned()
        }
        ResolveError::MissingCandidate { origin, name, .. }
        | ResolveError::Conflict { origin, name, .. }
            if origin.package.is_some() =>
        {
            change_parent(origin.package.as_ref()?.name.as_str(), name)
        }
        ResolveError::MissingCandidate {
            name, available, ..
        } => {
            let version = *tapid_resolver::newest_versions(available, 1).first()?;
            format!("Use an available version, such as {name}@^{version}.")
        }
        ResolveError::Conflict { name, .. } => {
            format!("Change these ranges so that one version of {name} matches them all.")
        }
        ResolveError::PeerDependency {
            package,
            peer,
            requirement,
            provider: Some(provider),
        } => format!(
            "Change {peer} to {requirement}, or use a version of {} that works with {peer} {}.",
            package.name, provider.version
        ),
        ResolveError::PeerDependency {
            peer,
            requirement,
            provider: None,
            ..
        } => format!("Add {peer} {requirement} to the project."),
        _ => return None,
    })
}
impl From<tapid_manifest::WorkspaceError> for OperationalError {
    fn from(error: tapid_manifest::WorkspaceError) -> Self {
        Self::from_source(ErrorKind::Project, error)
    }
}
impl From<tapid_lockfile::LockfileError> for OperationalError {
    fn from(error: tapid_lockfile::LockfileError) -> Self {
        let kind = match error {
            tapid_lockfile::LockfileError::RootManifestDigestMismatch { .. } => {
                ErrorKind::LockManifestMismatch
            }
            _ => ErrorKind::Lockfile,
        };
        Self::from_source(kind, error)
    }
}
impl From<tapid_registry_client::RegistryClientError> for OperationalError {
    fn from(error: tapid_registry_client::RegistryClientError) -> Self {
        let kind = match error {
            tapid_registry_client::RegistryClientError::Transport(_) => {
                ErrorKind::RegistryTransport
            }
            tapid_registry_client::RegistryClientError::Metadata(_) => ErrorKind::RegistryMetadata,
        };
        Self::from_source(kind, error)
    }
}
impl From<tapid_store::IngestError> for OperationalError {
    fn from(error: tapid_store::IngestError) -> Self {
        use tapid_store::IngestError;
        let kind = match &error {
            IngestError::DigestMismatch { .. } | IngestError::TreeDigestMismatch { .. } => {
                ErrorKind::Integrity
            }
            IngestError::TreeMissing(_) => ErrorKind::StoreUnavailable,
            IngestError::Archive(_) => ErrorKind::Archive,
            IngestError::Io(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                ErrorKind::StoreBusy
            }
            IngestError::Io(error) if error.kind() == std::io::ErrorKind::NotFound => {
                ErrorKind::StoreUnavailable
            }
            _ => ErrorKind::Store,
        };
        Self::from_source(kind, error)
    }
}
impl fmt::Debug for OperationalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OperationalError")
            .field("kind", &self.kind)
            .field("message", &self.message)
            .field("has_source", &self.source.is_some())
            .finish()
    }
}
impl fmt::Display for OperationalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}
impl Error for OperationalError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.source
            .as_deref()
            .map(|error| error as &(dyn Error + 'static))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ChangeState {
    Unchanged,
    RolledBack,
    Committed,
    CommittedCleanupPending,
    RecoveryRequired,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RetryAdvice {
    AfterCorrection,
    AfterContention,
    DoNotRepeat,
    RecoverFirst,
}

/// Identity is retained from the verified lock selection, never from display text.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct LifecycleIdentity {
    pub(crate) key: tapid_lockfile::LockfilePackageKey,
    pub(crate) archive_digest: String,
}
impl LifecycleIdentity {
    pub(crate) fn new(key: &str, package: &tapid_lockfile::LockedPackage) -> Self {
        Self {
            key: key.parse().expect("validated lock instance key"),
            archive_digest: package.artifact_integrity().into(),
        }
    }
}
impl fmt::Display for LifecycleIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{}", self.key.name, self.key.version)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Warning {
    CachedOrganizationRules,
    SecurityEvidenceUnavailable,
    /// OSV gave no answer for this many versions; the code says why.
    MalwareNotChecked {
        versions: u64,
        reason: &'static str,
    },
    UnapprovedDependencyScriptsAllowed,
    DependencyScriptsWithoutContainment,
    UpdateGraphChange {
        package: String,
        reason: String,
    },
    UnverifiedRegistryArtifactsAllowed,
    /// An indirect dependency runs with a peer version outside its declared range.
    PeerDependencyMismatch(Box<tapid_resolver::PeerConflict>),
    PreviousTransactionRecovered,
    /// A dependency is linked to a folder outside the project that does not exist.
    LinkedFolderMissing {
        package: String,
        folder: PathBuf,
    },
    DependencyLifecycleHookSkipped {
        package: Box<LifecycleIdentity>,
        hook: String,
    },
    DependencyLifecycleDiscoveryFailed {
        package: Box<LifecycleIdentity>,
    },
}
impl Warning {
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::CachedOrganizationRules => "ORGANIZATION_RULES_CACHED",
            Self::SecurityEvidenceUnavailable => "POLICY_SECURITY_EVIDENCE_UNAVAILABLE",
            Self::MalwareNotChecked { reason, .. } => reason,
            Self::UnapprovedDependencyScriptsAllowed => "UNAPPROVED_DEPENDENCY_SCRIPTS_ALLOWED",
            Self::DependencyScriptsWithoutContainment => "DEPENDENCY_SCRIPTS_WITHOUT_CONTAINMENT",
            Self::UpdateGraphChange { .. } => "UPDATE_GRAPH_CHANGE",
            Self::UnverifiedRegistryArtifactsAllowed => "UNVERIFIED_REGISTRY_ARTIFACTS_ALLOWED",
            Self::PeerDependencyMismatch(_) => "PEER_DEPENDENCY_MISMATCH",
            Self::PreviousTransactionRecovered => "PREVIOUS_TRANSACTION_RECOVERED",
            Self::LinkedFolderMissing { .. } => "LINKED_FOLDER_MISSING",
            Self::DependencyLifecycleHookSkipped { .. } => "DEPENDENCY_LIFECYCLE_HOOK_SKIPPED",
            Self::DependencyLifecycleDiscoveryFailed { .. } => {
                "DEPENDENCY_LIFECYCLE_DISCOVERY_FAILED"
            }
        }
    }
}
impl fmt::Display for Warning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Self::MalwareNotChecked { versions, .. } = self {
            return write!(
                f,
                "{versions} package version(s) were not checked for known malware because OSV (https://api.osv.dev) gave no usable answer; to stop instead, set when-unavailable = \"stop\" in [policy.malware] in tapid.toml"
            );
        }
        if let Self::PeerDependencyMismatch(conflict) = self {
            // The package wrote this range, and it may hold text that no parser accepted.
            let requirement = conflict
                .requirement
                .chars()
                .filter(|character| !character.is_control())
                .collect::<String>();
            return write!(
                f,
                "{}@{} expects {} {}, but gets {}; it may not work as intended",
                conflict.package.name,
                conflict.package.version,
                conflict.peer,
                requirement,
                conflict.provider.version
            );
        }
        if let Self::UpdateGraphChange { package, reason } = self {
            return write!(f, "update graph change for {package}: {reason}");
        }
        if let Self::LinkedFolderMissing { package, folder } = self {
            // package.json wrote this path.
            let folder = folder
                .to_string_lossy()
                .chars()
                .filter(|character| !character.is_control())
                .collect::<String>();
            return write!(
                f,
                "'{package}' is linked to {folder}, which does not exist; the link works once something creates that folder"
            );
        }
        if let Self::DependencyLifecycleDiscoveryFailed { package } = self {
            return write!(
                f,
                "could not discover dependency lifecycle hooks for {package}; dependency scripts were not run; generated files or native builds may be missing"
            );
        }
        if let Self::DependencyLifecycleHookSkipped { package, hook } = self {
            return write!(
                f,
                "skipped dependency lifecycle hook {hook} for {package}; dependency scripts are denied by default; generated files or native builds may be missing"
            );
        }
        f.write_str(match self {
            Self::CachedOrganizationRules => "your organization's rules could not be refreshed; a copy from the last 7 days was used",
            Self::SecurityEvidenceUnavailable => "optional security evidence is unavailable; security coverage was not established",
            Self::UnapprovedDependencyScriptsAllowed => "dependency hook approval is bypassed for this invocation; generated outputs will not enter the verified build cache",
            Self::DependencyScriptsWithoutContainment => "dependency hooks execute without containment; they can access the host and leave surviving descendants; generated outputs will not enter the verified build cache",
            Self::UnverifiedRegistryArtifactsAllowed => "npm artifacts without registry integrity are not authenticated against a registry-declared digest",
            Self::PreviousTransactionRecovered => "recovered an interrupted project transaction before this operation",
            Self::LinkedFolderMissing { .. } | Self::MalwareNotChecked { .. } | Self::PeerDependencyMismatch(_) | Self::UpdateGraphChange { .. } | Self::DependencyLifecycleHookSkipped { .. } | Self::DependencyLifecycleDiscoveryFailed { .. } => unreachable!(),
        })
    }
}

#[derive(Debug)]
pub(crate) struct OperationOutcome {
    pub(crate) project_dir: PathBuf,
    pub(crate) state: ChangeState,
    /// Project outputs actually changed, or requiring inspection after failed recovery.
    /// Shared-store effects are represented by state, not attributed to project paths.
    pub(crate) changed_files: Vec<PathBuf>,
    pub(crate) warnings: Vec<Warning>,
    pub(crate) lifecycle: Option<LifecycleReport>,
    pub(crate) omitted_warnings: usize,
    pub(crate) omitted_warning_codes: std::collections::BTreeSet<&'static str>,
}
impl OperationOutcome {
    pub(crate) fn bounded_warning(&mut self, warning: Warning) {
        if self.warnings.len() < 1024 {
            self.warnings.push(warning);
        } else {
            self.omitted_warnings += 1;
            self.omitted_warning_codes.insert(warning.code());
        }
    }

    pub(crate) fn unchanged(project: &Path) -> Self {
        Self {
            project_dir: project.to_owned(),
            state: ChangeState::Unchanged,
            changed_files: Vec::new(),
            warnings: Vec::new(),
            lifecycle: None,
            omitted_warnings: 0,
            omitted_warning_codes: Default::default(),
        }
    }
}

#[derive(Debug)]
pub(crate) struct OperationFailure {
    pub(crate) error: Box<OperationalError>,
    pub(crate) outcome: Box<OperationOutcome>,
    pub(crate) retry: RetryAdvice,
    pub(crate) recovery_error: Option<OperationalError>,
}
impl OperationFailure {
    pub(crate) fn new(
        error: OperationalError,
        outcome: OperationOutcome,
        recovery_error: Option<OperationalError>,
    ) -> Self {
        let paths = ["package.json", "tapid.lock", "node_modules"]
            .map(|name| outcome.project_dir.join(name));
        Self::with_recovery_paths(error, outcome, recovery_error, paths)
    }

    /// Recovery scopes belong to the operation owning the durable outputs.
    /// Ordinary project operations retain their existing default through new.
    pub(crate) fn with_recovery_paths(
        error: OperationalError,
        mut outcome: OperationOutcome,
        recovery_error: Option<OperationalError>,
        paths: impl IntoIterator<Item = PathBuf>,
    ) -> Self {
        if outcome.state == ChangeState::RecoveryRequired {
            for path in paths {
                if !outcome.changed_files.contains(&path) {
                    outcome.changed_files.push(path);
                }
            }
        }
        let retry = match outcome.state {
            ChangeState::Committed | ChangeState::CommittedCleanupPending => {
                RetryAdvice::DoNotRepeat
            }
            ChangeState::RecoveryRequired => RetryAdvice::RecoverFirst,
            _ if matches!(error.kind, ErrorKind::ProjectBusy | ErrorKind::StoreBusy) => {
                RetryAdvice::AfterContention
            }
            _ => RetryAdvice::AfterCorrection,
        };
        Self {
            error: Box::new(error),
            outcome: Box::new(outcome),
            retry,
            recovery_error,
        }
    }
    pub(crate) fn unchanged(project: &Path, error: OperationalError) -> Self {
        Self::new(error, OperationOutcome::unchanged(project), None)
    }
}
impl fmt::Display for OperationFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.error.fmt(f)?;
        if let Some(error) = &self.recovery_error {
            write!(f, "; recovery failed: {error}")?;
        }
        Ok(())
    }
}
impl Error for OperationFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.error.as_ref())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_peer_warning_does_not_print_control_characters_of_a_package() {
        let id = |name: &str, version: &str| {
            tapid_registry_client::RegistryPackageId::from_source(
                "https://registry.npmjs.org".parse().unwrap(),
                name.parse().unwrap(),
                version.parse().unwrap(),
            )
        };
        let warning =
            super::Warning::PeerDependencyMismatch(Box::new(tapid_resolver::PeerConflict {
                package: id("plugin", "1.0.0"),
                peer: "react".parse().unwrap(),
                requirement: "^19 || \u{1b}[2J".into(),
                provider: id("react", "18.0.0"),
            }));
        assert_eq!(
            warning.to_string(),
            "plugin@1.0.0 expects react ^19 || [2J, but gets 18.0.0; it may not work as intended"
        );
    }

    use super::*;

    #[test]
    fn a_linked_folder_path_cannot_control_the_terminal() {
        let warning = Warning::LinkedFolderMissing {
            package: "tool".parse().unwrap(),
            folder: "/tmp/\u{1b}[2J\nerror".into(),
        };
        assert!(warning.to_string().contains("linked to /tmp/[2Jerror,"));
    }

    #[test]
    fn credential_bearing_urls_are_redacted_in_display_and_debug() {
        for url in [
            "https://user:fixture-secret@registry.example/path?token=fixture-query-secret",
            "HTTPS://user:fixture-secret@registry.example/path#fixture-query-secret",
        ] {
            let error =
                OperationalError::from(tapid_lockfile::LockfileError::InvalidUrl(url.into()));
            for rendered in [error.to_string(), format!("{error:?}")] {
                assert!(!rendered.contains("fixture-secret"), "{rendered}");
                assert!(!rendered.contains("fixture-query-secret"), "{rendered}");
                assert!(rendered.contains("registry.example"));
            }
        }
    }

    #[test]
    fn canonical_package_keys_survive_sanitizing_but_credential_bearing_imitations_do_not() {
        let key = "https://registry.npmjs.org|@scope/child@1.2.0|peer=-|platform=os=;cpu=;libc=";
        assert!(key.parse::<tapid_lockfile::LockfilePackageKey>().is_ok());
        assert_eq!(
            sanitize(&format!("selected {key}")),
            format!("selected {key}")
        );
        for value in [
            "https://user:secret@registry.npmjs.org|child@1.2.0|peer=-|platform=os=;cpu=;libc=",
            "https://registry.npmjs.org/path?token=secret|child@1.2.0",
        ] {
            assert!(!sanitize(value).contains("secret"));
        }
    }

    #[test]
    fn diagnostics_are_bounded_at_utf8_character_boundaries() {
        let error = OperationalError::new(ErrorKind::RegistryMetadata, "界".repeat(4096));
        let message = error.to_string();
        assert!(message.len() <= MAX_DIAGNOSTIC_BYTES);
        assert!(message.ends_with("..."));
    }
}
