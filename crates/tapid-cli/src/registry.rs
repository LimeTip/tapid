use crate::application::outcome::{ErrorKind, OperationalError};
use serde::Deserialize;
use std::{collections::BTreeMap, env};
use tapid_core::{PackageName, RegistryOrigin};
use tapid_policy::release_age::SecurityFixes;

const NPM: &str = "https://registry.npmjs.org";
const JSR: &str = "https://jsr.io";
const MAX_CONFIG_BYTES: u64 = 64 * 1024;
pub(crate) const NO_PROVIDER: &str = "RELEASE_AGE_FAST_PATH_NO_PROVIDER";

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistryDocument {
    security: Option<tapid_policy::SecurityPolicy>,
    policy: Option<PolicyDocument>,
    #[serde(default)]
    registries: BTreeMap<String, RegistryEntry>,
    #[serde(default)]
    check: tapid_policy::check::CheckPolicy,
    #[serde(default, rename = "run")]
    _run: Option<toml::Value>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyDocument {
    #[serde(rename = "release-age")]
    release_age: Option<tapid_policy::release_age::ReleaseAgePolicy>,
    provenance: Option<tapid_policy::provenance::ProvenancePolicy>,
    malware: Option<tapid_policy::malware::MalwarePolicy>,
    organization: Option<OrganizationRequirement>,
}

/// `[policy] organization = "required"`: resolving without an organization token is an
/// error, so a job that lost its secret does not quietly run without the rules.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum OrganizationRequirement {
    Required,
}

/// Rules whose exceptions in the project's file do not count, because the organization
/// overrules them. Errors must not suggest an exception that would be ignored.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct OrganizationExceptions {
    pub(crate) release_age: bool,
    pub(crate) provenance: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistryEntry {
    url: String,
    #[serde(default, rename = "token-env")]
    token_env: Option<String>,
}

#[derive(Clone)]
pub(crate) struct RegistryRoute {
    pub(crate) origin: RegistryOrigin,
    pub(crate) token: Option<String>,
    pub(crate) policy: String,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct RegistryConfig {
    routes: BTreeMap<String, RegistryEntry>,
    /// Scopes whose registry in `.npmrc` cannot be used, with the reason. Their packages
    /// are refused, because the public registry may hold another package of that name.
    unusable_scopes: BTreeMap<String, String>,
    pub(crate) security: Option<tapid_policy::SecurityPolicy>,
    release_age: Option<tapid_policy::release_age::ReleaseAgePolicy>,
    release_age_sink: ReleaseAgeSink,
    provenance: Option<tapid_policy::provenance::ProvenancePolicy>,
    provenance_sink: ProvenanceSink,
    malware: Option<tapid_policy::malware::MalwarePolicy>,
    malware_check: crate::application::malware::MalwareCheck,
    organization_required: bool,
    check: tapid_policy::check::CheckPolicy,
    fix_index: std::sync::Arc<tapid_policy::release_age::FixIndex>,
    security_fixes: crate::application::security_fixes::SecurityFixLookup,
}

/// Shared between every config load in one invocation so the report covers all
/// resolution passes, including those that reload the project configuration.
#[derive(Clone, Debug, Default)]
pub(crate) struct ReleaseAgeSink(std::sync::Arc<std::sync::Mutex<SinkState>>);

type SinkState = (
    Option<tapid_policy::release_age::ReleaseAgePolicy>,
    tapid_policy::release_age::Tally,
    Option<String>,
);

/// Collects what the provenance rule did across every configuration load.
#[derive(Clone, Debug, Default)]
pub(crate) struct ProvenanceSink(
    std::sync::Arc<
        std::sync::Mutex<(
            Option<tapid_policy::provenance::ProvenancePolicy>,
            tapid_policy::provenance::Tally,
        )>,
    >,
);

impl ProvenanceSink {
    pub(crate) fn report(&self) -> Option<tapid_policy::provenance::ProvenanceReport> {
        let guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        guard.0.as_ref().map(|policy| policy.report(&guard.1))
    }
}

impl ReleaseAgeSink {
    pub(crate) fn report(&self) -> Option<tapid_policy::release_age::ReleaseAgeReport> {
        let guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        guard.0.as_ref().map(|policy| {
            let mut report = policy.report(&guard.1);
            // Without a provider, public advisories can still name a fix.
            if let Some(reason) = &guard.2
                && (reason != NO_PROVIDER || policy.security_fixes() == SecurityFixes::Wait)
            {
                report.fast_path_unavailable = Some(reason.clone());
            }
            report
        })
    }

    /// Records why authenticated evidence is missing for this invocation.
    pub(crate) fn set_fast_path_unavailable(&self, reason: impl Into<String>) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).2 = Some(reason.into());
    }
}

impl RegistryConfig {
    /// Applies flags and environment over the committed release-age rule. A flag
    /// cannot create a rule that the project did not commit, except by enabling
    /// it, which is a tightening.
    pub(crate) fn layer_release_age(
        &mut self,
        overlay: &tapid_policy::release_age::Overlay,
        invocation: tapid_policy::release_age::Invocation,
    ) -> Result<(), String> {
        // Leave the committed rule in place when layering fails.
        let base = self
            .release_age
            .clone()
            .unwrap_or_else(tapid_policy::release_age::ReleaseAgePolicy::built_in);
        let layered = base
            .layered(overlay, invocation)
            .map_err(|error| error.0.to_owned())?;
        self.release_age = Some(layered);
        self.sync_sink();
        Ok(())
    }

    /// Which rules take exceptions from the organization only.
    pub(crate) fn organization_exceptions(&self) -> OrganizationExceptions {
        OrganizationExceptions {
            release_age: self
                .release_age
                .as_ref()
                .is_some_and(|policy| policy.project_exceptions_ignored()),
            provenance: self
                .provenance
                .as_ref()
                .is_some_and(|policy| policy.project_exceptions_ignored()),
        }
    }

    /// Exceptions for `tapid check`. Installs never use them.
    pub(crate) fn check_policy(&self) -> &tapid_policy::check::CheckPolicy {
        &self.check
    }

    pub(crate) fn organization_required(&self) -> bool {
        self.organization_required
    }

    /// Combines the committed rules with the organization's. Call before the flag layers.
    pub(crate) fn under_organization(mut self, rules: &tapid_policy::OrganizationRules) -> Self {
        if let (Some(rule), Some(policy)) = (&rules.release_age, &self.release_age) {
            self.release_age = Some(policy.under_organization(rule));
        }
        if let (Some(rule), Some(policy)) = (&rules.provenance, &self.provenance) {
            self.provenance = Some(policy.under_organization(rule));
        }
        self.sync_sink();
        self.sync_provenance_sink();
        self
    }

    /// Applies flags over the committed provenance rule, with the same authority
    /// as the release-age flags: unattended runs may only tighten.
    pub(crate) fn layer_provenance(
        &mut self,
        overlay: &tapid_policy::provenance::Overlay,
        invocation: tapid_policy::release_age::Invocation,
    ) -> Result<(), String> {
        let base = self
            .provenance
            .clone()
            .unwrap_or_else(tapid_policy::provenance::ProvenancePolicy::built_in);
        let layered = base
            .layered(overlay, invocation)
            .map_err(|error| error.0.to_owned())?;
        self.provenance = Some(layered);
        self.sync_provenance_sink();
        Ok(())
    }

    pub(crate) fn with_provenance_sink(mut self, sink: &ProvenanceSink) -> Self {
        self.provenance_sink = sink.clone();
        self.sync_provenance_sink();
        self
    }

    fn sync_provenance_sink(&self) {
        self.provenance_sink
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .0 = self.provenance().cloned();
    }

    /// The rule that applies, or `None` when the project turned it off.
    pub(crate) fn provenance(&self) -> Option<&tapid_policy::provenance::ProvenancePolicy> {
        self.provenance.as_ref().filter(|policy| policy.runs())
    }

    #[cfg(test)]
    pub(crate) fn provenance_report(&self) -> Option<tapid_policy::provenance::ProvenanceReport> {
        self.provenance_sink.report()
    }

    pub(crate) fn record_locked_provenance(&self) {
        self.provenance_sink
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .1
            .record_locked();
    }

    pub(crate) fn record_provenance(
        &self,
        candidate: &tapid_policy::provenance::Candidate<'_>,
        verdict: &tapid_policy::provenance::Verdict,
    ) {
        self.provenance_sink
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .1
            .record(candidate, verdict);
    }

    pub(crate) fn record_source(
        &self,
        candidate: &tapid_policy::provenance::Candidate<'_>,
        check: tapid_policy::provenance::SourceCheck<'_>,
        verdict: &tapid_policy::provenance::Verdict,
    ) {
        self.provenance_sink
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .1
            .record_source(candidate, check, verdict);
    }

    pub(crate) fn with_malware_check(
        mut self,
        check: &crate::application::malware::MalwareCheck,
    ) -> Self {
        self.malware_check = check.clone();
        self.malware_check.set_policy(self.malware.clone());
        self
    }

    pub(crate) fn malware_check(&self) -> &crate::application::malware::MalwareCheck {
        &self.malware_check
    }

    /// The rule that applies, or `None` when the project turned it off.
    pub(crate) fn malware(&self) -> Option<&tapid_policy::malware::MalwarePolicy> {
        self.malware.as_ref().filter(|policy| policy.runs())
    }

    /// Whether a package on the public npm registry may be a private one: only
    /// scoped packages can be private there, and reading one needs a credential.
    pub(crate) fn may_be_private(&self, name: &str) -> bool {
        name.starts_with('@')
            && name.parse().map_or(true, |name| {
                self.selected_entry(&name)
                    .0
                    .is_some_and(|entry| entry.token_env.is_some())
            })
    }

    pub(crate) fn with_release_age_sink(mut self, sink: &ReleaseAgeSink) -> Self {
        self.release_age_sink = sink.clone();
        self.sync_sink();
        self
    }

    fn sync_sink(&self) {
        self.release_age_sink
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .0 = self.release_age().cloned();
    }

    /// The rule that applies, or `None` when the project turned it off. A project
    /// that commits no rule gets the built-in default.
    pub(crate) fn release_age(&self) -> Option<&tapid_policy::release_age::ReleaseAgePolicy> {
        self.release_age.as_ref().filter(|policy| policy.runs())
    }

    pub(crate) fn release_age_report(&self) -> Option<tapid_policy::release_age::ReleaseAgeReport> {
        self.release_age_sink.report()
    }

    pub(crate) fn record_locked_release_age(&self) {
        self.release_age_sink
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .1
            .record_locked();
    }

    pub(crate) fn with_security_fixes(
        mut self,
        lookup: &crate::application::security_fixes::SecurityFixLookup,
    ) -> Self {
        self.security_fixes = lookup.clone();
        self
    }

    /// Whether public advisories may be asked about `name`. Nothing is asked about a package
    /// that the public npm registry does not serve or that may be private.
    pub(crate) fn asks_for_security_fixes(&self, registry: &str, name: &str) -> bool {
        registry == NPM
            && self
                .release_age()
                .is_some_and(|policy| policy.security_fixes() == SecurityFixes::Release)
            && !self.may_be_private(name)
    }

    /// What public advisories say about each query, or nothing when they cannot be read.
    pub(crate) fn reviewed_fixes(
        &self,
        queries: &[tapid_advisories::FixQuery],
    ) -> Vec<Vec<tapid_policy::release_age::ReviewedFix>> {
        self.security_fixes.claims(queries).unwrap_or_else(|code| {
            self.release_age_sink
                .0
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .1
                .record_fixes_unavailable(code);
            Vec::new()
        })
    }

    /// Records that advisories ended the cooldown of a version that was held back.
    pub(crate) fn record_released_fix(
        &self,
        candidate: &tapid_policy::release_age::Candidate<'_>,
        verdict: &tapid_policy::release_age::Verdict,
    ) {
        self.release_age_sink
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .1
            .revise_rejected(candidate, verdict);
    }

    /// Supplies fixed versions from authenticated advisory evidence.
    pub(crate) fn with_fix_index(mut self, index: tapid_policy::release_age::FixIndex) -> Self {
        self.fix_index = std::sync::Arc::new(index);
        self
    }

    pub(crate) fn fixed_versions(&self, registry: &str, name: &str) -> Vec<String> {
        self.fix_index
            .versions(registry, name)
            .into_iter()
            .map(str::to_owned)
            .collect()
    }

    pub(crate) fn record_release_age(
        &self,
        candidate: &tapid_policy::release_age::Candidate<'_>,
        verdict: &tapid_policy::release_age::Verdict,
    ) {
        self.release_age_sink
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .1
            .record(candidate, verdict);
    }

    pub(crate) fn load(project: &std::path::Path) -> Result<Self, String> {
        let path = project.join("tapid.toml");
        let input =
            match crate::filesystem::read::read_bounded_file(&path, MAX_CONFIG_BYTES as usize) {
                Ok(bytes) => bytes,
                Err(crate::filesystem::read::ReadError::Io(error))
                    if error.kind() == std::io::ErrorKind::NotFound =>
                {
                    return Self::parse("").and_then(|config| config.with_npmrc(project));
                }
                Err(crate::filesystem::read::ReadError::CapacityExceeded) => {
                    return Err(
                        "registry configuration must be a regular file no larger than 64 KiB"
                            .into(),
                    );
                }
                Err(crate::filesystem::read::ReadError::Io(error)) => {
                    return Err(format!("cannot read registry configuration: {error}"));
                }
            };
        Self::parse_toml_bytes(&input).and_then(|config| config.with_npmrc(project))
    }

    /// Adds the scopes that only `.npmrc` routes. `tapid.toml` wins: once it routes a
    /// scope, or every package through `default`, `.npmrc` does not change that.
    fn with_npmrc(mut self, project: &std::path::Path) -> Result<Self, String> {
        if self.routes.contains_key("default") {
            return Ok(self);
        }
        for (scope, registry) in crate::npmrc::scope_registries(project)? {
            if !valid_scope(&scope) || self.routes.contains_key(&scope) {
                continue;
            }
            match registry {
                Ok(registry) => {
                    let entry = RegistryEntry {
                        url: registry.to_string(),
                        token_env: None,
                    };
                    self.routes.insert(scope, entry);
                }
                Err(reason) => {
                    self.unusable_scopes.insert(scope, reason);
                }
            }
        }
        Ok(self)
    }

    pub(crate) fn parse_toml_bytes(input: &[u8]) -> Result<Self, String> {
        let input = std::str::from_utf8(input)
            .map_err(|_| "registry configuration is not valid UTF-8".to_owned())?;
        Self::parse(input)
    }

    fn parse(input: &str) -> Result<Self, String> {
        let document: RegistryDocument =
            toml::from_str(input).map_err(|_| "invalid registry configuration".to_owned())?;
        if let Some(policy) = &document.security {
            policy.validate().map_err(str::to_owned)?;
        }
        let mut routes = BTreeMap::new();
        for (scope, entry) in document.registries {
            if scope != "default" && !valid_scope(&scope) {
                return Err(format!("invalid registry scope {scope:?}"));
            }
            let origin: RegistryOrigin = entry.url.parse().map_err(|_| {
                format!("registry URL for {scope:?} must be a canonical HTTPS address")
            })?;
            // Registries that document their address with a final slash may keep it.
            let written = match origin.path() {
                Some(_) => entry.url.strip_suffix('/').unwrap_or(&entry.url),
                None => &entry.url,
            };
            if origin.as_str() != written {
                return Err(format!("registry URL for {scope:?} must be canonical"));
            }
            if entry
                .token_env
                .as_deref()
                .is_some_and(|name| !valid_env_name(name))
            {
                return Err(format!(
                    "invalid credential environment variable name for {scope:?}"
                ));
            }
            let url = origin.to_string();
            routes.insert(scope, RegistryEntry { url, ..entry });
        }
        let policies = document.policy.unwrap_or_default();
        let release_age = policies
            .release_age
            .unwrap_or_else(tapid_policy::release_age::ReleaseAgePolicy::built_in);
        release_age.validate().map_err(str::to_owned)?;
        let provenance = policies
            .provenance
            .unwrap_or_else(tapid_policy::provenance::ProvenancePolicy::built_in);
        provenance.validate().map_err(str::to_owned)?;
        let malware = policies
            .malware
            .unwrap_or_else(tapid_policy::malware::MalwarePolicy::built_in);
        malware.validate().map_err(str::to_owned)?;
        document.check.validate().map_err(str::to_owned)?;
        let config = Self {
            routes,
            security: document.security,
            release_age: Some(release_age),
            provenance: Some(provenance),
            malware: Some(malware),
            organization_required: policies.organization.is_some(),
            check: document.check,
            ..Self::default()
        };
        config.sync_sink();
        config.sync_provenance_sink();
        config.malware_check.set_policy(config.malware.clone());
        Ok(config)
    }

    fn selected_entry<'a>(&'a self, name: &PackageName) -> (Option<&'a RegistryEntry>, &'a str) {
        if let Some((scope, _)) = name.as_str().split_once('/')
            && let Some((policy, entry)) = self.routes.get_key_value(scope)
        {
            return (Some(entry), policy);
        }
        match self.routes.get("default") {
            Some(entry) => (Some(entry), "default"),
            None => (None, "public-fallback"),
        }
    }

    pub(crate) fn origin_for(&self, package: &str) -> Result<RegistryOrigin, String> {
        let name: PackageName = package
            .parse()
            .map_err(|_| "invalid package name".to_owned())?;
        self.origin_for_name(&name)
    }

    fn refuse_unusable_scope(&self, name: &PackageName) -> Result<(), String> {
        let scope = name.as_str().split_once('/').map(|(scope, _)| scope);
        match scope.and_then(|scope| self.unusable_scopes.get(scope)) {
            Some(reason) => Err(reason.clone()),
            None => Ok(()),
        }
    }

    pub(crate) fn origin_for_name(&self, name: &PackageName) -> Result<RegistryOrigin, String> {
        self.refuse_unusable_scope(name)?;
        self.selected_entry(name)
            .0
            .map(|entry| entry.url.as_str())
            .unwrap_or(NPM)
            .parse()
            .map_err(|_| "invalid registry origin".to_owned())
    }

    /// An npm lockfile records tarball addresses, which show only the host of a registry
    /// that has a path. Record the configured registry where that host is the same.
    pub(crate) fn record_registry_paths(
        &self,
        lock: &mut tapid_lockfile::ImportedNpmLockfile,
    ) -> Result<(), OperationalError> {
        let graph = lock
            .graph()
            .map_err(|e| OperationalError::from_source(ErrorKind::Lockfile, e))?;
        let mut registries = BTreeMap::new();
        for (path, package) in &graph.packages {
            let configured = self
                .origin_for_name(&package.name)
                .map_err(|e| OperationalError::new(ErrorKind::RegistryConfiguration, e))?;
            if configured.path().is_some() && configured.host_origin() == package.registry.as_str()
            {
                registries.insert(path.clone(), configured);
            }
        }
        lock.record_registries(registries)
            .map_err(|e| OperationalError::from_source(ErrorKind::Lockfile, e))
    }

    pub(crate) fn registry_for_dependency(
        &self,
        parent: &tapid_core::PackageSource,
        dependency: &PackageName,
    ) -> Result<tapid_core::PackageSource, String> {
        if parent.to_string() == JSR {
            Ok(parent.clone())
        } else {
            self.origin_for_name(dependency).map(Into::into)
        }
    }

    pub(crate) fn identity_for_spec(
        &self,
        spec: &str,
    ) -> Result<(RegistryOrigin, PackageName), String> {
        if let Some(raw) = spec.strip_prefix("jsr:") {
            let package = raw
                .parse()
                .map_err(|error: tapid_core::DomainError| error.to_string())?;
            let origin = JSR
                .parse()
                .map_err(|error: tapid_core::DomainError| error.to_string())?;
            return Ok((origin, package));
        }
        let raw = spec.strip_prefix("npm:").unwrap_or(spec);
        let package: PackageName = raw
            .parse()
            .map_err(|error: tapid_core::DomainError| error.to_string())?;
        let origin = self.origin_for(package.as_str())?;
        Ok((origin, package))
    }

    pub(crate) fn route(&self, package: &str) -> Result<RegistryRoute, OperationalError> {
        self.route_with_env(package, |name| env::var(name).ok())
    }

    pub(crate) fn route_with_env(
        &self,
        package: &str,
        mut read_env: impl FnMut(&str) -> Option<String>,
    ) -> Result<RegistryRoute, OperationalError> {
        let name: PackageName = package.parse().map_err(|_| {
            OperationalError::new(ErrorKind::RegistryConfiguration, "invalid package name")
        })?;
        self.refuse_unusable_scope(&name)
            .map_err(|reason| OperationalError::new(ErrorKind::RegistryConfiguration, reason))?;
        let (entry, policy) = self.selected_entry(&name);
        let origin = entry
            .map(|entry| entry.url.as_str())
            .unwrap_or(NPM)
            .parse()
            .map_err(|_| {
                OperationalError::new(ErrorKind::RegistryConfiguration, "invalid registry origin")
            })?;
        let token = if let Some(variable) = entry.and_then(|entry| entry.token_env.as_deref()) {
            let value = read_env(variable)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| {
                    OperationalError::new(ErrorKind::RegistryCredentialMissing, format!("required registry credential environment variable {variable} is missing or empty"))
                })?;
            Some(value)
        } else {
            None
        };
        Ok(RegistryRoute {
            origin,
            token,
            policy: policy.to_owned(),
        })
    }

    /// Credential-free configuration for local project inspection. Never reads the environment.
    /// Origins and token variable names describe configuration only; no credential
    /// values, network reachability, or authentication success are established.
    pub(crate) fn inspection(&self) -> serde_json::Value {
        let routes = self.routes.iter().map(|(scope, entry)| serde_json::json!({
            "scope": scope, "origin": entry.url, "credential_environment_name": entry.token_env
        })).collect::<Vec<_>>();
        serde_json::json!({
            "origins": self.configured_origins(),
            "routes": routes,
            "default_origin": self.routes.get("default").map_or(NPM, |entry| entry.url.as_str()),
            "jsr_origin": JSR,
            "credential_environment_names": self.credential_environment_names(),
            "credentials": "not_read"
        })
    }

    /// The committed rules that decide which versions may be selected, so a preview
    /// notices when they change. Exception reasons stay out of the text it prints.
    pub(crate) fn selection_policy_digest(&self) -> String {
        let rules = serde_json::to_vec(&(
            &self.release_age,
            &self.provenance,
            &self.malware,
            self.organization_required,
        ))
        .expect("policy serialization");
        crate::filesystem::atomic::digest_bytes(&rules)
    }

    /// Return the hosts of the configured registries in route order, retaining repeated
    /// origins. They bound requests, so a registry's path is not part of them.
    pub(crate) fn configured_origins(&self) -> Vec<String> {
        self.routes
            .values()
            .filter_map(|entry| entry.url.parse::<RegistryOrigin>().ok())
            .map(|registry| registry.host_origin().to_owned())
            .collect()
    }

    #[cfg(test)]
    fn credentials_for_with_env(
        &self,
        packages: &[String],
        mut read_env: impl FnMut(&str) -> Option<String>,
    ) -> Result<Vec<(String, String)>, String> {
        let mut credentials = BTreeMap::new();
        for package in packages {
            let route = self
                .route_with_env(package, &mut read_env)
                .map_err(|error| error.to_string())?;
            if let Some(token) = route.token {
                insert_credential(&mut credentials, route.origin.to_string(), token)?;
            }
        }
        Ok(credentials.into_iter().collect())
    }

    /// Return configured token variable names without reading their values.
    pub(crate) fn credential_environment_names(&self) -> Vec<String> {
        self.routes
            .values()
            .filter_map(|entry| entry.token_env.clone())
            .collect()
    }

    pub(crate) fn allowlist_contains_registry_credentials(
        &self,
        names: &[String],
        case_insensitive: bool,
    ) -> bool {
        self.routes.values().any(|entry| {
            entry.token_env.as_ref().is_some_and(|credential_name| {
                names.iter().any(|name| {
                    if case_insensitive {
                        name.eq_ignore_ascii_case(credential_name)
                    } else {
                        name == credential_name
                    }
                })
            })
        })
    }

    #[cfg(test)]
    pub(crate) fn from_toml(input: &str) -> Result<Self, String> {
        Self::parse(input)
    }
}

#[cfg(test)]
fn insert_credential(
    credentials: &mut BTreeMap<String, String>,
    origin: String,
    token: String,
) -> Result<(), String> {
    if credentials
        .get(&origin)
        .is_some_and(|existing| existing != &token)
    {
        return Err("conflicting credentials configured for registry origin".into());
    }
    credentials.insert(origin, token);
    Ok(())
}

fn valid_scope(value: &str) -> bool {
    let Some(scope) = value.strip_prefix('@') else {
        return false;
    };
    !scope.is_empty()
        && scope
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._".contains(&byte))
}

fn valid_env_name(value: &str) -> bool {
    let mut bytes = value.bytes();
    bytes
        .next()
        .is_some_and(|first| first == b'_' || first.is_ascii_alphabetic())
        && bytes.all(|byte| byte == b'_' || byte.is_ascii_alphanumeric())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };

    static NEXT_TEST_PROJECT: AtomicU64 = AtomicU64::new(0);

    struct TestProject(PathBuf);

    impl TestProject {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "tapid-registry-config-{}-{}",
                std::process::id(),
                NEXT_TEST_PROJECT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TestProject {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn run_and_registry_policies_parse_from_the_same_configuration_snapshot() {
        let input = br#"[registries.'@acme']
url='https://packages.example'
token-env='ACME_TOKEN'
[run.scripts.dev]
environment=['ACME_TOKEN']
"#;
        let run = tapid_runner::RunConfig::parse_toml_bytes(input).unwrap();
        let registry = RegistryConfig::parse_toml_bytes(input).unwrap();
        assert!(registry.allowlist_contains_registry_credentials(
            run.exact_profile("dev").unwrap().environment(),
            false,
        ));
        let route = registry
            .route_with_env("@acme/widget", |name| {
                assert_eq!(name, "ACME_TOKEN");
                Some("fixture-value".to_owned())
            })
            .unwrap();
        assert_eq!(route.origin.to_string(), "https://packages.example");
        assert_eq!(route.token.as_deref(), Some("fixture-value"));
    }

    #[test]
    fn load_accepts_a_configuration_exactly_at_the_byte_limit() {
        let project = TestProject::new();
        fs::write(
            project.0.join("tapid.toml"),
            vec![b'#'; MAX_CONFIG_BYTES as usize],
        )
        .unwrap();

        let config = RegistryConfig::load(&project.0).unwrap();

        assert_eq!(config.origin_for("left-pad").unwrap().to_string(), NPM);
    }

    #[test]
    fn load_rejects_configuration_over_the_byte_limit() {
        let project = TestProject::new();
        fs::write(
            project.0.join("tapid.toml"),
            vec![b'#'; MAX_CONFIG_BYTES as usize + 1],
        )
        .unwrap();

        let error = RegistryConfig::load(&project.0).unwrap_err();

        assert!(error.contains("64 KiB"));
    }

    #[test]
    fn missing_configuration_uses_public_registry_defaults() {
        let project = TestProject::new();

        let config = RegistryConfig::load(&project.0).unwrap();

        assert_eq!(config.origin_for("left-pad").unwrap().to_string(), NPM);
    }

    #[test]
    fn scoped_registry_overrides_default_and_unmapped_packages_keep_public_npm() {
        let config = RegistryConfig::from_toml(
            "[registries.default]\nurl='https://mirror.example'\n[registries.'@acme']\nurl='https://packages.example'\n",
        ).unwrap();
        assert_eq!(
            config.route("@acme/widget").unwrap().origin.to_string(),
            "https://packages.example"
        );
        assert_eq!(
            config.route("left-pad").unwrap().origin.to_string(),
            "https://mirror.example"
        );
        assert_eq!(
            RegistryConfig::default()
                .route("left-pad")
                .unwrap()
                .origin
                .to_string(),
            NPM
        );
    }

    #[test]
    fn credential_source_reports_missing_and_empty_values_without_disclosing_them() {
        let config = RegistryConfig::from_toml(
            "[registries.'@acme']\nurl='https://packages.example'\ntoken-env='TAPID_ACME_TOKEN'\n",
        )
        .unwrap();
        let missing = config
            .route_with_env("@acme/widget", |_| None)
            .err()
            .unwrap();
        assert_eq!(missing.kind, ErrorKind::RegistryCredentialMissing);
        assert!(missing.to_string().contains("TAPID_ACME_TOKEN"));
        assert!(!missing.to_string().contains("secret"));
        let empty = config
            .route_with_env("@acme/widget", |_| Some(String::new()))
            .err()
            .unwrap();
        assert_eq!(empty.kind, ErrorKind::RegistryCredentialMissing);
        assert!(empty.to_string().contains("empty"));
    }

    #[test]
    fn credential_value_is_returned_only_for_its_selected_scope() {
        let config = RegistryConfig::from_toml(
            "[registries.'@acme']\nurl='https://packages.example'\ntoken-env='TAPID_ACME_TOKEN'\n",
        )
        .unwrap();
        let private = config
            .route_with_env("@acme/widget", |_| Some("secret-value".to_owned()))
            .unwrap();
        assert_eq!(private.token.as_deref(), Some("secret-value"));
        let public = config
            .route_with_env("public-package", |_| {
                panic!("no credential should be requested")
            })
            .unwrap();
        assert!(public.token.is_none());
    }

    #[test]
    fn scoped_credentials_do_not_inherit_the_default_entry() {
        let config = RegistryConfig::from_toml(
            "[registries.default]\nurl='https://mirror.example'\ntoken-env='DEFAULT_TOKEN'\n[registries.'@acme']\nurl='https://packages.example'\n",
        )
        .unwrap();
        let private = config
            .route_with_env("@acme/widget", |_| panic!("scope has no credential source"))
            .unwrap();
        assert_eq!(private.origin.to_string(), "https://packages.example");
        assert!(private.token.is_none());
        let public = config
            .route_with_env("public-package", |name| {
                assert_eq!(name, "DEFAULT_TOKEN");
                Some("default-token".into())
            })
            .unwrap();
        assert_eq!(public.token.as_deref(), Some("default-token"));
    }

    #[test]
    fn run_configuration_is_accepted_but_unknown_top_level_tables_are_rejected() {
        assert!(RegistryConfig::from_toml("[run.defaults]\nnetwork=false\n").is_ok());
        assert!(
            RegistryConfig::from_toml("[registry.default]\nurl='https://mirror.example'\n")
                .is_err()
        );
    }

    #[test]
    fn conflicting_tokens_for_one_origin_fail_without_disclosure() {
        let config = RegistryConfig::from_toml(
            "[registries.'@acme']\nurl='https://shared.example'\ntoken-env='TOKEN_A'\n[registries.'@contoso']\nurl='https://shared.example'\ntoken-env='TOKEN_B'\n",
        )
        .unwrap();
        let error = config
            .credentials_for_with_env(&["@acme/a".into(), "@contoso/b".into()], |name| {
                Some(match name {
                    "TOKEN_A" => "private-value-a".to_owned(),
                    "TOKEN_B" => "private-value-b".to_owned(),
                    _ => unreachable!(),
                })
            })
            .err()
            .unwrap();
        assert!(error.contains("conflicting"));
        assert!(!error.contains("private-value"));
    }

    #[test]
    fn credentials_for_reads_only_the_selected_package_routes() {
        let config = RegistryConfig::from_toml(
            "[registries.'@direct']\nurl='https://direct.example'\ntoken-env='DIRECT_TOKEN'\n[registries.'@unrelated']\nurl='https://unrelated.example'\ntoken-env='UNRELATED_TOKEN'\n",
        )
        .unwrap();
        let credentials = config
            .credentials_for_with_env(&["@direct/root".into()], |name| match name {
                "DIRECT_TOKEN" => Some("direct-value".to_owned()),
                "UNRELATED_TOKEN" => panic!("unselected route credential must not be read"),
                _ => unreachable!(),
            })
            .unwrap();
        assert_eq!(
            credentials,
            vec![("https://direct.example".into(), "direct-value".into())]
        );
    }

    #[test]
    fn registry_credentials_cannot_be_allowlisted_for_child_processes() {
        let config = RegistryConfig::from_toml(
            "[registries.'@acme']\nurl='https://packages.example'\ntoken-env='TAPID_ACME_TOKEN'\n",
        )
        .unwrap();
        assert!(
            config.allowlist_contains_registry_credentials(&["TAPID_ACME_TOKEN".into()], false,)
        );
        assert!(
            config.allowlist_contains_registry_credentials(&["tapid_acme_token".into()], true,)
        );
        assert!(!config.allowlist_contains_registry_credentials(&["OTHER_VALUE".into()], false,));
    }

    #[test]
    fn rejects_noncanonical_origins_unknown_fields_and_bad_scope() {
        for input in [
            "[registries.default]\nurl='https://MIRROR.example'\n",
            "[registries.default]\nurl='https://mirror.example/a/../b'\n",
            "[registries.default]\nurl='https://mirror.example/path//'\n",
            "[registries.default]\nurl='https://mirror.example/path?group=1'\n",
            "[registries.default]\nurl='https://mirror.example/'\n",
            "[registries.'acme']\nurl='https://mirror.example'\n",
            "[registries.default]\nurl='https://mirror.example'\ntoken='secret'\n",
        ] {
            assert!(RegistryConfig::from_toml(input).is_err(), "{input}");
        }
    }

    #[test]
    fn a_registry_path_selects_the_registry_but_credentials_stay_bound_to_its_host() {
        for slash in ["", "/"] {
            let config = RegistryConfig::from_toml(&format!(
                "[registries.'@a']\nurl='https://gitlab.example/api/v4/projects/1/packages/npm{slash}'\ntoken-env='TOKEN'\n"
            ))
            .unwrap();
            let route = config
                .route_with_env("@a/x", |_| Some("secret".to_owned()))
                .unwrap();
            assert_eq!(
                route.origin.as_str(),
                "https://gitlab.example/api/v4/projects/1/packages/npm"
            );
            assert_eq!(config.configured_origins(), ["https://gitlab.example"]);
        }
    }

    #[test]
    fn npmrc_routes_only_scopes_that_tapid_toml_leaves_to_the_public_registry() {
        let project = TestProject::new();
        fs::write(
            project.0.join(".npmrc"),
            "registry=https://ignored.example\n@a:registry=https://gitlab.example/npm/\n@b:registry=https://b.example\n@bad:registry=http://plain.example\n@../x:registry=https://x.example\n",
        )
        .unwrap();
        let origin = |config: &RegistryConfig, name: &str| {
            config.origin_for(name).map(|origin| origin.to_string())
        };
        let config = RegistryConfig::load(&project.0).unwrap();
        assert_eq!(
            origin(&config, "@a/x").unwrap(),
            "https://gitlab.example/npm"
        );
        assert_eq!(origin(&config, "x").unwrap(), NPM);
        assert_eq!(origin(&config, "@c/x").unwrap(), NPM);
        assert!(origin(&config, "@bad/x").unwrap_err().contains(".npmrc"));
        assert!(config.route("@bad/x").is_err());

        fs::write(
            project.0.join("tapid.toml"),
            "[registries.'@b']\nurl='https://chosen.example'\n[registries.'@bad']\nurl='https://good.example'\n",
        )
        .unwrap();
        let config = RegistryConfig::load(&project.0).unwrap();
        assert_eq!(
            origin(&config, "@a/x").unwrap(),
            "https://gitlab.example/npm"
        );
        assert_eq!(origin(&config, "@b/x").unwrap(), "https://chosen.example");
        assert_eq!(origin(&config, "@bad/x").unwrap(), "https://good.example");

        fs::write(
            project.0.join("tapid.toml"),
            "[registries.default]\nurl='https://mirror.example'\n",
        )
        .unwrap();
        let config = RegistryConfig::load(&project.0).unwrap();
        for name in ["@a/x", "@b/x", "@bad/x", "x"] {
            assert_eq!(origin(&config, name).unwrap(), "https://mirror.example");
        }
    }

    #[test]
    fn an_npm_lockfile_entry_takes_the_path_of_its_configured_registry() {
        const DIGEST: &str =
            "sha256-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let integrity = format!("sha512-{}==", "A".repeat(86));
        let manifest = serde_json::json!({"name":"root","version":"1.0.0",
            "dependencies":{"@a/tool":"1.0.0","@b/tool":"1.0.0"}});
        let lock = serde_json::json!({"lockfileVersion":3,"packages":{
            "": manifest,
            "node_modules/@a/tool":{"version":"1.0.0","integrity":integrity,
                "resolved":"https://gitlab.example/api/v4/projects/1/packages/npm/@a/tool/-/@a/tool-1.0.0.tgz"},
            "node_modules/@b/tool":{"version":"1.0.0","integrity":integrity,
                "resolved":"https://other.example/@b/tool/-/tool-1.0.0.tgz"}
        }});
        let mut lock = tapid_lockfile::ImportedNpmLockfile::import(
            &lock.to_string(),
            &manifest.to_string(),
            DIGEST,
        )
        .unwrap();
        let config = RegistryConfig::from_toml(
            "[registries.'@a']\nurl='https://gitlab.example/api/v4/packages/npm'\n[registries.'@b']\nurl='https://gitlab.example/npm'\n",
        )
        .unwrap();

        config.record_registry_paths(&mut lock).unwrap();
        // The saved lock names the registry itself, whatever is configured later.
        let saved = lock.to_json().unwrap();
        let graph = tapid_lockfile::ImportedNpmLockfile::from_json(&saved)
            .unwrap()
            .graph()
            .unwrap();

        assert_eq!(
            graph.packages["node_modules/@a/tool"].registry.as_str(),
            "https://gitlab.example/api/v4/packages/npm"
        );
        // A tarball on another host does not become part of the configured registry.
        assert_eq!(
            graph.packages["node_modules/@b/tool"].registry.as_str(),
            "https://other.example"
        );
        let moved = saved.replace(
            "https://gitlab.example/api/v4/packages/npm",
            "https://attacker.example/npm",
        );
        assert!(tapid_lockfile::ImportedNpmLockfile::from_json(&moved).is_err());
    }

    #[test]
    fn an_unreadable_npmrc_stops_instead_of_using_the_public_registry() {
        let project = tapid_test_support::TempProject::new("npmrc-unreadable").unwrap();
        std::fs::create_dir(project.path().join(".npmrc")).unwrap();
        let error = RegistryConfig::load(project.path()).unwrap_err();
        assert!(error.contains(".npmrc"), "{error}");
        // `default` routes every package, so `.npmrc` does not matter then.
        project
            .write(
                "tapid.toml",
                b"[registries.default]\nurl='https://mirror.example'\n",
            )
            .unwrap();
        RegistryConfig::load(project.path()).unwrap();
    }

    #[test]
    fn the_run_configuration_accepts_every_table_of_tapid_toml() {
        let config = b"[run.scripts.build]\nnetwork=false\n[registries.default]\nurl='https://mirror.example'\n[policy.malware]\nmode='enforce'\n[[check.exceptions]]\npackage='esbuild'\nversion='0.27.2'\nfinding='INSTALL_SCRIPT'\nreason='Reviewed'\nexpires='2999-01-01T00:00:00Z'\n";
        RegistryConfig::parse_toml_bytes(config).unwrap();
        tapid_runner::RunConfig::parse_toml_bytes(config).unwrap();
    }
}
