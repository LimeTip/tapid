//! What the install rules say about versions another package manager already locked.
//!
//! This reuses the evaluation an install applies to fresh candidates, with the rules
//! Tapid applies by default. It selects nothing and writes nothing. Requests carry no
//! credentials: package names go to the public npm registry, and names and versions of
//! packages with a version inside the cooldown go to OSV.
use super::prefetch::Prefetcher;
use super::{
    BTreeMap, BTreeSet, NPM, OperationalError, PackageName, PackageRecord, PackageSource,
    ProvenanceHold, RegistryArtifact, RegistryOrigin, ReleaseAgeHold, apply_provenance,
    apply_release_age, fetch_artifacts, quiet_before, registry_record,
};
use super::{security_fixes::SecurityFixReview, source_review::Records};
use crate::{application::outcome::ErrorKind, registry::RegistryConfig};
use std::sync::Arc;
use tapid_policy::{
    provenance::REASON_DOWNGRADE,
    release_age::{REASON_COOLDOWN, REASON_TIMES_UNAVAILABLE},
};
use tapid_registry_client::HttpsTransport;

/// Package documents held at once.
const MAX_OUTSTANDING: usize = 32;

/// The rules' answer for one exact version.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct PublicNpmRules {
    /// Codes of the rules that would hold the version back from a new install.
    pub(crate) blocked: Vec<&'static str>,
    /// The registry gave no publication time, so a rule could not decide.
    pub(crate) time_unknown: bool,
    /// The cooldown holds the version back, and OSV could not say whether it is a
    /// security fix that need not wait.
    pub(crate) fix_unknown: bool,
}

/// Evaluate exact public npm `(name, version)` pairs. A version npm does not list is
/// absent from the result. Any failed registry lookup fails the whole evaluation.
pub(crate) fn check_public_npm(
    packages: &[(String, String)],
) -> Result<BTreeMap<(String, String), PublicNpmRules>, OperationalError> {
    let invalid = |error: String| OperationalError::new(ErrorKind::InvalidRequest, error);
    let config = RegistryConfig::parse_toml_bytes(b"").map_err(invalid)?;
    let origin: RegistryOrigin = NPM.parse().expect("constant npm origin");
    let source = PackageSource::from(origin.clone());
    let transport = Arc::new(
        HttpsTransport::authenticated_metadata([], []).map_err(|error| {
            OperationalError::from_source(ErrorKind::RegistryTransport, error)
                .context("cannot create registry transport")
        })?,
    );
    let mut wanted = BTreeMap::<PackageName, BTreeSet<&str>>::new();
    for (name, version) in packages {
        let name = name
            .parse()
            .map_err(|error: tapid_core::DomainError| invalid(error.to_string()))?;
        wanted.entry(name).or_default().insert(version);
    }
    let quiet = quiet_before(&config);
    let prefetcher = Prefetcher::new(MAX_OUTSTANDING);
    // Versions without SHA-512 integrity stay in the package's history here.
    let request =
        |name: &PackageName| prefetcher.request(&source, name, Arc::clone(&transport), true, quiet);
    // Never more than the prefetcher holds, or it would drop results still needed.
    let mut upcoming = wanted.keys();
    upcoming.by_ref().take(MAX_OUTSTANDING).for_each(request);
    let mut results = BTreeMap::new();
    // Packages whose wanted version waits for its age, which an advisory can end.
    let mut waiting = Records::new();
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    for (name, versions) in &wanted {
        let artifacts = prefetcher
            .take(&source, name)
            .unwrap_or_else(|| fetch_artifacts(&transport, &origin, name, true, quiet))
            .map_err(|error| {
                OperationalError::from(error).context(format!("cannot fetch metadata for {name}"))
            })?;
        if let Some(next) = upcoming.next() {
            request(next);
        }
        let records = judge(artifacts, &config, now);
        let rules = rules_for(&records, versions);
        if rules
            .iter()
            .any(|(_, rules)| rules.blocked.contains(&REASON_COOLDOWN))
        {
            waiting.extend(keyed(records));
        }
        results.extend(rules);
    }
    apply_security_fixes(&mut results, &waiting, &config, now);
    Ok(results)
}

type Results = BTreeMap<(String, String), PublicNpmRules>;

/// Lifts the cooldown of versions that fix a serious vulnerability.
fn apply_security_fixes(
    results: &mut Results,
    waiting: &Records,
    config: &RegistryConfig,
    now: i64,
) {
    for record in SecurityFixReview::new(config, now).release(waiting) {
        if let Some(rules) = results.get_mut(&(record.name.to_string(), record.version.to_string()))
        {
            rules.blocked.retain(|code| *code != REASON_COOLDOWN);
        }
    }
    let unanswered = config
        .release_age_report()
        .is_some_and(|report| report.fast_path_unavailable.is_some());
    for rules in results.values_mut() {
        rules.fix_unknown = unanswered && rules.blocked.contains(&REASON_COOLDOWN);
    }
}

fn keyed(
    records: Vec<PackageRecord>,
) -> impl Iterator<Item = (super::PackageRecordKey, PackageRecord)> {
    records.into_iter().map(|record| {
        let (source, name) = (record.registry.to_string(), record.name.to_string());
        ((source, name, record.version.to_string()), record)
    })
}

fn judge(
    artifacts: Vec<RegistryArtifact>,
    config: &RegistryConfig,
    now: i64,
) -> Vec<PackageRecord> {
    let mut records = artifacts
        .into_iter()
        .map(registry_record)
        .collect::<Vec<_>>();
    // Nothing is exempt as already locked: the question is whether a new install
    // would accept the version.
    let locked = BTreeSet::new();
    apply_provenance(&mut records, config, &locked, now);
    apply_release_age(&mut records, config, &locked, now);
    records
}

fn rules_for(
    records: &[PackageRecord],
    versions: &BTreeSet<&str>,
) -> Vec<((String, String), PublicNpmRules)> {
    records
        .iter()
        .filter_map(|record| {
            let version = record.version.to_string();
            versions.contains(version.as_str()).then(|| {
                let mut blocked = Vec::new();
                match record.release_age_hold {
                    ReleaseAgeHold::None => {}
                    ReleaseAgeHold::Cooldown => blocked.push(REASON_COOLDOWN),
                    ReleaseAgeHold::TimesUnavailable => blocked.push(REASON_TIMES_UNAVAILABLE),
                }
                if record.provenance_hold == ProvenanceHold::Downgrade {
                    blocked.push(REASON_DOWNGRADE);
                }
                let rules = PublicNpmRules {
                    blocked,
                    time_unknown: record.published_at.is_none(),
                    fix_unknown: false,
                };
                ((record.name.to_string(), version), rules)
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::application::security_fixes::SecurityFixLookup;
    use tapid_advisories::OnlineError;
    use tapid_registry_client::{PackagePlatform, RegistryKind, RegistryPackageId};

    const DAY: i64 = 86_400;
    const NOW: i64 = 2_000_000_000;

    fn artifact(version: &str, published_at: Option<i64>, attested: bool) -> RegistryArtifact {
        let origin: RegistryOrigin = NPM.parse().unwrap();
        RegistryArtifact {
            published_at,
            has_attestation: attested,
            attestation_url: None,
            publication_times_unavailable: false,
            dist_tags: BTreeSet::new(),
            identity: RegistryPackageId::from_source(
                origin.into(),
                "pkg".parse().unwrap(),
                version.parse().unwrap(),
            ),
            artifact_url: format!("{NPM}/pkg/-/pkg-{version}.tgz"),
            integrity: None,
            dependencies: Default::default(),
            peer_dependencies: Default::default(),
            optional_peer_dependencies: Default::default(),
            optional_dependencies: Default::default(),
            platform: PackagePlatform::unrestricted(),
            registry_kind: RegistryKind::Npm,
        }
    }

    fn rules(artifacts: Vec<RegistryArtifact>, version: &str) -> Option<PublicNpmRules> {
        let config = RegistryConfig::parse_toml_bytes(b"").unwrap();
        rules_for(&judge(artifacts, &config, NOW), &BTreeSet::from([version]))
            .into_iter()
            .map(|(_, rules)| rules)
            .next()
    }

    #[test]
    fn default_install_rules_apply_to_the_exact_locked_version() {
        let history = || {
            vec![
                artifact("1.0.0", Some(NOW - 90 * DAY), true),
                artifact("1.0.1", Some(NOW - 2 * DAY), false),
                artifact("1.0.2", Some(NOW - DAY / 2), true),
            ]
        };
        assert_eq!(rules(history(), "1.0.0"), Some(PublicNpmRules::default()));
        assert_eq!(
            rules(history(), "1.0.1").unwrap().blocked,
            [REASON_DOWNGRADE]
        );
        assert_eq!(
            rules(history(), "1.0.2").unwrap().blocked,
            [REASON_COOLDOWN]
        );
        // A version npm no longer lists has no answer, so it cannot read as passing.
        assert_eq!(rules(history(), "1.0.3"), None);
    }

    #[test]
    fn a_failed_question_about_fixes_is_reported_for_the_versions_that_wait() {
        let lookup = SecurityFixLookup::answering(|_| Err(OnlineError::Unavailable));
        let config = RegistryConfig::parse_toml_bytes(b"")
            .unwrap()
            .with_security_fixes(&lookup);
        let history = vec![
            artifact("1.0.0", Some(NOW - 90 * DAY), true),
            artifact("1.0.1", Some(NOW - DAY / 2), true),
        ];
        let records = judge(history, &config, NOW);
        let mut results = rules_for(&records, &BTreeSet::from(["1.0.0", "1.0.1"]))
            .into_iter()
            .collect();
        apply_security_fixes(&mut results, &keyed(records).collect(), &config, NOW);
        let unknown = results.into_values().map(|rules| rules.fix_unknown);
        assert_eq!(unknown.collect::<Vec<_>>(), [false, true]);
    }

    #[test]
    fn missing_publication_times_never_read_as_passing() {
        let unknown = rules(vec![artifact("1.0.0", None, false)], "1.0.0").unwrap();
        assert!(unknown.time_unknown);

        let mut unavailable = artifact("1.0.0", None, false);
        unavailable.publication_times_unavailable = true;
        let unavailable = rules(vec![unavailable], "1.0.0").unwrap();
        assert!(unavailable.time_unknown);
        assert_eq!(unavailable.blocked, [REASON_TIMES_UNAVAILABLE]);
    }
}
