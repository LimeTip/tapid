//! Compares where newly selected npm versions were built with where earlier ones were.
//!
//! Registry metadata says that a version has an attestation, not what it claims, so this
//! part of the provenance rule fetches and verifies documents. It runs on what resolution
//! selected instead of on every candidate, which keeps it to two small requests for each
//! recently published, attested version that the lockfile does not already hold.
use super::{
    BTreeMap, BTreeSet, JSR, NpmRegistry, PackageName, PackageRecord, PackageRecordKey,
    PackageSource, PackageVersion, Resolution, routing,
};
use crate::registry::RegistryConfig;
use std::sync::{
    Mutex,
    atomic::{AtomicUsize, Ordering},
};
use tapid_policy::provenance::{Candidate, Prior, SETTLED_SECONDS, SourceCheck, Verdict};
use tapid_provenance::SignerIdentity;

const WORKERS: usize = 8;

pub(super) type Records = BTreeMap<PackageRecordKey, PackageRecord>;
/// Versions to leave out of resolution, with what to tell the person about each.
pub(super) type HeldSources = BTreeMap<PackageRecordKey, String>;

/// `signer` returns the verified build identity of one version, or why there is none.
pub(super) struct SourceReview<'a, F> {
    pub(super) config: &'a RegistryConfig,
    pub(super) locked: &'a BTreeSet<(PackageSource, PackageName, PackageVersion)>,
    pub(super) now: i64,
    pub(super) signer: F,
    /// Resolution can select a version again after a hold, so answers are kept.
    pub(super) answers: BTreeMap<PackageRecordKey, Option<String>>,
}

impl<F> SourceReview<'_, F>
where
    F: Fn(&PackageRecord) -> Result<SignerIdentity, String> + Sync,
{
    pub(super) fn review(&mut self, resolution: &Resolution, records: &Records) -> HeldSources {
        let Some(policy) = self.config.provenance() else {
            return HeldSources::new();
        };
        let mut held = HeldSources::new();
        let mut pairs = Vec::new();
        for selected in &resolution.selected {
            let key = (
                selected.registry.to_string(),
                selected.name.to_string(),
                selected.version.to_string(),
            );
            if let Some(answer) = self.answers.get(&key) {
                held.extend(answer.clone().map(|detail| (key, detail)));
                continue;
            }
            let Some(record) = records.get(&key) else {
                continue;
            };
            if key.0 == JSR
                || self.locked.contains(&(
                    selected.registry.clone(),
                    selected.name.clone(),
                    selected.version.clone(),
                ))
            {
                continue;
            }
            // Checked before the history is searched, which long release lists make slow.
            let recent =
                |prior| policy.compares_source(&candidate(record, &key.1, &key.2, prior), self.now);
            if recent(Prior::Attested(""))
                && let Some(earlier) = settled_attested(record, records)
            {
                pairs.push((key, record, earlier));
            }
        }
        let signers = in_parallel(&pairs, |(_, record, earlier)| {
            (self.signer)(record).and_then(|new| Ok((new, (self.signer)(earlier)?)))
        });
        for ((key, record, earlier), signers) in pairs.into_iter().zip(signers) {
            let earlier = earlier.version.to_string();
            let check = match &signers {
                Err(why) => SourceCheck::Unavailable(why),
                Ok((new, old)) => match new.same_source(old) {
                    None => SourceCheck::Unavailable(
                        "an attestation does not identify its source repository by number",
                    ),
                    Some(true) => SourceCheck::Related,
                    Some(false) => SourceCheck::Unrelated {
                        source: &new.source_repository,
                        source_before: &old.source_repository,
                    },
                },
            };
            let candidate = candidate(record, &key.1, &key.2, Prior::Attested(&earlier));
            let verdict = policy.evaluate_source(&candidate, check, self.now);
            self.config.record_source(&candidate, check, &verdict);
            let detail = match (check, verdict) {
                (
                    SourceCheck::Unrelated {
                        source,
                        source_before,
                    },
                    Verdict::Rejected,
                ) => Some(format!(
                    "{}@{} was built from {source}, but {earlier} was built from {source_before}",
                    key.1, key.2
                )),
                _ => None,
            };
            self.answers.insert(key.clone(), detail.clone());
            held.extend(detail.map(|detail| (key, detail)));
        }
        held
    }
}

fn candidate<'a>(
    record: &PackageRecord,
    package: &'a str,
    version: &'a str,
    prior: Prior<'a>,
) -> Candidate<'a> {
    Candidate {
        package,
        version,
        published_at: record.published_at,
        attested: record.has_attestation,
        prior,
    }
}

/// The attested version to compare `record` with: the latest one published well before
/// it, otherwise the first one. A version published shortly before it can be part of the
/// same takeover.
fn settled_attested<'r>(record: &PackageRecord, records: &'r Records) -> Option<&'r PackageRecord> {
    let published = record.published_at?;
    let settled = published.saturating_sub_unsigned(SETTLED_SECONDS);
    let (source, name) = (record.registry.to_string(), record.name.to_string());
    let earlier = || {
        records
            .range((source.clone(), name.clone(), String::new())..)
            .take_while(|((other_source, other_name, _), _)| {
                (other_source, other_name) == (&source, &name)
            })
            .filter_map(|(_, other)| Some((other.published_at?, other)))
            .filter(|(time, other)| *time < published && other.has_attestation)
    };
    earlier()
        .filter(|(time, _)| *time <= settled)
        .max_by_key(|(time, _)| *time)
        .or_else(|| earlier().min_by_key(|(time, _)| *time))
        .map(|(_, other)| other)
}

/// Results come back in input order.
fn in_parallel<T: Sync, R: Send>(items: &[T], work: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let next = AtomicUsize::new(0);
    let mut results = std::thread::scope(|scope| {
        let workers = (0..WORKERS.min(items.len()))
            .map(|_| {
                scope.spawn(|| {
                    let mut done = Vec::new();
                    loop {
                        let index = next.fetch_add(1, Ordering::Relaxed);
                        let Some(item) = items.get(index) else {
                            return done;
                        };
                        done.push((index, work(item)));
                    }
                })
            })
            .collect::<Vec<_>>();
        workers
            .into_iter()
            .flat_map(|worker| {
                worker
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            })
            .collect::<Vec<_>>()
    });
    results.sort_by_key(|(index, _)| *index);
    results.into_iter().map(|(_, result)| result).collect()
}

/// Fetches and verifies one version's attestation from the registry it resolves to.
pub(super) fn registry_signer<'a>(
    config: &'a RegistryConfig,
    allowed_origins: &'a [String],
) -> impl Fn(&PackageRecord) -> Result<SignerIdentity, String> + Sync + 'a {
    let transports = Mutex::new(routing::TransportCache::new());
    move |record| {
        let (Some(origin), Some(url), Some(integrity)) = (
            record.registry.registry(),
            record.attestation_url.as_deref(),
            record.integrity.as_ref(),
        ) else {
            return Err("the registry reports no attestation address or integrity".to_owned());
        };
        let transport = routing::metadata_transport_handle_for_package(
            &mut transports.lock().unwrap_or_else(|e| e.into_inner()),
            config,
            origin,
            &record.name,
            allowed_origins,
        )
        .map_err(|error| error.to_string())?;
        let version = record.version.to_string();
        let document = NpmRegistry::new(&*transport, origin.clone())
            .fetch_attestation_document(url)
            .map_err(|error| format!("cannot fetch the attestation of {version}: {error}"))?;
        crate::application::explain::verify_attestation(
            record.name.as_str(),
            &version,
            integrity,
            &document,
        )
        .map(|verified| verified.signer)
        .map_err(|error| format!("cannot verify the attestation of {version}: {error}"))
    }
}

#[cfg(test)]
mod tests {
    use super::super::{NPM, resolution::resolve_with_preferences, tests::provenance_record};
    use super::*;
    use tapid_resolver::Dependency;

    const NOW: i64 = 2_000_000_000;
    const DAY: i64 = 86_400;

    fn release(version: &str, days_old: i64) -> PackageRecord {
        provenance_record(version, Some(NOW - days_old * DAY), true)
    }

    /// `owners` gives the account number each version was built under; a missing one
    /// stands for an attestation that could not be fetched.
    fn select(
        config: &RegistryConfig,
        range: &str,
        packages: &[PackageRecord],
        owners: &[(&str, &str)],
        locked: &[&str],
    ) -> Result<String, String> {
        select_from(config, "pkg", range, owners, locked, &[], |_| {
            packages.to_vec()
        })
        .map(|selected| selected[0].trim_start_matches("pkg@").to_owned())
    }

    fn select_from(
        config: &RegistryConfig,
        root: &str,
        range: &str,
        owners: &[(&str, &str)],
        locked: &[&str],
        malware: &[&str],
        packages: impl Fn(&PackageName) -> Vec<PackageRecord>,
    ) -> Result<Vec<String>, String> {
        let source: PackageSource = NPM.parse().unwrap();
        let name: PackageName = "pkg".parse().unwrap();
        // A lock records neither publication times nor attestations.
        let seed = packages(&name)
            .into_iter()
            .filter(|record| locked.contains(&record.version.to_string().as_str()))
            .map(|record| PackageRecord {
                published_at: None,
                has_attestation: false,
                attestation_url: None,
                ..record
            })
            .collect();
        let locked = locked
            .iter()
            .map(|version| (source.clone(), name.clone(), version.parse().unwrap()))
            .collect();
        let mut review = SourceReview {
            config,
            locked: &locked,
            now: NOW,
            signer: |record: &PackageRecord| {
                let version = record.version.to_string();
                let owner = owners
                    .iter()
                    .find(|(candidate, _)| *candidate == version)
                    .ok_or("offline")?
                    .1;
                Ok(SignerIdentity {
                    subject: "workflow".into(),
                    oidc_issuer: "https://token.actions.githubusercontent.com".into(),
                    source_repository: format!("https://github.com/{owner}/pkg"),
                    source_repository_id: Some(format!("repository of {owner}")),
                    source_owner_id: Some(owner.into()),
                    source_commit: None,
                    source_ref: None,
                    build_config_uri: None,
                    build_trigger: None,
                    run_invocation: None,
                })
            },
            answers: BTreeMap::new(),
        };
        resolve_with_preferences(
            &[Dependency::new(
                source,
                root.parse().unwrap(),
                range.parse().unwrap(),
            )],
            |parent, _| Ok(parent.clone()),
            &BTreeMap::new(),
            |_, name| Ok(packages(name)),
            &Default::default(),
            seed,
            config.organization_exceptions(),
            |_| Vec::new(),
            |resolution, records| review.review(resolution, records),
            |_| {},
            |selected| {
                Ok(selected
                    .into_iter()
                    .filter(|(_, _, version)| malware.contains(&version.as_str()))
                    .collect())
            },
        )
        .map(|(resolution, _, _)| {
            resolution
                .selected
                .iter()
                .map(|package| format!("{}@{}", package.name, package.version))
                .collect()
        })
        .map_err(|error| format!("{error}\n{}", error.next_step().unwrap_or_default()))
    }

    fn built_in() -> RegistryConfig {
        RegistryConfig::from_toml("").unwrap()
    }

    #[test]
    fn a_version_built_from_a_strangers_repository_is_left_out_of_resolution() {
        let packages = [release("1.0.0", 90), release("1.0.1", 2)];
        let owners = [("1.0.0", "owner"), ("1.0.1", "stranger")];
        let config = built_in();
        assert_eq!(
            select(&config, "^1", &packages, &owners, &[]).unwrap(),
            "1.0.0"
        );
        let report = serde_json::to_value(config.provenance_report().unwrap()).unwrap();
        assert_eq!(report["held_back"], 1);
        assert_eq!(report["rejected"][0]["version"], "1.0.1");
        assert_eq!(report["rejected"][0]["attested_before"], "1.0.0");
        assert_eq!(
            report["rejected"][0]["source"],
            "https://github.com/stranger/pkg"
        );

        let error = select(&built_in(), "1.0.1", &packages, &owners, &[]).unwrap_err();
        for part in [
            "https://github.com/stranger/pkg",
            "https://github.com/owner/pkg",
            "PROVENANCE_SOURCE_CHANGED",
            "[policy.provenance]",
        ] {
            assert!(error.contains(part), "{part}: {error}");
        }
    }

    #[test]
    fn a_held_version_stays_out_after_another_one_is_refused_as_malware() {
        let packages = [
            release("1.0.0", 90),
            release("1.0.1", 40),
            release("1.0.2", 2),
        ];
        let owners = [
            ("1.0.0", "owner"),
            ("1.0.1", "owner"),
            ("1.0.2", "stranger"),
        ];
        // 1.0.2 is held first. Refusing 1.0.1 then rebuilds the candidate set.
        let selected = select_from(&built_in(), "pkg", "^1", &owners, &[], &["1.0.1"], |_| {
            packages.to_vec()
        });
        assert_eq!(selected.unwrap(), ["pkg@1.0.0"]);
    }

    #[test]
    fn a_takeover_that_publishes_twice_does_not_vouch_for_itself() {
        let packages = [
            release("1.0.0", 90),
            release("1.0.1", 3),
            release("1.0.2", 2),
        ];
        let owners = [
            ("1.0.0", "owner"),
            ("1.0.1", "stranger"),
            ("1.0.2", "stranger"),
        ];
        assert_eq!(
            select(&built_in(), "^1", &packages, &owners, &[]).unwrap(),
            "1.0.0"
        );
        // Every release is recent, so the first one is the one to compare with.
        let packages = [
            release("1.0.0", 4),
            release("1.0.1", 3),
            release("1.0.2", 2),
        ];
        assert_eq!(
            select(&built_in(), "^1", &packages, &owners, &[]).unwrap(),
            "1.0.0"
        );
    }

    #[test]
    fn a_locked_version_is_still_the_one_to_compare_with() {
        let packages = [release("1.0.0", 90), release("1.0.1", 2)];
        let owners = [("1.0.0", "owner"), ("1.0.1", "stranger")];
        // The lock does not satisfy the request, so fresh metadata is fetched.
        let error = select(&built_in(), "1.0.1", &packages, &owners, &["1.0.0"]).unwrap_err();
        assert!(error.contains("PROVENANCE_SOURCE_CHANGED"), "{error}");
    }

    #[test]
    fn versions_the_rule_does_not_hold_are_selected() {
        let packages = [release("1.0.0", 90), release("1.0.1", 2)];
        let stranger = [("1.0.0", "owner"), ("1.0.1", "stranger")];
        let newest = |config: &RegistryConfig, packages: &[_], owners: &[_], locked: &[_]| {
            select(config, "^1", packages, owners, locked).unwrap()
        };
        let same = [("1.0.0", "owner"), ("1.0.1", "owner")];
        assert_eq!(newest(&built_in(), &packages, &same, &[]), "1.0.1");
        assert_eq!(
            newest(&built_in(), &packages, &stranger, &["1.0.1"]),
            "1.0.1"
        );
        let old = [release("1.0.0", 90), release("1.0.1", 31)];
        assert_eq!(newest(&built_in(), &old, &stranger, &[]), "1.0.1");
        for policy in [
            "[policy.provenance]\nmode='off'\n",
            "[policy.provenance]\nmode='warn'\n",
            "[policy.provenance]\nmode='enforce'\n[[policy.provenance.exceptions]]\npackage='pkg'\nversion='1.0.1'\nreason='moved'\nexpires='2100-01-01T00:00:00Z'\n",
        ] {
            let config = RegistryConfig::from_toml(policy).unwrap();
            assert_eq!(newest(&config, &packages, &stranger, &[]), "1.0.1");
        }
        // An attestation that cannot be fetched is reported and does not stop the install.
        let config = built_in();
        assert_eq!(newest(&config, &packages, &same[1..], &[]), "1.0.1");
        let report = serde_json::to_value(config.provenance_report().unwrap()).unwrap();
        assert_eq!(
            report["unchecked"][0]["code"],
            "PROVENANCE_SOURCE_UNCHECKED"
        );
        assert_eq!(report["unchecked"][0]["detail"], "offline");
    }

    #[test]
    fn a_held_back_optional_dependency_is_omitted() {
        let parent = |dependencies: &[&str]| {
            let mut parent = provenance_record("1.0.0", Some(NOW - 90 * DAY), false);
            parent.name = "app".parse().unwrap();
            let exact = |version: &&str| ("pkg".to_owned(), (*version).to_owned());
            parent.optional_dependencies = [exact(&"1.0.1")].into();
            parent.dependencies = dependencies.iter().map(exact).collect();
            parent
        };
        let native = [release("1.0.0", 90), release("1.0.1", 2)];
        let owners = [("1.0.0", "owner"), ("1.0.1", "stranger")];
        let install = |parent: PackageRecord| {
            select_from(&built_in(), "app", "1.0.0", &owners, &[], &[], |name| {
                if name.as_str() == "app" {
                    vec![parent.clone()]
                } else {
                    native.to_vec()
                }
            })
        };
        assert_eq!(install(parent(&[])).unwrap(), ["app@1.0.0"]);
        // A name that is also a regular dependency goes back to that requirement.
        assert_eq!(
            install(parent(&["1.0.0"])).unwrap(),
            ["app@1.0.0", "pkg@1.0.0"]
        );
    }
}
