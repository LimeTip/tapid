//! Ends the cooldown of versions that a public advisory names as the fix for a serious
//! vulnerability.
//!
//! Advisories are read once resolution has settled or failed, for every package with a
//! version inside the cooldown at once. A released version becomes usable and resolution
//! chooses again.
use super::{
    BTreeMap, BTreeSet, PackageRecord, PackageVersion, ProvenanceHold, ReleaseAgeHold,
    current_platform_matches, resolution::normalize_record, source_review::Records,
};
use crate::{application::outcome::ExclusionReason, registry::RegistryConfig};
use tapid_advisories::FixQuery;
use tapid_policy::release_age::{Candidate, Verdict};

pub(super) struct SecurityFixReview<'a> {
    config: &'a RegistryConfig,
    now: i64,
    /// Versions already asked about in this resolution.
    asked: BTreeSet<super::PackageRecordKey>,
    released: BTreeSet<super::PackageRecordKey>,
    /// Released in an earlier round, and held back again in this one.
    again: BTreeSet<super::PackageRecordKey>,
}

impl<'a> SecurityFixReview<'a> {
    pub(super) fn new(config: &'a RegistryConfig, now: i64) -> Self {
        Self {
            config,
            now,
            asked: BTreeSet::new(),
            released: BTreeSet::new(),
            again: BTreeSet::new(),
        }
    }

    /// Starts another round of the same resolution from the original metadata, in which
    /// earlier releases are held back again. They are released without asking twice.
    pub(super) fn start_round(&mut self) {
        self.again.clone_from(&self.released);
    }

    /// The held-back records that may be used after all, with the hold removed.
    pub(super) fn release(&mut self, records: &Records) -> Vec<PackageRecord> {
        let Some(policy) = self.config.release_age() else {
            return Vec::new();
        };
        let mut packages = BTreeMap::<(&str, &str), Vec<&PackageRecord>>::new();
        for ((source, name, _), record) in records {
            packages.entry((source, name)).or_default().push(record);
        }
        let mut held = Vec::new();
        let mut released = Vec::new();
        for ((source, name), versions) in packages {
            for record in versions.iter().filter(|record| waits_only_for_age(record)) {
                let key = (source.into(), name.into(), record.version.to_string());
                if self.again.remove(&key) {
                    released.push(without_age_hold(record));
                    continue;
                }
                if self.asked.contains(&key) || !self.config.asks_for_security_fixes(source, name) {
                    continue;
                }
                self.asked.insert(key);
                // What the project gets while this version waits.
                if let Some(older) = newest_usable_below(record, &versions) {
                    let query = FixQuery {
                        name: name.to_owned(),
                        version: record.version.to_string(),
                        older: older.to_string(),
                    };
                    held.push((query, *record));
                }
            }
        }
        if held.is_empty() {
            return released;
        }
        let (queries, held): (Vec<_>, Vec<_>) = held.into_iter().unzip();
        let claims = self.config.reviewed_fixes(&queries);
        for ((query, record), claims) in queries.iter().zip(held).zip(&claims) {
            let candidate = Candidate {
                package: &query.name,
                version: &query.version,
                published_at: record.published_at,
                lowest_fixed_versions: &[],
                reviewed_fixes: claims,
                times_unavailable: record.publication_times_unavailable,
            };
            let verdict = policy.evaluate(&candidate, self.now);
            if matches!(verdict, Verdict::Allowed { .. }) {
                self.config.record_released_fix(&candidate, &verdict);
                self.released.insert((
                    record.registry.to_string(),
                    record.name.to_string(),
                    record.version.to_string(),
                ));
                released.push(without_age_hold(record));
            }
        }
        released
    }
}

fn without_age_hold(record: &PackageRecord) -> PackageRecord {
    PackageRecord {
        release_age_hold: ReleaseAgeHold::None,
        ..record.clone()
    }
}

/// Another rule may hold the version back too; an advisory cannot change that.
fn waits_only_for_age(record: &PackageRecord) -> bool {
    record.release_age_hold == ReleaseAgeHold::Cooldown
        && record.provenance_hold == ProvenanceHold::None
        // Without a publication time no advisory can release it.
        && record.published_at.is_some()
}

/// The version a project would select instead of `held`. When `held` is for another
/// platform, as a lockfile can record, so may the older version be.
fn newest_usable_below<'r>(
    held: &PackageRecord,
    versions: &[&'r PackageRecord],
) -> Option<&'r PackageVersion> {
    let mut older = versions
        .iter()
        .filter(|record| record.version < held.version)
        // A project on stable releases does not get a prerelease instead.
        .filter(|record| {
            record.version.prerelease().is_none() || held.version.prerelease().is_some()
        })
        .collect::<Vec<_>>();
    older.sort_unstable_by(|a, b| b.version.cmp(&a.version));
    older
        .into_iter()
        .find(|record| match normalize_record(record) {
            Ok(_) => true,
            Err(rejection) => {
                rejection.reason == ExclusionReason::PlatformMismatch
                    && !current_platform_matches(&held.platform)
            }
        })
        .map(|record| &record.version)
}

#[cfg(test)]
mod tests {
    use super::super::{
        NPM, resolution::resolve_with_preferences, tests::release_age_record as timed,
    };
    use super::*;
    use crate::application::security_fixes::SecurityFixLookup;
    use std::sync::mpsc;
    use tapid_advisories::{OnlineError, ReviewedFix};
    use tapid_registry_client::PackagePlatform;
    use tapid_resolver::Dependency;

    const NOW: i64 = 1_800_000_000;
    const HOUR: i64 = 3_600;

    fn releases() -> Vec<PackageRecord> {
        vec![
            timed("pkg", "1.0.0", NOW - 90 * 24 * HOUR),
            timed("pkg", "1.0.1", NOW - 2 * HOUR),
            timed("pkg", "1.0.2", NOW - 60),
            timed("pkg", "1.1.0-beta.1", NOW - 60),
        ]
    }

    fn advisory(severity: &str, version: &str, reviewed_at: i64) -> ReviewedFix {
        ReviewedFix {
            advisory: "GHSA-1".into(),
            severity: Some(severity.into()),
            version: version.into(),
            reviewed_at,
        }
    }

    fn judged(mut packages: Vec<PackageRecord>, config: &RegistryConfig) -> Records {
        super::super::apply_release_age(&mut packages, config, &BTreeSet::new(), NOW);
        let key = |r: &PackageRecord| {
            let (source, name) = (r.registry.to_string(), r.name.to_string());
            (source, name, r.version.to_string())
        };
        packages.into_iter().map(|r| (key(&r), r)).collect()
    }

    struct Outcome {
        selected: Result<String, String>,
        asked: Vec<String>,
        report: serde_json::Value,
    }

    /// Resolves `pkg@range` with the real rules, while OSV names `fix` for the version it fixes.
    fn install(
        policy: &str,
        range: &str,
        mut records: Vec<PackageRecord>,
        fix: ReviewedFix,
    ) -> Outcome {
        let (sent, asked) = mpsc::channel();
        let lookup = SecurityFixLookup::answering(move |queries| {
            for query in queries {
                sent.send(format!("{} {}<{}", query.name, query.older, query.version))
                    .unwrap();
            }
            let answer = |query: &FixQuery| {
                let named = query.version == fix.version;
                named.then(|| fix.clone()).into_iter().collect()
            };
            Ok(queries.iter().map(answer).collect())
        });
        let config = RegistryConfig::from_toml(policy)
            .unwrap()
            .with_security_fixes(&lookup);
        super::super::apply_release_age(&mut records, &config, &BTreeSet::new(), NOW);
        let mut review = SecurityFixReview::new(&config, NOW);
        let root = Dependency::new(
            records[0].registry.clone(),
            records[0].name.clone(),
            range.parse().unwrap(),
        );
        let selected = resolve_with_preferences(
            &[root],
            |parent, _| Ok(parent.clone()),
            &BTreeMap::new(),
            |_, _| Ok(records.clone()),
            &Default::default(),
            Vec::new(),
            config.organization_exceptions(),
            |records| review.release(records),
            |_, _| Default::default(),
            |_| {},
            |_| Ok(BTreeSet::new()),
        )
        .map(|(resolution, _, _)| resolution.selected[0].version.to_string())
        .map_err(|error| error.to_string());
        Outcome {
            selected,
            asked: asked.try_iter().collect(),
            report: config
                .release_age_report()
                .map(|report| serde_json::to_value(report).unwrap())
                .unwrap_or_default(),
        }
    }

    #[test]
    fn a_reviewed_advisory_releases_its_fix_and_nothing_published_after_it() {
        let outcome = install(
            "",
            "^1.0.0",
            releases(),
            advisory("critical", "1.0.1", NOW - HOUR),
        );
        assert_eq!(outcome.selected.unwrap(), "1.0.1");
        // Each is compared with what the project would get, and asked about once.
        assert_eq!(
            outcome.asked,
            [
                "pkg 1.0.0<1.0.1",
                "pkg 1.0.0<1.0.2",
                "pkg 1.0.0<1.1.0-beta.1"
            ]
        );
        assert_eq!(outcome.report["released_fixes"][0]["version"], "1.0.1");
        assert_eq!(
            outcome.report["released_fixes"][0]["affected_version"],
            "1.0.0"
        );
        assert_eq!(outcome.report["held_back"], 2);
        assert!(outcome.report["fast_path_unavailable"].is_null());
    }

    #[test]
    fn a_project_that_asks_for_exactly_the_fix_gets_it() {
        let fix = || advisory("high", "1.0.1", NOW - HOUR);
        let outcome = install("", "1.0.1", releases(), fix());
        assert_eq!(outcome.selected.unwrap(), "1.0.1");
        let later = install("", "1.0.2", releases(), fix())
            .selected
            .unwrap_err();
        assert!(later.contains("release_age_cooldown"), "{later}");
    }

    #[test]
    fn a_faked_or_misused_advisory_releases_nothing() {
        for fix in [
            // The fixed version was announced first, and someone else took its number.
            advisory("critical", "1.0.1", NOW - 3 * HOUR),
            advisory("moderate", "1.0.1", NOW - HOUR),
        ] {
            let outcome = install("", "^1.0.0", releases(), fix);
            assert_eq!(outcome.selected.unwrap(), "1.0.0");
            assert_eq!(outcome.report["released_fixes"], serde_json::json!([]));
            assert_eq!(outcome.report["held_back"], 3);
        }
    }

    #[test]
    fn a_released_fix_stays_available_when_its_metadata_arrives_again() {
        let fix = advisory("critical", "1.0.1", NOW - HOUR);
        let lookup = SecurityFixLookup::answering(move |queries| {
            let answer = |query: &FixQuery| {
                let named = query.version == fix.version;
                named.then(|| fix.clone()).into_iter().collect()
            };
            Ok(queries.iter().map(answer).collect())
        });
        let config = RegistryConfig::from_toml("")
            .unwrap()
            .with_security_fixes(&lookup);
        let history = judged(releases(), &config)
            .into_values()
            .collect::<Vec<_>>();
        let mut host = timed("host", "1.0.0", 0);
        host.optional_dependencies.insert("pkg".into(), "^1".into());
        let roots = [("pkg", "1.0.1"), ("host", "1.0.0")].map(|(name, range)| {
            let registry = host.registry.clone();
            Dependency::new(registry, name.parse().unwrap(), range.parse().unwrap())
        });
        let mut review = SecurityFixReview::new(&config, NOW);
        // An update starts from the history of the package it names.
        let seed = history.iter().cloned().chain([host.clone()]).collect();
        let (_, records, _) = resolve_with_preferences(
            &roots,
            |parent, _| Ok(parent.clone()),
            &BTreeMap::new(),
            |_, name| {
                assert_eq!(name.as_str(), "pkg");
                Ok(history.clone())
            },
            &Default::default(),
            seed,
            Default::default(),
            |records| review.release(records),
            |_, _| Default::default(),
            |_| {},
            |_| Ok(BTreeSet::new()),
        )
        .unwrap();
        let hold = |version: &str| {
            let key = (NPM.to_owned(), "pkg".to_owned(), version.to_owned());
            records[&key].release_age_hold
        };
        assert_eq!(hold("1.0.1"), ReleaseAgeHold::None);
        assert_eq!(hold("1.0.2"), ReleaseAgeHold::Cooldown);
    }

    #[test]
    fn a_released_fix_stays_available_in_the_next_round_of_nested_overrides() {
        let (sent, asked) = mpsc::channel();
        let fix = advisory("critical", "1.0.1", NOW - HOUR);
        let lookup = SecurityFixLookup::answering(move |queries| {
            sent.send(()).unwrap();
            let answer = |query: &FixQuery| {
                let named = query.version == fix.version;
                named.then(|| fix.clone()).into_iter().collect()
            };
            Ok(queries.iter().map(answer).collect())
        });
        let config = RegistryConfig::from_toml("")
            .unwrap()
            .with_security_fixes(&lookup);
        let records = judged(releases(), &config);
        let mut review = SecurityFixReview::new(&config, NOW);
        for _ in 0..3 {
            review.start_round();
            let released = review.release(&records);
            assert_eq!(released.len(), 1);
            assert_eq!(released[0].version.to_string(), "1.0.1");
            assert_eq!(released[0].release_age_hold, ReleaseAgeHold::None);
            // Within one round a version is released once.
            assert!(review.release(&records).is_empty());
        }
        assert_eq!(asked.try_iter().count(), 1);
    }

    #[test]
    fn a_fix_that_lost_its_provenance_stays_held_back() {
        let mut records = releases();
        records[1].provenance_hold = ProvenanceHold::Downgrade;
        let outcome = install(
            "",
            "^1.0.0",
            records,
            advisory("critical", "1.0.1", NOW - HOUR),
        );
        assert_eq!(outcome.selected.unwrap(), "1.0.0");
        assert!(!outcome.asked.contains(&"pkg 1.0.0<1.0.1".to_owned()));
    }

    #[test]
    fn a_fix_is_compared_with_the_version_this_platform_can_use() {
        let elsewhere = PackagePlatform {
            os: vec!["no-such-os".into()],
            ..PackagePlatform::unrestricted()
        };
        let mut records = releases();
        records[0].platform = elsewhere.clone();
        records.push(timed("pkg", "0.9.0", NOW - 90 * 24 * HOUR));
        let fix = || advisory("critical", "1.0.1", NOW - HOUR);
        let outcome = install("", ">=0.9.0", records.clone(), fix());
        assert_eq!(outcome.asked[0], "pkg 0.9.0<1.0.1");

        // A lockfile can hold packages for other platforms, which `check` compares alike.
        for record in &mut records {
            record.platform = elsewhere.clone();
        }
        let answer = fix();
        let lookup = SecurityFixLookup::answering(move |queries| {
            let named = |query: &FixQuery| query.older == "1.0.0" && query.version == "1.0.1";
            let answer = |query| named(query).then(|| answer.clone()).into_iter().collect();
            Ok(queries.iter().map(answer).collect())
        });
        let config = RegistryConfig::from_toml("")
            .unwrap()
            .with_security_fixes(&lookup);
        let released = SecurityFixReview::new(&config, NOW).release(&judged(records, &config));
        assert_eq!(released[0].version.to_string(), "1.0.1");
    }

    #[test]
    fn nothing_is_asked_when_no_public_advisory_could_release_a_version() {
        let rename = |change: &dyn Fn(&mut PackageRecord)| {
            let mut records = releases();
            records.iter_mut().for_each(change);
            records
        };
        let elsewhere = rename(&|r| r.registry = "https://npm.example".parse().unwrap());
        let private = rename(&|r| r.name = "@corp/pkg".parse().unwrap());
        let private_route =
            format!("[registries.\"@corp\"]\nurl = \"{NPM}\"\ntoken-env = \"NPM_TOKEN\"\n");
        let mode = |text: &str| format!("[policy.release-age]\n{text}\n");
        for (policy, records) in [
            (String::new(), releases()[..1].to_vec()),
            (String::new(), releases()[1..].to_vec()),
            (String::new(), elsewhere),
            (private_route, private),
            (
                mode("mode = \"enforce\"\nsecurity-fixes = \"wait\""),
                releases(),
            ),
            (mode("mode = \"warn\""), releases()),
            (mode("mode = \"off\""), releases()),
        ] {
            let fix = advisory("critical", "1.0.1", NOW - HOUR);
            let outcome = install(&policy, "^1.0.0", records, fix);
            assert!(outcome.asked.is_empty(), "{policy}: {:?}", outcome.asked);
        }
    }

    #[test]
    fn an_unreachable_service_is_asked_once_and_the_fix_waits() {
        let (sent, asked) = mpsc::channel();
        let lookup = SecurityFixLookup::answering(move |_| {
            sent.send(()).unwrap();
            Err(OnlineError::Unavailable)
        });
        let config = RegistryConfig::from_toml("")
            .unwrap()
            .with_security_fixes(&lookup);
        let records = judged(releases(), &config);
        for _ in 0..2 {
            assert!(
                SecurityFixReview::new(&config, NOW)
                    .release(&records)
                    .is_empty()
            );
        }
        assert_eq!(asked.try_iter().count(), 1);
        let report = serde_json::to_value(config.release_age_report().unwrap()).unwrap();
        assert_eq!(report["held_back"], 3);
        assert_eq!(
            report["fast_path_unavailable"],
            "RELEASE_AGE_FAST_PATH_OSV_UNAVAILABLE"
        );
    }
}
