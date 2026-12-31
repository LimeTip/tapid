//! Bounded evidence sampled from canonical normalization state at return points.
use super::NormalizedRecords;
use crate::application::outcome::{
    CandidateExclusions, ExcludedCandidate, ExcludedPackage, OperationalError,
};

// Select by full canonical cache keys. Display identities never participate in grouping.
const MAX_EXCLUSION_PACKAGES: usize = 16;
const MAX_EXCLUSIONS_PER_PACKAGE: usize = 8;
const MAX_EXCLUSIONS: usize = 100;
const MAX_EXCLUSION_FIELD_BYTES: usize = 256;
// People get a sample; the diagnostic context holds the bounded list.
const MAX_SUMMARY_CANDIDATES: usize = 3;

fn display_identity(value: &str) -> (String, bool) {
    let mut text = crate::application::outcome::sanitize(value);
    text.retain(|c| !c.is_control());
    let truncated = text.len() > MAX_EXCLUSION_FIELD_BYTES;
    if truncated {
        let mut end = MAX_EXCLUSION_FIELD_BYTES - 3;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
        text.push_str("...");
    }
    (text, truncated)
}

pub(super) fn candidate_exclusions(
    normalized: &NormalizedRecords,
    package: Option<(&str, &str)>,
) -> CandidateExclusions {
    let mut result = CandidateExclusions::default();
    let mut previous = None;
    let mut group_index = None;
    let mut retained = 0;
    for ((source, name, version), record) in normalized {
        let Err(reason) = record else { continue };
        if package.is_some_and(|key| key != (source.as_str(), name.as_str())) {
            continue;
        }
        let key = (source, name);
        if previous != Some(key) {
            previous = Some(key);
            result.total_packages += 1;
            group_index = None;
            if result.packages.len() < MAX_EXCLUSION_PACKAGES && retained < MAX_EXCLUSIONS {
                let (source, source_truncated) = display_identity(source);
                let (name, name_truncated) = display_identity(name);
                let mut fields = Vec::new();
                if source_truncated {
                    fields.push("source");
                }
                if name_truncated {
                    fields.push("name");
                }
                group_index = Some(result.packages.len());
                result.packages.push(ExcludedPackage {
                    source,
                    name,
                    total_candidates: 0,
                    omitted_candidates: 0,
                    truncated: !fields.is_empty(),
                    truncated_fields: fields,
                    candidates: Vec::new(),
                });
            }
        }
        result.total_candidates += 1;
        if let Some(index) = group_index {
            let group = &mut result.packages[index];
            group.total_candidates += 1;
            if group.candidates.len() < MAX_EXCLUSIONS_PER_PACKAGE && retained < MAX_EXCLUSIONS {
                let (version, truncated) = display_identity(version);
                group.truncated |= truncated;
                group.candidates.push(ExcludedCandidate {
                    version,
                    reason_code: reason.reason,
                    dependency_category: reason.category,
                    truncated_fields: if truncated {
                        vec!["version"]
                    } else {
                        Vec::new()
                    },
                });
                retained += 1;
            } else {
                group.omitted_candidates += 1;
                group.truncated = true;
            }
        }
    }
    result.omitted_packages = result.total_packages - result.packages.len();
    result.omitted_candidates = result.total_candidates - retained;
    result.truncated = result.omitted_packages > 0
        || result.omitted_candidates > 0
        || result.packages.iter().any(|group| group.truncated);
    result
}

pub(super) fn with_exclusions(
    mut error: OperationalError,
    normalized: &NormalizedRecords,
    registry: &str,
    name: &str,
    organization: crate::registry::OrganizationExceptions,
) -> OperationalError {
    let evidence = candidate_exclusions(normalized, Some((registry, name)));
    if evidence.is_empty() {
        return error;
    }
    let group = &evidence.packages[0];
    let total = group.total_candidates;
    let sample: Vec<_> = group
        .candidates
        .iter()
        .take(MAX_SUMMARY_CANDIDATES)
        .map(|candidate| format!("{} ({})", candidate.version, candidate.reason_code.code()))
        .collect();
    let mut details = format!(
        "{total} {} left out: {}",
        if total == 1 {
            "version was"
        } else {
            "versions were"
        },
        sample.join(", ")
    );
    if total > sample.len() {
        details.push_str(&format!(" and {} more", total - sample.len()));
    }
    // Read the complete state, not the bounded display sample above.
    let (mut release_age, mut times_unavailable, mut provenance) = (false, false, false);
    let mut source_changed = None;
    let mut malware = false;
    for ((source, package, _), record) in normalized {
        if (source.as_str(), package.as_str()) != (registry, name) {
            continue;
        }
        if let Err(rejection) = record {
            match rejection.reason {
                crate::application::outcome::ExclusionReason::ReleaseAgeCooldown => {
                    release_age = true;
                    provenance |= rejection.also_provenance;
                }
                crate::application::outcome::ExclusionReason::ReleaseAgeTimesUnavailable => {
                    times_unavailable = true;
                }
                crate::application::outcome::ExclusionReason::ProvenanceDowngrade => {
                    provenance = true;
                }
                crate::application::outcome::ExclusionReason::ProvenanceSourceChanged => {
                    source_changed = rejection.detail.as_deref();
                }
                crate::application::outcome::ExclusionReason::KnownMalware => malware = true,
                _ => {}
            }
        }
    }
    let exception = |from_organization: bool, rule: &str| {
        if from_organization {
            "ask an organization admin to add an exception".to_owned()
        } else {
            format!("add an expiring exception to [policy.{rule}] in tapid.toml")
        }
    };
    let mut steps = Vec::new();
    if malware {
        details.push_str(
            ". Versions reported as malware on osv.dev are never selected (POLICY_KNOWN_MALWARE)",
        );
        steps.push("Choose another version or another package.".to_owned());
    }
    if times_unavailable {
        details.push_str(
            ". The package's publication times could not be fetched (response too large), so its new versions are held back",
        );
        steps.push(format!(
            "To allow a version, {}.",
            exception(organization.release_age, "release-age")
        ));
    }
    if release_age {
        details.push_str(". Versions newer than the cooldown are held back");
        steps.push(format!(
            "Wait, or {}.",
            exception(organization.release_age, "release-age")
        ));
    }
    if provenance {
        details.push_str(
            ". Versions without provenance are held back because an earlier version had it (PROVENANCE_DOWNGRADE)",
        );
        steps.push(format!(
            "Check the release, then {}.",
            exception(organization.provenance, "provenance")
        ));
    }
    if let Some(detail) = source_changed {
        details.push_str(&format!(
            ". {} (PROVENANCE_SOURCE_CHANGED). This can mean a stolen publishing account",
            display_identity(detail).0
        ));
        steps.push(format!(
            "Check with the maintainers, then {}.",
            exception(organization.provenance, "provenance")
        ));
    }
    error = error.with_details(details);
    if !steps.is_empty() {
        error = error.with_next_step(steps.join(" "));
    }
    let context = error.diagnostic.get_or_insert_with(Default::default);
    if context.package.is_none() {
        context.package = Some(crate::application::outcome::DiagnosticPackage {
            source: registry.to_owned(),
            name: name.to_owned(),
            version: None,
        });
    }
    context.candidate_exclusions = evidence;
    error
}

#[cfg(test)]
mod exclusion_display_tests {
    use super::display_identity;

    #[test]
    fn exclusion_identity_display_redacts_before_utf8_truncation() {
        let input = format!(
            "\u{001b}https://user:password@example.test/?token=secret#fragment {}",
            "界".repeat(200)
        );
        let (display, truncated) = display_identity(&input);
        assert!(truncated);
        assert!(display.len() <= 256);
        assert!(display.ends_with("..."));
        assert!(!display.chars().any(char::is_control));
        for secret in ["user", "password", "secret", "fragment"] {
            assert!(!display.contains(secret));
        }
        let json = serde_json::to_string(&display).unwrap();
        assert_eq!(serde_json::from_str::<String>(&json).unwrap(), display);
    }
}
