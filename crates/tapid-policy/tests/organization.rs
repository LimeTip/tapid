use tapid_policy::{
    OrganizationRules, RuleMode,
    provenance::{self, ProvenancePolicy, Window},
    release_age::{self, BypassSource, Invocation, PolicySource, ReleaseAgePolicy, UnknownTime},
};

const DAY: u64 = 86_400;

fn rules(value: serde_json::Value) -> OrganizationRules {
    let rules: OrganizationRules = serde_json::from_value(value).unwrap();
    rules.validate().unwrap();
    rules
}

fn organization(mode: &str, days: u64, overrules: bool) -> OrganizationRules {
    rules(serde_json::json!({
        "version": 1,
        "release-age": {
            "mode": mode, "overrules-repositories": overrules, "repository-exceptions": false,
            "cooldown-seconds": days * DAY, "unknown-publication-time": "report",
            "exceptions": [{"package": "ours", "version": "1.0.0", "reason": "our own", "expires": "2100-01-01T00:00:00Z"}]
        },
        "provenance": {
            "mode": mode, "overrules-repositories": overrules, "repository-exceptions": false,
            "window": days * DAY, "exceptions": []
        }
    }))
}

fn project(mode: &str, days: u64) -> (ReleaseAgePolicy, ProvenancePolicy) {
    (
        serde_json::from_value(serde_json::json!({
            "mode": mode, "cooldown-seconds": days * DAY,
            "exceptions": [{"package": "theirs", "version": "1.0.0", "reason": "needed", "expires": "2100-01-01T00:00:00Z"}]
        }))
        .unwrap(),
        serde_json::from_value(serde_json::json!({"mode": mode, "window": days * DAY})).unwrap(),
    )
}

fn default_project() -> (ReleaseAgePolicy, ProvenancePolicy) {
    (ReleaseAgePolicy::built_in(), ProvenancePolicy::built_in())
}

/// The table in the design: organization, whether it overrules, the project, and what applies.
#[test]
fn the_organization_is_a_default_or_a_minimum() {
    use RuleMode::*;
    let cases = [
        (("enforce", 3), false, None, (Enforce, 3)),
        (("warn", 3), false, None, (Warn, 3)),
        (("enforce", 3), false, Some(("warn", 1)), (Warn, 1)),
        (("enforce", 3), true, None, (Enforce, 3)),
        // Tapid's default is not the project's opinion, so it does not tighten a looser organization rule.
        (("warn", 1), true, None, (Warn, 1)),
        (("enforce", 3), true, Some(("off", 9)), (Enforce, 3)),
        (("enforce", 3), true, Some(("warn", 1)), (Enforce, 3)),
        (("enforce", 3), true, Some(("enforce", 7)), (Enforce, 7)),
        (("warn", 7), true, Some(("enforce", 1)), (Enforce, 7)),
        (("off", 9), true, Some(("enforce", 1)), (Enforce, 1)),
    ];
    for ((mode, days), overrules, committed, (want_mode, want_days)) in cases {
        let organization = organization(mode, days, overrules);
        let (age, provenance) = committed.map_or_else(default_project, |(m, d)| project(m, d));
        let age = age.under_organization(organization.release_age.as_ref().unwrap());
        let provenance = provenance.under_organization(organization.provenance.as_ref().unwrap());
        let case = format!("{mode} {days} {overrules} {committed:?}");
        assert_eq!(
            (age.mode(), age.cooldown_seconds()),
            (want_mode, want_days * DAY),
            "{case}"
        );
        assert_eq!(
            (provenance.mode(), provenance.window()),
            (want_mode, Window::Seconds(want_days * DAY)),
            "{case}"
        );
        let source = if !overrules && committed.is_some() {
            PolicySource::ProjectFile
        } else {
            PolicySource::Organization
        };
        assert_eq!(
            (age.source(), provenance.source()),
            (source, source),
            "{case}"
        );
    }
}

#[test]
fn an_overruling_rule_keeps_a_stricter_unknown_time_and_an_endless_window() {
    let organization = organization("enforce", 3, true);
    let age: ReleaseAgePolicy = serde_json::from_value(
        serde_json::json!({"mode": "warn", "unknown-publication-time": "deny"}),
    )
    .unwrap();
    let provenance: ProvenancePolicy =
        serde_json::from_value(serde_json::json!({"mode": "warn", "window": "always"})).unwrap();
    assert_eq!(
        age.under_organization(organization.release_age.as_ref().unwrap())
            .unknown_publication_time(),
        UnknownTime::Deny
    );
    assert_eq!(
        provenance
            .under_organization(organization.provenance.as_ref().unwrap())
            .window(),
        Window::Always
    );
}

fn bypass(policy: &ReleaseAgePolicy, package: &str) -> Option<BypassSource> {
    let candidate = release_age::Candidate {
        package,
        version: "1.0.0",
        published_at: Some(100),
        lowest_fixed_versions: &[],
        reviewed_fixes: &[],
        times_unavailable: false,
    };
    match policy.evaluate(&candidate, 200) {
        release_age::Verdict::Allowed { bypass, .. } => bypass.map(|b| b.source),
        release_age::Verdict::Rejected { .. } => None,
        other => panic!("{other:?}"),
    }
}

#[test]
fn exceptions_follow_who_is_in_charge() {
    let (age, _) = project("enforce", 1);
    let overruled = age.under_organization(
        organization("enforce", 1, true)
            .release_age
            .as_ref()
            .unwrap(),
    );
    assert_eq!(bypass(&overruled, "ours"), Some(BypassSource::Organization));
    assert_eq!(bypass(&overruled, "theirs"), None);
    let default = age.under_organization(
        organization("enforce", 1, false)
            .release_age
            .as_ref()
            .unwrap(),
    );
    assert_eq!(bypass(&default, "ours"), Some(BypassSource::Organization));
    assert_eq!(bypass(&default, "theirs"), Some(BypassSource::PolicyFile));
    let allowed = rules(serde_json::json!({"version": 1, "release-age": {
        "mode": "enforce", "overrules-repositories": true, "repository-exceptions": true,
        "cooldown-seconds": DAY, "unknown-publication-time": "report", "exceptions": []
    }}));
    assert_eq!(
        bypass(
            &age.under_organization(allowed.release_age.as_ref().unwrap()),
            "theirs"
        ),
        Some(BypassSource::PolicyFile)
    );
}

#[test]
fn flags_cannot_relax_an_overruling_rule_even_at_a_terminal() {
    let organization = organization("enforce", 3, true);
    let (age, provenance) = default_project();
    let age = age.under_organization(organization.release_age.as_ref().unwrap());
    let provenance = provenance.under_organization(organization.provenance.as_ref().unwrap());
    for overlay in [
        release_age::Overlay {
            mode: Some(RuleMode::Off),
            ..Default::default()
        },
        release_age::Overlay {
            cooldown_seconds: Some(DAY),
            ..Default::default()
        },
        release_age::Overlay {
            bypasses: vec![("a".into(), "1.0.0".into(), "why".into())],
            ..Default::default()
        },
    ] {
        assert!(
            age.layered(&overlay, Invocation::Interactive)
                .unwrap_err()
                .0
                .contains("organization")
        );
    }
    let shorter = provenance::Overlay {
        window: Some(Window::Seconds(DAY)),
        ..Default::default()
    };
    assert!(
        provenance
            .layered(&shorter, Invocation::Interactive)
            .unwrap_err()
            .0
            .contains("organization")
    );
    let longer = release_age::Overlay {
        cooldown_seconds: Some(9 * DAY),
        ..Default::default()
    };
    assert_eq!(
        age.layered(&longer, Invocation::Unattended)
            .unwrap()
            .cooldown_seconds(),
        9 * DAY
    );
}

#[test]
fn rules_this_version_does_not_understand_are_refused() {
    for value in [
        serde_json::json!({"version": 1, "later-rule": {}}),
        serde_json::json!({"version": 1, "release-age": {"mode": "enforce"}}),
    ] {
        assert!(
            serde_json::from_value::<OrganizationRules>(value.clone()).is_err(),
            "{value}"
        );
    }
    let newer: OrganizationRules =
        serde_json::from_value(serde_json::json!({"version": 2})).unwrap();
    assert!(newer.validate().is_err());
}
