use tapid_policy::RuleMode;
use tapid_policy::release_age::{
    BypassSource, Candidate, Invocation, Overlay, ReleaseAgePolicy, Verdict,
};

const DAY: u64 = 86_400;
const NOW: i64 = 1_800_000_000;

fn policy(toml_like: serde_json::Value) -> ReleaseAgePolicy {
    let policy: ReleaseAgePolicy = serde_json::from_value(toml_like).unwrap();
    policy.validate().unwrap();
    policy
}

fn enforce() -> ReleaseAgePolicy {
    policy(serde_json::json!({"mode":"enforce"}))
}

fn candidate(published_at: Option<i64>) -> Candidate<'static> {
    Candidate {
        package: "left-pad",
        version: "1.3.0",
        published_at,
        lowest_fixed_versions: &[],
    }
}

#[test]
fn default_cooldown_is_twenty_four_hours() {
    let policy = enforce();
    assert_eq!(policy.cooldown_seconds(), DAY);
    assert!(matches!(
        policy.evaluate(&candidate(Some(NOW - DAY as i64 + 1)), NOW),
        Verdict::Rejected { .. }
    ));
    assert!(matches!(
        policy.evaluate(&candidate(Some(NOW - DAY as i64)), NOW),
        Verdict::Allowed { .. }
    ));
}

#[test]
fn warn_reports_but_allows_and_off_does_not_run() {
    let warn = policy(serde_json::json!({"mode":"warn"}));
    assert!(matches!(
        warn.evaluate(&candidate(Some(NOW)), NOW),
        Verdict::Warned { .. }
    ));
    let off = policy(serde_json::json!({"mode":"off"}));
    assert!(matches!(
        off.evaluate(&candidate(Some(NOW)), NOW),
        Verdict::Skipped
    ));
    assert!(!off.runs());
}

#[test]
fn unknown_or_future_publication_time_fails_closed() {
    let policy = enforce();
    assert!(matches!(
        policy.evaluate(&candidate(None), NOW),
        Verdict::Rejected { code, .. } if code == "POLICY_RELEASE_AGE_UNKNOWN"
    ));
    assert!(matches!(
        policy.evaluate(&candidate(Some(NOW + 10 * DAY as i64)), NOW),
        Verdict::Rejected { .. }
    ));
    assert!(matches!(
        policy.evaluate(&candidate(Some(i64::MIN)), NOW),
        Verdict::Allowed { .. }
    ));
}

#[test]
fn security_fast_path_skips_cooldown_only_with_advisory_evidence() {
    let policy = enforce();
    let mut fix = candidate(Some(NOW));
    assert!(matches!(
        policy.evaluate(&fix, NOW),
        Verdict::Rejected { .. }
    ));
    fix.lowest_fixed_versions = &["1.3.0"];
    assert!(matches!(
        policy.evaluate(&fix, NOW),
        Verdict::Allowed {
            fast_path: true,
            ..
        }
    ));
}

#[test]
fn fast_path_allows_only_the_lowest_fixed_version_not_later_ones() {
    // Advisory: fixed in 1.3.0 and later. A malicious 1.3.1 published an hour ago
    // must still wait out the cooldown, as must a 2.0.0 or a prerelease.
    let policy = enforce();
    for version in ["1.3.1", "1.4.0", "2.0.0", "1.3.0-evil.1", "1.3.0+build"] {
        let mut later = candidate(Some(NOW - 3_600));
        later.version = version;
        later.lowest_fixed_versions = &["1.3.0"];
        assert!(
            matches!(policy.evaluate(&later, NOW), Verdict::Rejected { .. }),
            "{version}"
        );
    }
    // Empty evidence (no advisory data) never opens the fast path.
    let none = candidate(Some(NOW));
    assert!(matches!(
        policy.evaluate(&none, NOW),
        Verdict::Rejected { .. }
    ));
}

#[test]
fn committed_exception_is_exact_expiring_and_reported_with_reason() {
    let policy = policy(serde_json::json!({
        "mode":"enforce",
        "exceptions":[{"package":"left-pad","version":"1.3.0","reason":"hotfix reviewed in SEC-12","expires":NOW + 100}]
    }));
    match policy.evaluate(&candidate(Some(NOW)), NOW) {
        Verdict::Allowed {
            bypass: Some(bypass),
            ..
        } => {
            assert_eq!(bypass.source, BypassSource::PolicyFile);
            assert_eq!(bypass.reason, "hotfix reviewed in SEC-12");
        }
        other => panic!("{other:?}"),
    }
    // Expired exactly at the boundary.
    assert!(matches!(
        policy.evaluate(&candidate(Some(NOW)), NOW + 100),
        Verdict::Rejected { .. }
    ));
    // A different version of the same package is not covered.
    let mut other = candidate(Some(NOW));
    other.version = "1.3.1";
    assert!(matches!(
        policy.evaluate(&other, NOW),
        Verdict::Rejected { .. }
    ));
}

#[test]
fn invalid_policies_are_rejected() {
    for bad in [
        serde_json::json!({"mode":"enforce","cooldown-seconds":0}),
        serde_json::json!({"mode":"enforce","cooldown-seconds":999_999_999_999u64}),
        serde_json::json!({"mode":"enforce","exceptions":[{"package":"a","version":"^1","reason":"r","expires":NOW}]}),
        serde_json::json!({"mode":"enforce","exceptions":[{"package":"a","version":"1.0.0","reason":"","expires":NOW}]}),
        serde_json::json!({"mode":"enforce","exceptions":[{"package":"a","version":"1.0.0","reason":"r","expires":NOW},{"package":"a","version":"1.0.0","reason":"r","expires":NOW}]}),
    ] {
        let parsed: ReleaseAgePolicy = serde_json::from_value(bad).unwrap();
        assert!(parsed.validate().is_err());
    }
    assert!(
        serde_json::from_value::<ReleaseAgePolicy>(serde_json::json!({"mode":"enforce","extra":1}))
            .is_err()
    );
}

#[test]
fn interactive_overlay_may_relax_with_reason_and_bypass() {
    let overlay = Overlay {
        mode: Some(RuleMode::Warn),
        cooldown_seconds: Some(3_600),
        bypasses: vec![("left-pad".into(), "1.3.0".into(), "checked manually".into())],
    };
    let layered = enforce()
        .layered(&overlay, Invocation::Interactive)
        .unwrap();
    assert_eq!(layered.mode(), RuleMode::Warn);
    assert_eq!(layered.cooldown_seconds(), 3_600);
    match enforce()
        .layered(
            &Overlay {
                bypasses: overlay.bypasses.clone(),
                ..Overlay::default()
            },
            Invocation::Interactive,
        )
        .unwrap()
        .evaluate(&candidate(Some(NOW)), NOW)
    {
        Verdict::Allowed {
            bypass: Some(bypass),
            ..
        } => {
            assert_eq!(bypass.source, BypassSource::Flag);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn unattended_overlay_can_only_tighten() {
    let relax_mode = Overlay {
        mode: Some(RuleMode::Off),
        ..Overlay::default()
    };
    let shorten = Overlay {
        cooldown_seconds: Some(60),
        ..Overlay::default()
    };
    let bypass = Overlay {
        bypasses: vec![("left-pad".into(), "1.3.0".into(), "agent says so".into())],
        ..Overlay::default()
    };
    for overlay in [relax_mode, shorten, bypass] {
        assert!(enforce().layered(&overlay, Invocation::Unattended).is_err());
    }
    let tighten = Overlay {
        mode: Some(RuleMode::Enforce),
        cooldown_seconds: Some(7 * DAY),
        ..Overlay::default()
    };
    let layered = policy(serde_json::json!({"mode":"warn"}))
        .layered(&tighten, Invocation::Unattended)
        .unwrap();
    assert_eq!(layered.mode(), RuleMode::Enforce);
    assert_eq!(layered.cooldown_seconds(), 7 * DAY);
}

#[test]
fn bypass_is_exact_and_needs_a_reason() {
    let blank = Overlay {
        bypasses: vec![("left-pad".into(), "1.3.0".into(), "  ".into())],
        ..Overlay::default()
    };
    assert!(enforce().layered(&blank, Invocation::Interactive).is_err());
    let range = Overlay {
        bypasses: vec![("left-pad".into(), "1.x".into(), "why".into())],
        ..Overlay::default()
    };
    assert!(enforce().layered(&range, Invocation::Interactive).is_err());
}

#[test]
fn tally_reports_rules_run_held_back_warned_and_bypasses() {
    use tapid_policy::release_age::Tally;
    let policy = policy(serde_json::json!({
        "mode":"warn",
        "exceptions":[{"package":"left-pad","version":"1.3.0","reason":"reviewed","expires":NOW + 5}]
    }));
    let mut tally = Tally::default();
    let mut record = |package: &'static str, version: &'static str, at: Option<i64>, fix: bool| {
        let candidate = Candidate {
            package,
            version,
            published_at: at,
            lowest_fixed_versions: if fix { &["3.0.1"] } else { &[] },
        };
        tally.record(&candidate, &policy.evaluate(&candidate, NOW));
    };
    record("left-pad", "1.3.0", Some(NOW), false); // exception
    record("right-pad", "2.0.0", Some(NOW), false); // warned
    record("right-pad", "1.0.0", Some(NOW - 9 * DAY as i64), false); // old enough
    record("secure", "3.0.1", Some(NOW), true); // fast path
    record("mystery", "1.0.0", None, false); // unknown, warned
    let report = serde_json::to_value(policy.report(&tally)).unwrap();
    assert_eq!(report["rule"], "release-age");
    assert_eq!(report["mode"], "warn");
    assert_eq!(report["cooldown_seconds"], DAY);
    assert_eq!(report["evaluated"], 5);
    assert_eq!(report["held_back"], 0);
    assert_eq!(report["warned"].as_array().unwrap().len(), 2);
    assert_eq!(report["bypasses"][0]["reason"], "reviewed");
    assert_eq!(report["bypasses"][0]["source"], "policy_file");
    assert_eq!(report["fast_path"][0]["package"], "secure");
    assert_eq!(report["warned"][1]["code"], "POLICY_RELEASE_AGE_UNKNOWN");
}

#[test]
fn enforce_counts_held_back_candidates_without_listing_every_one() {
    use tapid_policy::release_age::Tally;
    let policy = enforce();
    let mut tally = Tally::default();
    for index in 0..500 {
        let version = format!("1.0.{index}");
        let candidate = Candidate {
            package: "busy",
            version: &version,
            published_at: Some(NOW),
            lowest_fixed_versions: &[],
        };
        tally.record(&candidate, &policy.evaluate(&candidate, NOW));
    }
    let report = serde_json::to_value(policy.report(&tally)).unwrap();
    assert_eq!(report["held_back"], 500);
    assert!(report["rejected"].as_array().unwrap().len() <= 100);
    assert_eq!(
        report["omitted"],
        500 - report["rejected"].as_array().unwrap().len() as u64
    );
}

#[test]
fn flags_may_enable_a_rule_the_project_did_not_commit_even_unattended() {
    let overlay = Overlay {
        mode: Some(RuleMode::Enforce),
        cooldown_seconds: Some(3_600),
        ..Overlay::default()
    };
    let layered = ReleaseAgePolicy::disabled()
        .layered(&overlay, Invocation::Unattended)
        .unwrap();
    assert!(layered.runs());
    assert_eq!(layered.cooldown_seconds(), 3_600);
}
