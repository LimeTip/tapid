use tapid_policy::RuleMode;
use tapid_policy::release_age::{
    BypassSource, Candidate, Invocation, Overlay, ReleaseAgePolicy, ReviewedFix, SecurityFixes,
    Verdict,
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
        reviewed_fixes: &[],
        times_unavailable: false,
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
fn unknown_or_future_publication_time_fails_closed_when_denied() {
    let policy = policy(serde_json::json!({"mode":"enforce","unknown-publication-time":"deny"}));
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
            reviewed_fixes: &[],
            times_unavailable: false,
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
    assert_eq!(report["warned"].as_array().unwrap().len(), 1);
    assert_eq!(report["unchecked_count"], 1);
    assert_eq!(report["bypasses"][0]["reason"], "reviewed");
    assert_eq!(report["bypasses"][0]["source"], "policy_file");
    assert_eq!(report["fast_path"][0]["package"], "secure");
    assert_eq!(report["unchecked"][0]["code"], "POLICY_RELEASE_AGE_UNKNOWN");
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
            reviewed_fixes: &[],
            times_unavailable: false,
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
fn built_in_default_enforces_a_24_hour_cooldown_and_reports_its_source() {
    use tapid_policy::release_age::{PolicySource, UnknownTime};
    let policy = ReleaseAgePolicy::built_in();
    assert!(policy.runs());
    assert_eq!(policy.mode(), RuleMode::Enforce);
    assert_eq!(policy.cooldown_seconds(), DAY);
    assert_eq!(policy.source(), PolicySource::Default);
    assert_eq!(policy.unknown_publication_time(), UnknownTime::Report);
    assert!(policy.validate().is_ok());
    assert!(matches!(
        policy.evaluate(&candidate(Some(NOW)), NOW),
        Verdict::Rejected { .. }
    ));
    // A committed section is reported as the project's own.
    assert_eq!(enforce().source(), PolicySource::ProjectFile);
}

#[test]
fn built_in_default_cannot_be_weakened_by_unattended_flags() {
    for overlay in [
        Overlay {
            mode: Some(RuleMode::Off),
            ..Overlay::default()
        },
        Overlay {
            mode: Some(RuleMode::Warn),
            ..Overlay::default()
        },
        Overlay {
            cooldown_seconds: Some(60),
            ..Overlay::default()
        },
    ] {
        assert!(
            ReleaseAgePolicy::built_in()
                .layered(&overlay, Invocation::Unattended)
                .is_err()
        );
    }
    // Raising the cooldown is a tightening and still allowed.
    let raised = Overlay {
        cooldown_seconds: Some(7 * DAY),
        ..Overlay::default()
    };
    assert_eq!(
        ReleaseAgePolicy::built_in()
            .layered(&raised, Invocation::Unattended)
            .unwrap()
            .cooldown_seconds(),
        7 * DAY
    );
}

#[test]
fn unknown_publication_time_is_reported_by_default_and_denied_on_request() {
    // Default: allowed, but never silently. The verdict says it was not checked.
    assert!(matches!(
        enforce().evaluate(&candidate(None), NOW),
        Verdict::Unchecked
    ));
    let deny = policy(serde_json::json!({"mode":"enforce","unknown-publication-time":"deny"}));
    assert!(matches!(
        deny.evaluate(&candidate(None), NOW),
        Verdict::Rejected { code, .. } if code == "POLICY_RELEASE_AGE_UNKNOWN"
    ));
    let warn_deny = policy(serde_json::json!({"mode":"warn","unknown-publication-time":"deny"}));
    assert!(matches!(
        warn_deny.evaluate(&candidate(None), NOW),
        Verdict::Warned { .. }
    ));
    // A known old time is never unchecked, and off evaluates nothing.
    assert!(matches!(
        enforce().evaluate(&candidate(Some(NOW - 2 * DAY as i64)), NOW),
        Verdict::Allowed { .. }
    ));
    let off = policy(serde_json::json!({"mode":"off"}));
    assert!(matches!(
        off.evaluate(&candidate(None), NOW),
        Verdict::Skipped
    ));
    assert!(
        serde_json::from_value::<ReleaseAgePolicy>(
            serde_json::json!({"mode":"enforce","unknown-publication-time":"allow"})
        )
        .is_err()
    );
}

#[test]
fn unchecked_and_locked_candidates_are_counted_in_the_report() {
    use tapid_policy::release_age::Tally;
    let policy = ReleaseAgePolicy::built_in();
    let mut tally = Tally::default();
    for version in ["1.0.0", "1.0.1"] {
        let c = Candidate {
            package: "@jsr/std__path",
            version,
            published_at: None,
            lowest_fixed_versions: &[],
            reviewed_fixes: &[],
            times_unavailable: false,
        };
        tally.record(&c, &policy.evaluate(&c, NOW));
    }
    tally.record_locked();
    let report = serde_json::to_value(policy.report(&tally)).unwrap();
    assert_eq!(report["source"], "default");
    assert_eq!(report["unchecked_count"], 2);
    assert_eq!(report["unchecked"][0]["package"], "@jsr/std__path");
    assert_eq!(report["kept_locked"], 1);
    assert_eq!(report["held_back"], 0);
    assert_eq!(report["unknown_publication_time"], "report");
}

fn finding_result(
    registry: &str,
    name: &str,
    version: &str,
    state: &str,
    fixes: &[&str],
) -> tapid_protocol::SecurityResultV2 {
    serde_json::from_value(serde_json::json!({
        "version":"2",
        "request":{"version":"2","subject":{"package":{"registry":registry,"name":name,"version":version},
            "requestedName":name,"placement":"node_modules/x","peers":{},
            "platform":{"os":"linux","cpu":"x64","libc":null}},
            "check":{"kind":"advisory"},"coverage":["advisory"],"audience":{"visibility":"public"}},
        "issuer":"issuer","sequence":1,"status":"findings","scanner":"s","scannerVersion":"1",
        "ruleVersion":"1","scope":"package_version","coverage":["advisory"],"sourceRevision":"r",
        "checkedAt":1,"issuedAt":1,"expiresAt":2,
        "findings":[{"id":"ADV-1","revision":"1","classification":"advisory","state":state,
            "summary":"s","severity":"high","fixes":fixes.iter().map(|v| serde_json::json!({"version":v})).collect::<Vec<_>>()}],
        "limitations":[]
    })).expect("fixture result")
}

#[test]
fn fix_index_names_exact_fixed_versions_per_origin_and_ignores_withdrawn_findings() {
    use tapid_policy::release_age::FixIndex;
    let npm = "https://registry.npmjs.org";
    let mut index = FixIndex::default();
    assert!(index.is_empty());
    index.add_result(&finding_result(
        npm,
        "left-pad",
        "1.2.0",
        "active",
        &["1.2.4", "2.0.1"],
    ));
    index.add_result(&finding_result(
        npm,
        "right-pad",
        "1.0.0",
        "withdrawn",
        &["1.0.1"],
    ));
    index.add_result(&finding_result(
        "https://npm.example",
        "left-pad",
        "1.2.0",
        "active",
        &["9.9.9"],
    ));
    assert_eq!(index.versions(npm, "left-pad"), ["1.2.4", "2.0.1"]);
    assert!(index.versions(npm, "right-pad").is_empty());
    assert_eq!(index.versions("https://npm.example", "left-pad"), ["9.9.9"]);
}

#[test]
fn fix_index_feeds_the_fast_path_for_the_exact_fix_only() {
    use tapid_policy::release_age::FixIndex;
    let npm = "https://registry.npmjs.org";
    let mut index = FixIndex::default();
    index.add_result(&finding_result(
        npm,
        "left-pad",
        "1.2.0",
        "active",
        &["1.2.4"],
    ));
    let fixed = index.versions(npm, "left-pad");
    let policy = enforce();
    let mut fix = candidate(Some(NOW - 60));
    fix.package = "left-pad";
    fix.version = "1.2.4";
    fix.lowest_fixed_versions = &fixed;
    assert!(matches!(
        policy.evaluate(&fix, NOW),
        Verdict::Allowed {
            fast_path: true,
            ..
        }
    ));
    // A release published after the fix, inside the same advisory range, still waits.
    fix.version = "1.2.5";
    assert!(matches!(
        policy.evaluate(&fix, NOW),
        Verdict::Rejected { .. }
    ));
}

#[test]
fn times_that_exist_but_could_not_be_fetched_are_held_back_not_allowed_as_unknown() {
    // The default lets a registry that sends no times through as unchecked. Times that
    // exist but were not fetched can be provoked by a publisher, so they are not.
    let policy = ReleaseAgePolicy::built_in();
    let mut candidate = candidate(None);
    candidate.times_unavailable = true;
    assert_eq!(
        policy.evaluate(&candidate, NOW),
        Verdict::Rejected {
            code: "POLICY_RELEASE_AGE_TIMES_UNAVAILABLE"
        }
    );
    let mut tally = tapid_policy::release_age::Tally::default();
    tally.record(&candidate, &policy.evaluate(&candidate, NOW));
    let report = serde_json::to_value(policy.report(&tally)).unwrap();
    assert_eq!(report["times_unavailable_count"], 1);
    assert_eq!(report["held_back"], 1);
    assert_eq!(report["unchecked_count"], 0);
    assert_eq!(
        report["rejected"][0]["code"],
        "POLICY_RELEASE_AGE_TIMES_UNAVAILABLE"
    );

    // Warn mode keeps it and says so; an unexpired exception still allows it.
    let warn = ReleaseAgePolicy::built_in()
        .layered(
            &Overlay {
                mode: Some(RuleMode::Warn),
                ..Overlay::default()
            },
            Invocation::Interactive,
        )
        .unwrap();
    assert!(matches!(
        warn.evaluate(&candidate, NOW),
        Verdict::Warned { .. }
    ));
}

fn reviewed(version: &str, severity: &str, reviewed_at: i64) -> ReviewedFix {
    ReviewedFix {
        advisory: "GHSA-1".into(),
        severity: Some(severity.into()),
        affected_version: "1.2.9".into(),
        version: version.into(),
        reviewed_at,
    }
}

#[test]
fn a_reviewed_advisory_releases_its_exact_fix_and_the_report_says_why() {
    let policy = ReleaseAgePolicy::built_in();
    let published = NOW - 3_600;
    for severity in ["high", "critical"] {
        let claims = [reviewed("1.3.0", severity, published)];
        let mut fix = candidate(Some(published));
        fix.reviewed_fixes = &claims;
        let verdict = policy.evaluate(&fix, NOW);
        assert!(matches!(
            verdict,
            Verdict::Allowed {
                fast_path: true,
                bypass: None
            }
        ));
        // The version is held back until the advisories have been read.
        let mut tally = tapid_policy::release_age::Tally::default();
        let mut unread = fix;
        unread.reviewed_fixes = &[];
        tally.record(&unread, &policy.evaluate(&unread, NOW));
        tally.revise_rejected(&fix, &verdict);
        let report = serde_json::to_value(policy.report(&tally)).unwrap();
        assert_eq!(report["held_back"], 0);
        assert_eq!(report["evaluated"], 1);
        assert_eq!(report["rejected"], serde_json::json!([]));
        assert_eq!(report["omitted"], 0);
        assert_eq!(report["security_fixes"], "release");
        assert_eq!(report["fast_path"][0]["version"], fix.version);
        assert_eq!(report["released_fixes"][0]["affected_version"], "1.2.9");
        assert_eq!(report["released_fixes"][0]["advisories"][0], "GHSA-1");
    }
}

#[test]
fn an_advisory_releases_nothing_when_any_condition_is_missing() {
    let published = NOW - 3_600;
    let version = candidate(None).version;
    let mut unknown_severity = reviewed(version, "high", published);
    unknown_severity.severity = None;
    let rejected = [
        // The attack: the fixed version was announced before anyone published it.
        (
            reviewed(version, "critical", published - 1),
            Some(published),
        ),
        // A release after the fix, inside the same "fixed in X and later" range.
        (reviewed("1.2.10", "critical", NOW), Some(published)),
        (reviewed(version, "moderate", NOW), Some(published)),
        (reviewed(version, "low", NOW), Some(published)),
        (unknown_severity, Some(published)),
        // Without a publication time the order cannot be shown.
        (reviewed(version, "critical", NOW), None),
    ];
    let policy = policy(serde_json::json!({"mode":"enforce","unknown-publication-time":"deny"}));
    for (claim, published_at) in rejected {
        let claims = [claim];
        let mut held = candidate(published_at);
        held.reviewed_fixes = &claims;
        assert!(
            matches!(policy.evaluate(&held, NOW), Verdict::Rejected { .. }),
            "{claims:?}"
        );
    }
}

#[test]
fn a_project_can_make_security_fixes_wait() {
    let policy = policy(serde_json::json!({"mode":"enforce","security-fixes":"wait"}));
    assert_eq!(policy.security_fixes(), SecurityFixes::Wait);
    let mut fix = candidate(Some(NOW - 60));
    let claims = [reviewed(fix.version, "critical", NOW)];
    fix.reviewed_fixes = &claims;
    assert!(matches!(
        policy.evaluate(&fix, NOW),
        Verdict::Rejected { .. }
    ));
    // Authenticated evidence is a separate door and stays open.
    let fixed = [fix.version];
    fix.lowest_fixed_versions = &fixed;
    assert!(matches!(
        policy.evaluate(&fix, NOW),
        Verdict::Allowed {
            fast_path: true,
            ..
        }
    ));
    assert!(
        serde_json::from_value::<ReleaseAgePolicy>(
            serde_json::json!({"mode":"enforce","security-fixes":"yes"})
        )
        .is_err()
    );
}
