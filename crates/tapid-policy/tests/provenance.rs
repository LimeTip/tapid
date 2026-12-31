use tapid_policy::RuleMode;
use tapid_policy::provenance::{
    Candidate, Overlay, Prior, ProvenancePolicy, SourceCheck, Tally, Verdict, Window,
};
use tapid_policy::release_age::{BypassSource, Invocation};

const NOW: i64 = 1_800_000_000;

fn policy(value: serde_json::Value) -> ProvenancePolicy {
    let policy: ProvenancePolicy = serde_json::from_value(value).unwrap();
    policy.validate().unwrap();
    policy
}

fn downgraded() -> Candidate<'static> {
    Candidate {
        package: "left-pad",
        version: "1.3.1",
        // Published a minute ago: inside any window.
        published_at: Some(NOW - 60),
        attested: false,
        prior: Prior::Attested("1.3.0"),
    }
}

#[test]
fn built_in_rule_enforces_and_reports_its_source() {
    let policy = ProvenancePolicy::built_in();
    assert_eq!(policy.mode(), RuleMode::Enforce);
    assert_eq!(serde_json::to_value(policy.source()).unwrap(), "default");
    assert_eq!(policy.evaluate(&downgraded(), NOW), Verdict::Rejected);
}

#[test]
fn only_a_missing_attestation_after_an_attested_version_is_held_back() {
    let policy = ProvenancePolicy::built_in();
    let attested = Candidate {
        attested: true,
        ..downgraded()
    };
    let never_attested = Candidate {
        prior: Prior::None,
        ..downgraded()
    };
    assert_eq!(
        policy.evaluate(&attested, NOW),
        Verdict::Allowed { bypass: None }
    );
    assert_eq!(
        policy.evaluate(&never_attested, NOW),
        Verdict::Allowed { bypass: None }
    );
}

#[test]
fn warn_reports_and_off_does_not_run() {
    let warn = policy(serde_json::json!({"mode": "warn"}));
    assert_eq!(warn.evaluate(&downgraded(), NOW), Verdict::Warned);
    let off = policy(serde_json::json!({"mode": "off"}));
    assert_eq!(off.evaluate(&downgraded(), NOW), Verdict::Skipped);
    assert!(!off.runs());
}

#[test]
fn undecidable_order_is_reported_not_passed_silently() {
    let policy = ProvenancePolicy::built_in();
    let unordered = Candidate {
        prior: Prior::Unordered,
        ..downgraded()
    };
    assert_eq!(policy.evaluate(&unordered, NOW), Verdict::Unchecked);
    let mut tally = Tally::default();
    tally.record(&unordered, &Verdict::Unchecked);
    let report = serde_json::to_value(policy.report(&tally)).unwrap();
    assert_eq!(report["unchecked_count"], 1);
    assert_eq!(report["unchecked"][0]["code"], "PROVENANCE_DOWNGRADE");
}

#[test]
fn exception_names_one_exact_version_and_expires() {
    let policy = policy(serde_json::json!({
        "mode": "enforce",
        "exceptions": [{"package": "left-pad", "version": "1.3.1", "reason": "manual hotfix", "expires": NOW + 10}]
    }));
    let Verdict::Allowed {
        bypass: Some(bypass),
    } = policy.evaluate(&downgraded(), NOW)
    else {
        panic!("exception should allow");
    };
    assert_eq!(bypass.source, BypassSource::PolicyFile);
    assert_eq!(bypass.reason, "manual hotfix");
    assert_eq!(policy.evaluate(&downgraded(), NOW + 10), Verdict::Rejected);
    let other = Candidate {
        version: "1.3.2",
        ..downgraded()
    };
    assert_eq!(policy.evaluate(&other, NOW), Verdict::Rejected);
}

#[test]
fn exceptions_must_be_exact_with_a_bounded_reason() {
    for bad in [
        serde_json::json!({"package": "a", "version": "^1.0.0", "reason": "x", "expires": 1}),
        serde_json::json!({"package": "a", "version": "1.0.0", "reason": "", "expires": 1}),
        serde_json::json!({"package": "a", "version": "1.0.0", "reason": "x".repeat(257), "expires": 1}),
    ] {
        let policy: ProvenancePolicy =
            serde_json::from_value(serde_json::json!({"mode": "enforce", "exceptions": [bad]}))
                .unwrap();
        assert!(policy.validate().is_err());
    }
}

#[test]
fn unattended_runs_cannot_weaken_but_can_tighten() {
    let base = policy(serde_json::json!({"mode": "warn"}));
    let relax = Overlay {
        mode: Some(RuleMode::Off),
        ..Overlay::default()
    };
    assert!(base.layered(&relax, Invocation::Unattended).is_err());
    assert!(base.layered(&relax, Invocation::Interactive).is_ok());
    let bypass = Overlay {
        bypasses: vec![("left-pad".into(), "1.3.1".into(), "urgent".into())],
        ..Overlay::default()
    };
    assert!(base.layered(&bypass, Invocation::Unattended).is_err());
    let tighten = Overlay {
        mode: Some(RuleMode::Enforce),
        ..Overlay::default()
    };
    let layered = base.layered(&tighten, Invocation::Unattended).unwrap();
    assert_eq!(layered.mode(), RuleMode::Enforce);
}

#[test]
fn interactive_flag_bypass_is_reported_with_its_source() {
    let layered = ProvenancePolicy::built_in()
        .layered(
            &Overlay {
                bypasses: vec![("left-pad".into(), "1.3.1".into(), "urgent".into())],
                ..Overlay::default()
            },
            Invocation::Interactive,
        )
        .unwrap();
    let verdict = layered.evaluate(&downgraded(), NOW);
    let mut tally = Tally::default();
    tally.record(&downgraded(), &verdict);
    let report = serde_json::to_value(layered.report(&tally)).unwrap();
    assert_eq!(report["bypasses"][0]["source"], "flag");
    assert_eq!(report["held_back"], 0);
}

#[test]
fn report_lists_held_back_versions_with_the_attested_predecessor() {
    let policy = ProvenancePolicy::built_in();
    let mut tally = Tally::default();
    tally.record(&downgraded(), &Verdict::Rejected);
    tally.record_locked();
    let report = serde_json::to_value(policy.report(&tally)).unwrap();
    assert_eq!(report["rule"], "provenance");
    assert_eq!(report["source"], "default");
    assert_eq!(report["held_back"], 1);
    assert_eq!(report["kept_locked"], 1);
    assert_eq!(report["rejected"][0]["attested_before"], "1.3.0");
}

const DAY: i64 = 86_400;

#[test]
fn the_default_window_is_thirty_days_and_old_downgrades_are_allowed_but_reported() {
    let policy = ProvenancePolicy::built_in();
    assert_eq!(policy.window(), Window::Seconds(30 * 86_400));
    let recent = Candidate {
        published_at: Some(NOW - 29 * DAY),
        ..downgraded()
    };
    let old = Candidate {
        published_at: Some(NOW - 30 * DAY),
        ..downgraded()
    };
    assert_eq!(policy.evaluate(&recent, NOW), Verdict::Rejected);
    assert_eq!(policy.evaluate(&old, NOW), Verdict::Aged);
    let mut tally = Tally::default();
    tally.record(&old, &Verdict::Aged);
    let report = serde_json::to_value(policy.report(&tally)).unwrap();
    assert_eq!(report["aged_count"], 1);
    assert_eq!(report["aged"][0]["version"], "1.3.1");
    assert_eq!(report["held_back"], 0);
    assert_eq!(report["window"], 30 * 86_400);
}

#[test]
fn always_keeps_the_strict_rule_and_a_future_time_counts_as_just_published() {
    let strict = policy(serde_json::json!({"mode": "enforce", "window": "always"}));
    let old = Candidate {
        published_at: Some(NOW - 900 * DAY),
        ..downgraded()
    };
    assert_eq!(strict.evaluate(&old, NOW), Verdict::Rejected);
    let report = serde_json::to_value(strict.report(&Tally::default())).unwrap();
    assert_eq!(report["window"], "always");
    let future = Candidate {
        published_at: Some(NOW + DAY),
        ..downgraded()
    };
    assert_eq!(
        ProvenancePolicy::built_in().evaluate(&future, NOW),
        Verdict::Rejected
    );
}

#[test]
fn the_window_must_be_a_bounded_number_or_always() {
    for bad in [serde_json::json!(0), serde_json::json!(366 * 86_400)] {
        let policy: ProvenancePolicy =
            serde_json::from_value(serde_json::json!({"mode": "enforce", "window": bad})).unwrap();
        assert!(policy.validate().is_err());
    }
    assert!(
        serde_json::from_value::<ProvenancePolicy>(
            serde_json::json!({"mode": "enforce", "window": "never"})
        )
        .is_err()
    );
}

#[test]
fn unattended_runs_cannot_shorten_the_window_but_can_lengthen_it() {
    let base = ProvenancePolicy::built_in();
    let shorter = Overlay {
        window: Some(Window::Seconds(DAY as u64)),
        ..Overlay::default()
    };
    assert!(base.layered(&shorter, Invocation::Unattended).is_err());
    assert!(base.layered(&shorter, Invocation::Interactive).is_ok());
    let always = Overlay {
        window: Some(Window::Always),
        ..Overlay::default()
    };
    let layered = base.layered(&always, Invocation::Unattended).unwrap();
    assert_eq!(layered.window(), Window::Always);
}

#[test]
fn a_held_back_report_says_plainly_that_an_older_version_is_used() {
    let policy = ProvenancePolicy::built_in();
    let mut tally = Tally::default();
    tally.record(&downgraded(), &Verdict::Rejected);
    let report = serde_json::to_value(policy.report(&tally)).unwrap();
    assert!(
        report["consequence"]
            .as_str()
            .unwrap()
            .contains("possibly an older one")
    );
    let quiet = serde_json::to_value(policy.report(&Tally::default())).unwrap();
    assert!(quiet["consequence"].is_null());
}

#[test]
fn a_version_past_the_window_is_aged_even_with_an_exception() {
    let policy = policy(serde_json::json!({
        "mode": "enforce",
        "window": 86_400,
        "exceptions": [{"package": "left-pad", "version": "1.3.1", "reason": "checked", "expires": NOW + 10 * 86_400}]
    }));
    let candidate = Candidate {
        published_at: Some(NOW - 3_600),
        ..downgraded()
    };
    // Within the window the exception applies; beyond it the version is simply aged.
    assert!(matches!(
        policy.evaluate(&candidate, NOW),
        Verdict::Allowed { bypass: Some(_) }
    ));
    let older = Candidate {
        published_at: Some(NOW - 2 * 86_400),
        ..downgraded()
    };
    assert_eq!(policy.evaluate(&older, NOW), Verdict::Aged);
}

fn attested() -> Candidate<'static> {
    Candidate {
        attested: true,
        published_at: Some(NOW - DAY),
        ..downgraded()
    }
}

const STRANGER: SourceCheck<'static> = SourceCheck::Unrelated {
    source: "https://github.com/stranger/left-pad",
    source_before: "https://github.com/owner/left-pad",
};

#[test]
fn a_recent_version_built_from_an_unrelated_source_is_held_back() {
    let built_in = ProvenancePolicy::built_in();
    assert_eq!(
        built_in.evaluate_source(&attested(), STRANGER, NOW),
        Verdict::Rejected
    );
    let warn = policy(serde_json::json!({"mode": "warn"}));
    assert_eq!(
        warn.evaluate_source(&attested(), STRANGER, NOW),
        Verdict::Warned
    );
    let excepted = policy(serde_json::json!({"mode": "enforce", "exceptions": [
        {"package": "left-pad", "version": "1.3.1", "reason": "moved", "expires": NOW + DAY}
    ]}));
    assert!(matches!(
        excepted.evaluate_source(&attested(), STRANGER, NOW),
        Verdict::Allowed { bypass: Some(_) }
    ));
    assert_eq!(
        built_in.evaluate_source(&attested(), SourceCheck::Related, NOW),
        Verdict::Allowed { bypass: None }
    );
    // An outage is reported; it does not stop the install.
    assert_eq!(
        built_in.evaluate_source(&attested(), SourceCheck::Unavailable("offline"), NOW),
        Verdict::Unchecked
    );
}

#[test]
fn sources_are_compared_only_where_the_rule_applies() {
    let built_in = ProvenancePolicy::built_in();
    assert!(built_in.compares_source(&attested(), NOW));
    for candidate in [
        downgraded(),
        Candidate {
            prior: Prior::None,
            ..attested()
        },
        Candidate {
            published_at: None,
            ..attested()
        },
        Candidate {
            published_at: Some(NOW - 31 * DAY),
            ..attested()
        },
    ] {
        assert!(!built_in.compares_source(&candidate, NOW), "{candidate:?}");
        assert_eq!(
            built_in.evaluate_source(&candidate, STRANGER, NOW),
            Verdict::Skipped
        );
    }
    let off = policy(serde_json::json!({"mode": "off"}));
    assert!(!off.compares_source(&attested(), NOW));
}

#[test]
fn a_source_finding_names_both_repositories_or_why_they_were_not_compared() {
    let policy = ProvenancePolicy::built_in();
    let mut tally = Tally::default();
    tally.record_source(&attested(), STRANGER, &Verdict::Rejected);
    tally.record_source(
        &attested(),
        SourceCheck::Unavailable("offline"),
        &Verdict::Unchecked,
    );
    tally.record_source(
        &attested(),
        SourceCheck::Related,
        &Verdict::Allowed { bypass: None },
    );
    let report = serde_json::to_value(policy.report(&tally)).unwrap();
    assert_eq!(report["held_back"], 1);
    assert_eq!(report["evaluated"], 0);
    let rejected = &report["rejected"][0];
    assert_eq!(rejected["code"], "PROVENANCE_SOURCE_CHANGED");
    assert_eq!(rejected["attested_before"], "1.3.0");
    assert_eq!(rejected["source"], "https://github.com/stranger/left-pad");
    assert_eq!(
        rejected["source_before"],
        "https://github.com/owner/left-pad"
    );
    assert_eq!(
        report["unchecked"][0]["code"],
        "PROVENANCE_SOURCE_UNCHECKED"
    );
    assert_eq!(report["unchecked"][0]["detail"], "offline");
}

#[test]
fn source_counts_stay_exact_beyond_the_listing_bound() {
    let policy = ProvenancePolicy::built_in();
    let mut tally = Tally::default();
    for _ in 0..150 {
        tally.record_source(&attested(), STRANGER, &Verdict::Rejected);
        tally.record_source(
            &attested(),
            SourceCheck::Unavailable("offline"),
            &Verdict::Unchecked,
        );
    }
    tally.record(&attested(), &Verdict::Rejected);
    let report = policy.report(&tally);
    assert_eq!(report.rejected.len(), 100);
    assert_eq!((report.held_back, report.source_held_back), (151, 150));
    assert_eq!(
        (report.unchecked_count, report.source_unchecked_count),
        (150, 150)
    );
}
