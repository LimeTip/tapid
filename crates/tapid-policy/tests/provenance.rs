use tapid_policy::RuleMode;
use tapid_policy::provenance::{Candidate, Overlay, Prior, ProvenancePolicy, Tally, Verdict};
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
