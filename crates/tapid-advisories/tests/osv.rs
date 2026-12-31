use tapid_advisories::{OsvSnapshot, SnapshotError};
use tapid_protocol::{ReportClassification, ReportState};
use tapid_test_support::TempProject;

const LODASH: &str = r#"{"schema_version":"1.9.0","id":"GHSA-35jh-r3h4-6jhm","modified":"2026-10-17T02:55:38.085813876Z",
"summary":"Command Injection in lodash","affected":[
 {"package":{"name":"lodash","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]},
 {"package":{"name":"lodash.template","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"last_affected":"4.5.0"}]}]},
 {"package":{"name":"lodash-rails","ecosystem":"RubyGems"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}],
"database_specific":{"severity":"HIGH"}}"#;

const MALWARE: &str = r#"{"id":"MAL-2025-1","modified":"2025-02-03T18:56:55.297056Z","summary":"Malicious code in 029testnpm (npm)",
"affected":[{"package":{"name":"029testnpm","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}],"versions":["1.0.0"]}]}"#;

fn snapshot(records: &[(&str, &str)]) -> (TempProject, OsvSnapshot) {
    let dir = TempProject::new("osv").unwrap();
    for (name, body) in records {
        dir.write(name, body.as_bytes()).unwrap();
    }
    let snapshot = OsvSnapshot::from_dir(dir.path()).unwrap();
    (dir, snapshot)
}

#[test]
fn fixed_range_matches_versions_before_the_fix_only() {
    let (_dir, db) = snapshot(&[("GHSA-35jh-r3h4-6jhm.json", LODASH)]);
    let hit = db.check("lodash", "4.17.20");
    assert!(hit.limitations.is_empty());
    assert_eq!(hit.findings.len(), 1);
    let finding = &hit.findings[0];
    assert_eq!(finding.id, "GHSA-35jh-r3h4-6jhm");
    assert_eq!(finding.revision, "2026-10-17T02:55:38.085813876Z");
    assert_eq!(finding.classification, ReportClassification::Advisory);
    assert_eq!(finding.state, ReportState::Active);
    assert_eq!(finding.severity.as_deref(), Some("high"));
    assert_eq!(finding.fixes[0].version, "4.17.21");
    assert!(db.check("lodash", "4.17.21").findings.is_empty());
    assert!(db.check("lodash", "5.0.0").findings.is_empty());
    assert_eq!(db.check("lodash", "1.0.0-beta.1").findings.len(), 1);
}

#[test]
fn last_affected_is_inclusive_and_other_ecosystems_are_ignored() {
    let (_dir, db) = snapshot(&[("a.json", LODASH)]);
    assert_eq!(db.check("lodash.template", "4.5.0").findings.len(), 1);
    assert!(db.check("lodash.template", "4.5.1").findings.is_empty());
    assert!(db.check("lodash-rails", "1.0.0").findings.is_empty());
    assert!(db.check("unrelated", "1.0.0").findings.is_empty());
}

#[test]
fn malware_ids_are_classified_as_reported_malware() {
    let (_dir, db) = snapshot(&[("MAL-2025-1.json", MALWARE)]);
    let hit = db.check("029testnpm", "1.0.0");
    assert_eq!(
        hit.findings[0].classification,
        ReportClassification::ReportedMalware
    );
    // No database severity: unknown, which policy never treats as below a threshold.
    assert_eq!(hit.findings[0].severity, None);
    assert!(hit.findings[0].fixes.is_empty());
}

#[test]
fn github_reviewed_malware_is_classified_by_cwe_or_alias() {
    let by_cwe = r#"{"id":"GHSA-mh6f-8j2x-4483","modified":"2024-01-01T00:00:00Z","summary":"s",
      "affected":[{"package":{"name":"event-stream","ecosystem":"npm"},"versions":["3.3.6"]}],
      "database_specific":{"cwe_ids":["CWE-506"],"severity":"CRITICAL"}}"#;
    let by_alias = r#"{"id":"GHSA-aaaa","aliases":["MAL-2024-9"],"modified":"2024-01-01T00:00:00Z","summary":"s",
      "affected":[{"package":{"name":"b","ecosystem":"npm"},"versions":["1.0.0"]}]}"#;
    let (_dir, db) = snapshot(&[("a.json", by_cwe), ("b.json", by_alias)]);
    for (name, version) in [("event-stream", "3.3.6"), ("b", "1.0.0")] {
        assert_eq!(
            db.check(name, version).findings[0].classification,
            ReportClassification::ReportedMalware
        );
    }
}

#[test]
fn explicit_versions_match_without_a_range() {
    let record = r#"{"id":"GHSA-xxxx","modified":"2024-01-01T00:00:00Z","summary":"s",
      "affected":[{"package":{"name":"left-pad","ecosystem":"npm"},"versions":["1.1.0","1.2.0"]}]}"#;
    let (_dir, db) = snapshot(&[("x.json", record)]);
    assert_eq!(db.check("left-pad", "1.2.0").findings.len(), 1);
    assert!(db.check("left-pad", "1.1.1").findings.is_empty());
}

#[test]
fn withdrawn_records_are_reported_but_inactive() {
    let record = r#"{"id":"GHSA-wwww","modified":"2024-01-01T00:00:00Z","withdrawn":"2024-02-01T00:00:00Z","summary":"s",
      "affected":[{"package":{"name":"a","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}"#;
    let (_dir, db) = snapshot(&[("w.json", record)]);
    assert_eq!(
        db.check("a", "1.0.0").findings[0].state,
        ReportState::Withdrawn
    );
}

#[test]
fn unsupported_range_types_make_the_result_partial_not_clean() {
    let record = r#"{"id":"GHSA-gggg","modified":"2024-01-01T00:00:00Z","summary":"s",
      "affected":[{"package":{"name":"a","ecosystem":"npm"},"ranges":[{"type":"GIT","repo":"r","events":[{"introduced":"abc"}]}]}]}"#;
    let (_dir, db) = snapshot(&[("g.json", record)]);
    let hit = db.check("a", "1.0.0");
    assert!(hit.findings.is_empty());
    assert_eq!(hit.limitations.len(), 1);
}

#[test]
fn unparseable_package_versions_are_a_limitation() {
    let (_dir, db) = snapshot(&[("a.json", LODASH)]);
    let hit = db.check("lodash", "not-a-version");
    assert!(hit.findings.is_empty());
    assert_eq!(hit.limitations.len(), 1);
}

#[test]
fn snapshot_identity_is_a_content_digest_and_newest_record_time() {
    let (_a, first) = snapshot(&[("a.json", LODASH), ("b.json", MALWARE)]);
    let (_b, same) = snapshot(&[("a.json", LODASH), ("b.json", MALWARE)]);
    let (_c, other) = snapshot(&[("a.json", LODASH)]);
    assert!(first.digest().starts_with("sha256-"));
    assert_eq!(first.digest(), same.digest());
    assert_ne!(first.digest(), other.digest());
    assert_eq!(first.records(), 2);
    // 2026-10-17T02:55:38Z
    assert_eq!(first.newest_modified(), Some(1_792_205_738));
}

#[test]
fn malformed_records_fail_closed() {
    let dir = TempProject::new("osv-bad").unwrap();
    dir.write("bad.json", b"{not json").unwrap();
    assert!(matches!(
        OsvSnapshot::from_dir(dir.path()),
        Err(SnapshotError::InvalidRecord(name)) if name == "bad.json"
    ));
}

#[test]
fn empty_or_missing_snapshots_are_rejected() {
    let dir = TempProject::new("osv-empty").unwrap();
    assert!(matches!(
        OsvSnapshot::from_dir(dir.path()),
        Err(SnapshotError::Empty)
    ));
    assert!(matches!(
        OsvSnapshot::from_dir(&dir.path().join("missing")),
        Err(SnapshotError::Unreadable)
    ));
}

#[test]
fn untrusted_summaries_are_sanitized_and_bounded() {
    let long = "x".repeat(5000);
    let record = format!(
        r#"{{"id":"GHSA-ssss","modified":"2024-01-01T00:00:00Z","summary":"bad\u001b[31m{long}",
          "affected":[{{"package":{{"name":"a","ecosystem":"npm"}},"versions":["1.0.0"]}}]}}"#
    );
    let (_dir, db) = snapshot(&[("s.json", &record)]);
    let summary = &db.check("a", "1.0.0").findings[0].summary;
    assert!(!summary.chars().any(char::is_control));
    assert!(summary.len() <= 4096);
}

#[test]
fn bounds_compare_by_semver_precedence_ignoring_build_metadata() {
    let record = r#"{"id":"GHSA-bbbb","modified":"2024-01-01T00:00:00Z","summary":"s",
      "affected":[{"package":{"name":"a","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"1.0.0+vendor"},{"fixed":"2.0.0+vendor"}]}]}]}"#;
    let (_dir, db) = snapshot(&[("b.json", record)]);
    assert_eq!(db.check("a", "1.0.0").findings.len(), 1);
    assert_eq!(db.check("a", "1.5.0+local").findings.len(), 1);
    assert!(db.check("a", "2.0.0").findings.is_empty());
    assert!(db.check("a", "0.9.0").findings.is_empty());
}

#[test]
fn a_shared_fix_clears_every_advisory_in_semver_order() {
    let record = |id: &str, events: &str| {
        format!(
            r#"{{"id":"{id}","modified":"2026-01-01T00:00:00Z","summary":"s","affected":[{{"package":{{"name":"p","ecosystem":"npm"}},"ranges":[{{"type":"SEMVER","events":[{events}]}}]}}]}}"#
        )
    };
    let first = record("GHSA-1", r#"{"introduced":"0"},{"fixed":"1.9.0"}"#);
    let second = record("GHSA-2", r#"{"introduced":"0"},{"fixed":"1.10.0"}"#);
    let again = record(
        "GHSA-3",
        r#"{"introduced":"0"},{"fixed":"1.8.0"},{"introduced":"1.10.0"},{"fixed":"1.11.0"}"#,
    );
    let (_dir, db) = snapshot(&[("1.json", &first), ("2.json", &second)]);
    assert_eq!(db.shared_fix("p", "1.0.0").as_deref(), Some("1.10.0"));
    assert_eq!(db.shared_fix("p", "1.10.0"), None);
    // 1.10.0 fixes the first two, but the third report covers it again.
    let (_dir, db) = snapshot(&[("1.json", &first), ("2.json", &second), ("3.json", &again)]);
    assert_eq!(db.shared_fix("p", "1.0.0").as_deref(), Some("1.11.0"));
    assert_eq!(
        db.check("p", "1.0.0").findings[2]
            .fixes
            .iter()
            .map(|fix| fix.version.as_str())
            .collect::<Vec<_>>(),
        ["1.8.0", "1.11.0"]
    );
    // The only fix of the installed version is itself covered by a later report.
    let later = record("GHSA-5", r#"{"introduced":"1.9.0"},{"fixed":"2.0.0"}"#);
    let (_dir, db) = snapshot(&[("1.json", &first), ("5.json", &later)]);
    assert_eq!(db.shared_fix("p", "1.0.0").as_deref(), Some("2.0.0"));
    let unfixed = record("GHSA-4", r#"{"introduced":"0"}"#);
    let (_dir, db) = snapshot(&[("1.json", &first), ("4.json", &unfixed)]);
    assert_eq!(db.shared_fix("p", "1.0.0"), None);
}

fn reviewed(id: &str, extra: &str, affected: &str) -> String {
    format!(
        r#"{{"id":"{id}","modified":"2026-01-02T00:00:00Z","summary":"s",{extra}"affected":[{affected}],
          "database_specific":{{"severity":"CRITICAL","github_reviewed":true,"github_reviewed_at":"2026-01-01T00:00:00Z"}}}}"#
    )
}

fn range(events: &str) -> String {
    format!(
        r#"{{"package":{{"name":"p","ecosystem":"npm"}},"ranges":[{{"type":"SEMVER","events":[{events}]}}]}}"#
    )
}

#[test]
fn a_reviewed_advisory_names_the_lowest_fix_of_the_release_line_in_use() {
    let lines = [
        range(r#"{"introduced":"15.0.0"},{"fixed":"15.0.5"}"#),
        range(r#"{"introduced":"16.0.0"},{"fixed":"16.0.7"}"#),
    ]
    .join(",");
    let (_dir, db) = snapshot(&[("1.json", &reviewed("GHSA-1", "", &lines))]);
    let fixes = db.reviewed_fixes("p", "16.0.6");
    assert_eq!(fixes.len(), 1);
    assert_eq!(fixes[0].advisory, "GHSA-1");
    assert_eq!(fixes[0].version, "16.0.7");
    assert_eq!(fixes[0].severity.as_deref(), Some("critical"));
    assert_eq!(fixes[0].reviewed_at, 1_767_225_600);
    assert_eq!(db.reviewed_fixes("p", "15.0.4")[0].version, "15.0.5");
    for unaffected in ["14.0.0", "15.0.5", "16.0.7"] {
        assert!(db.reviewed_fixes("p", unaffected).is_empty());
    }
    assert!(db.reviewed_fixes("other", "16.0.6").is_empty());
}

#[test]
fn a_listed_fix_that_the_same_advisory_still_covers_is_passed_over() {
    let entries = [
        range(r#"{"introduced":"0"},{"fixed":"1.0.1"}"#),
        range(r#"{"introduced":"1.0.0"},{"fixed":"1.0.3"}"#),
    ]
    .join(",");
    let (_dir, db) = snapshot(&[("1.json", &reviewed("GHSA-1", "", &entries))]);
    assert_eq!(db.reviewed_fixes("p", "1.0.0")[0].version, "1.0.3");
}

#[test]
fn only_active_complete_github_reviewed_vulnerabilities_name_a_fix() {
    let fixed = range(r#"{"introduced":"0"},{"fixed":"1.0.1"}"#);
    let good = reviewed("GHSA-1", "", &fixed);
    let (_dir, db) = snapshot(&[("1.json", &good)]);
    assert_eq!(db.reviewed_fixes("p", "1.0.0").len(), 1);
    let unusable = [
        // Someone else's database claiming a GitHub review.
        reviewed("OTHER-1", "", &fixed),
        good.replace(r#""github_reviewed":true"#, r#""github_reviewed":false"#),
        good.replace(r#""github_reviewed":true"#, r#""github_reviewed":"true""#),
        good.replace(r#","github_reviewed_at":"2026-01-01T00:00:00Z""#, ""),
        good.replace("2026-01-01T00:00:00Z", "yesterday"),
        reviewed("GHSA-1", r#""withdrawn":"2026-01-02T00:00:00Z","#, &fixed),
        reviewed("GHSA-1", r#""aliases":["MAL-2026-1"],"#, &fixed),
        good.replace(r#""severity""#, r#""cwe_ids":["CWE-506"],"severity""#),
        // No fix, or a range this crate cannot evaluate.
        reviewed("GHSA-1", "", &range(r#"{"introduced":"0"}"#)),
        reviewed(
            "GHSA-1",
            "",
            &range(r#"{"introduced":"0"},{"last_affected":"1.0.0"}"#),
        ),
        reviewed(
            "GHSA-1",
            "",
            &format!("{fixed},{}", fixed.replace("SEMVER", "GIT")),
        ),
    ];
    for record in unusable {
        let (_dir, db) = snapshot(&[("1.json", &record)]);
        assert!(db.reviewed_fixes("p", "1.0.0").is_empty(), "{record}");
    }
}
