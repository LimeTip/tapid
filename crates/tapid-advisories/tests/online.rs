use tapid_advisories::{
    FixQuery, OnlineError, OsvRequest, query_npm, query_npm_fixes, query_npm_malware,
};

const RECORD: &str = r#"{"id":"GHSA-35jh-r3h4-6jhm","modified":"2026-10-17T02:55:38Z","summary":"Command Injection in lodash",
"affected":[{"package":{"name":"lodash","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}],
"database_specific":{"severity":"HIGH"}}"#;

fn packages() -> Vec<(String, String)> {
    vec![
        ("lodash".into(), "4.17.20".into()),
        ("react".into(), "18.2.0".into()),
    ]
}

#[test]
fn queries_exact_versions_then_fetches_each_referenced_record_once() {
    let mut seen = Vec::new();
    let snapshot = query_npm(&packages(), &mut |request| {
        seen.push(match &request {
            OsvRequest::QueryBatch(body) => {
                let body: serde_json::Value = serde_json::from_slice(body).unwrap();
                assert_eq!(body["queries"][0]["package"]["ecosystem"], "npm");
                assert_eq!(body["queries"][0]["package"]["name"], "lodash");
                assert_eq!(body["queries"][0]["version"], "4.17.20");
                assert_eq!(body["queries"].as_array().unwrap().len(), 2);
                "batch".to_owned()
            }
            OsvRequest::Vulnerability(id) => id.clone(),
        });
        Ok(match request {
            OsvRequest::QueryBatch(_) => {
                br#"{"results":[{"vulns":[{"id":"GHSA-35jh-r3h4-6jhm","modified":"x"}]},{}]}"#
                    .to_vec()
            }
            OsvRequest::Vulnerability(_) => RECORD.as_bytes().to_vec(),
        })
    })
    .unwrap();
    assert_eq!(seen, ["batch", "GHSA-35jh-r3h4-6jhm"]);
    assert_eq!(snapshot.records(), 1);
    assert_eq!(snapshot.check("lodash", "4.17.20").findings.len(), 1);
    assert!(snapshot.check("react", "18.2.0").findings.is_empty());
}

#[test]
fn transport_failures_paging_and_bad_ids_fail_closed() {
    let failed = query_npm(&packages(), &mut |_| Err(OnlineError::Unavailable));
    assert!(matches!(failed, Err(OnlineError::Unavailable)));
    for response in [
        &br#"{"results":[{"vulns":[],"next_page_token":"t"},{}]}"#[..],
        br#"{"results":[{}]}"#,
        br#"{"results":[{"vulns":[{"id":"../admin"}]},{}]}"#,
        b"not json",
    ] {
        let result = query_npm(&packages(), &mut |request| match request {
            OsvRequest::QueryBatch(_) => Ok(response.to_vec()),
            OsvRequest::Vulnerability(_) => panic!("must not fetch records"),
        });
        assert!(matches!(result, Err(OnlineError::InvalidResponse)));
    }
    let bad_record = query_npm(&packages(), &mut |request| match request {
        OsvRequest::QueryBatch(_) => {
            Ok(br#"{"results":[{"vulns":[{"id":"GHSA-x"}]},{}]}"#.to_vec())
        }
        OsvRequest::Vulnerability(_) => Ok(b"{".to_vec()),
    });
    assert!(matches!(bad_record, Err(OnlineError::Record(_))));
}

#[test]
fn empty_inventories_make_no_requests() {
    let snapshot = query_npm(&[], &mut |_| panic!("no request expected")).unwrap();
    assert_eq!(snapshot.records(), 0);
}

#[test]
fn malware_query_reads_mal_ids_from_the_batch_without_fetching_records() {
    let answer = query_npm_malware(&packages(), &mut |request| {
        match request {
        OsvRequest::QueryBatch(_) => Ok(
            br#"{"results":[{"vulns":[{"id":"GHSA-35jh-r3h4-6jhm"},{"id":"MAL-2025-1"}]},{"vulns":[{"id":"GHSA-35jh-r3h4-6jhm"}]}]}"#
                .to_vec(),
        ),
        OsvRequest::Vulnerability(_) => panic!("must not fetch records"),
    }
    });
    assert_eq!(answer.error, None);
    let [lodash, react] = <[_; 2]>::try_from(packages()).unwrap();
    assert_eq!(answer.answered[&lodash], ["MAL-2025-1"]);
    // An ordinary vulnerability is not a malware report.
    assert!(answer.answered[&react].is_empty());
}

#[test]
fn a_malware_report_stands_when_the_rest_of_the_query_goes_unanswered() {
    // The first package is reported on a paged result; the second only says "more".
    let answer = query_npm_malware(&packages(), &mut |_| {
        Ok(br#"{"results":[{"vulns":[{"id":"MAL-2025-1"}],"next_page_token":"t"},{"next_page_token":"t"}]}"#.to_vec())
    });
    let [lodash, react] = <[_; 2]>::try_from(packages()).unwrap();
    assert_eq!(answer.answered[&lodash], ["MAL-2025-1"]);
    // OSV did answer, so only this one version is left open.
    assert!(!answer.answered.contains_key(&react));
    assert_eq!(answer.error, None);

    // A later batch fails after an earlier one named malware.
    let many: Vec<_> = (0..1001)
        .map(|n| (format!("p{n}"), "1.0.0".to_owned()))
        .collect();
    let mut calls = 0;
    let answer = query_npm_malware(&many, &mut |_| {
        calls += 1;
        if calls > 1 {
            return Err(OnlineError::Unavailable);
        }
        let mut results = vec![serde_json::json!({}); 1000];
        results[7] = serde_json::json!({"vulns":[{"id":"MAL-2025-7"}]});
        Ok(serde_json::to_vec(&serde_json::json!({"results": results})).unwrap())
    });
    assert_eq!(answer.answered.len(), 1000);
    assert_eq!(answer.answered[&many[7]], ["MAL-2025-7"]);
    assert_eq!(answer.error, Some(OnlineError::Unavailable));
}

#[test]
fn a_malformed_malware_response_answers_nothing() {
    for response in [
        &br#"{"results":[{}]}"#[..],
        br#"{"results":[{"vulns":[{"id":"MAL-../x"}]},{}]}"#,
        b"not json",
    ] {
        let answer = query_npm_malware(&packages(), &mut |_| Ok(response.to_vec()));
        assert!(answer.answered.is_empty());
        assert_eq!(answer.error, Some(OnlineError::InvalidResponse));
    }
}

fn fix_query(version: &str) -> FixQuery {
    FixQuery {
        name: "p".into(),
        version: version.into(),
        older: "1.0.0".into(),
    }
}

/// Answers a batch from `(name@version, ids)` and every record request with `record`.
fn fixes(
    queries: &[FixQuery],
    reports: &[(&str, &str)],
    record: &str,
) -> (Result<Vec<Vec<String>>, OnlineError>, Vec<String>) {
    let mut fetched = Vec::new();
    let result = query_npm_fixes(queries, &mut |request| match request {
        OsvRequest::QueryBatch(body) => {
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            let results = body["queries"].as_array().unwrap().iter().map(|query| {
                let version = query["version"].as_str().unwrap();
                let ids = reports
                    .iter()
                    .find(|(v, _)| *v == version)
                    .map_or("", |r| r.1);
                let vulns = ids
                    .split_whitespace()
                    .map(|id| serde_json::json!({"id":id}));
                serde_json::json!({"vulns": vulns.collect::<Vec<_>>()})
            });
            Ok(serde_json::json!({"results": results.collect::<Vec<_>>()})
                .to_string()
                .into_bytes())
        }
        OsvRequest::Vulnerability(id) => {
            fetched.push(id.clone());
            Ok(record.replace("GHSA-1", &id).into_bytes())
        }
    });
    let ids =
        |fixes: Vec<tapid_advisories::ReviewedFix>| fixes.into_iter().map(|f| f.advisory).collect();
    (
        result.map(|all| all.into_iter().map(ids).collect()),
        fetched,
    )
}

const FIXED: &str = r#"{"id":"GHSA-1","modified":"2026-01-02T00:00:00Z","summary":"s",
"affected":[{"package":{"name":"p","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.0.1"}]}]}],
"database_specific":{"severity":"HIGH","github_reviewed":true,"github_reviewed_at":"2026-01-01T00:00:00Z"}}"#;

#[test]
fn a_fix_query_fetches_only_advisories_that_the_new_version_no_longer_has() {
    let queries = [fix_query("1.0.1"), fix_query("1.0.2")];
    let reports = [
        ("1.0.0", "GHSA-1 GHSA-old"),
        ("1.0.1", "GHSA-old"),
        ("1.0.2", "GHSA-old"),
    ];
    let (result, fetched) = fixes(&queries, &reports, FIXED);
    // 1.0.2 has the fix too, but 1.0.1 is the lowest version with it.
    assert_eq!(result.unwrap(), [vec!["GHSA-1".to_owned()], vec![]]);
    assert_eq!(fetched, ["GHSA-1"]);
    // Nothing changed between the versions, so there is nothing to fetch.
    let same = [
        ("1.0.0", "GHSA-old"),
        ("1.0.1", "GHSA-old"),
        ("1.0.2", "GHSA-old"),
    ];
    let (result, fetched) = fixes(&queries, &same, FIXED);
    assert_eq!(result.unwrap(), [Vec::<String>::new(), vec![]]);
    assert!(fetched.is_empty());
}

#[test]
fn a_version_with_a_report_of_its_own_is_never_a_fix() {
    for new in ["MAL-2026-1", "GHSA-new"] {
        let (result, fetched) = fixes(
            &[fix_query("1.0.1")],
            &[("1.0.0", "GHSA-1"), ("1.0.1", new)],
            FIXED,
        );
        assert_eq!(result.unwrap(), [Vec::<String>::new()]);
        assert!(fetched.is_empty());
    }
}

#[test]
fn an_unusable_record_names_no_fix_and_a_failure_fails_the_query() {
    let queries = [fix_query("1.0.1")];
    let (result, _) = fixes(&queries, &[("1.0.0", "GHSA-1")], "{");
    assert_eq!(result.unwrap(), [Vec::<String>::new()]);
    let failed = query_npm_fixes(&queries, &mut |request| match request {
        OsvRequest::QueryBatch(_) => {
            Ok(br#"{"results":[{"vulns":[{"id":"GHSA-1"}]},{}]}"#.to_vec())
        }
        OsvRequest::Vulnerability(_) => Err(OnlineError::Unavailable),
    });
    assert_eq!(failed, Err(OnlineError::Unavailable));
    let paged = query_npm_fixes(&queries, &mut |request| match request {
        OsvRequest::QueryBatch(_) => {
            Ok(br#"{"results":[{"vulns":[{"id":"GHSA-1"}]},{"next_page_token":"t"}]}"#.to_vec())
        }
        OsvRequest::Vulnerability(_) => panic!("must not fetch records"),
    });
    assert_eq!(paged, Ok(vec![Vec::new()]));
}
