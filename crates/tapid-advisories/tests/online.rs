use tapid_advisories::{OnlineError, OsvRequest, query_npm, query_npm_malware};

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
