use tapid_advisories::{OnlineError, OsvRequest, query_npm};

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
