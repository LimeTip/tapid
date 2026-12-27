//! Opt-in live OSV queries. Sends only exact public npm name/version pairs that
//! the caller selected; never credentials, paths or other registry identities.
use serde::Deserialize;
use std::{
    collections::BTreeSet,
    io::Read,
    time::{Duration, Instant},
};

use crate::{OsvSnapshot, SnapshotError, osv::SnapshotBuilder};

/// OSV's documented maximum number of queries per batch request.
const BATCH: usize = 1000;
const MAX_BATCH_RESPONSE: u64 = 32 * 1024 * 1024;
const MAX_RECORD_RESPONSE: u64 = 4 * 1024 * 1024;
/// Upper bound on distinct advisories fetched in one audit.
const MAX_ADVISORIES: usize = 20_000;
pub const OSV_API: &str = "https://api.osv.dev";

/// One HTTP exchange the transport must perform against the OSV API.
#[derive(Debug, Eq, PartialEq)]
pub enum OsvRequest {
    /// `POST /v1/querybatch` with this JSON body.
    QueryBatch(Vec<u8>),
    /// `GET /v1/vulns/{id}`; the id is already validated as a path segment.
    Vulnerability(String),
}

#[derive(Debug, Eq, PartialEq)]
pub enum OnlineError {
    /// The service could not be reached or answered with a non-success status.
    Unavailable,
    /// A response was malformed, oversized or paginated beyond one page.
    InvalidResponse,
    /// More advisories matched than one audit fetches.
    TooManyAdvisories,
    /// A fetched record could not be used.
    Record(SnapshotError),
}

#[derive(Deserialize)]
struct BatchResponse {
    #[serde(default)]
    results: Vec<BatchResult>,
}

#[derive(Deserialize)]
struct BatchResult {
    #[serde(default)]
    vulns: Vec<VulnReference>,
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
struct VulnReference {
    id: String,
}

/// Query OSV for exact npm `(name, version)` pairs and build an in-memory
/// snapshot of every referenced record. Any transport, paging or record failure
/// fails the whole query: a partial live answer is never a clean result.
pub fn query_npm(
    packages: &[(String, String)],
    transport: &mut dyn FnMut(OsvRequest) -> Result<Vec<u8>, OnlineError>,
) -> Result<OsvSnapshot, OnlineError> {
    let mut ids = BTreeSet::new();
    for chunk in packages.chunks(BATCH) {
        let body = serde_json::json!({
            "queries": chunk.iter().map(|(name, version)| serde_json::json!({
                "package": {"name": name, "ecosystem": "npm"},
                "version": version,
            })).collect::<Vec<_>>()
        });
        let body = serde_json::to_vec(&body).map_err(|_| OnlineError::InvalidResponse)?;
        let bytes = transport(OsvRequest::QueryBatch(body))?;
        let response: BatchResponse =
            serde_json::from_slice(&bytes).map_err(|_| OnlineError::InvalidResponse)?;
        if response.results.len() != chunk.len() {
            return Err(OnlineError::InvalidResponse);
        }
        for result in response.results {
            // A further page means advisories this audit did not receive.
            if result.next_page_token.is_some() {
                return Err(OnlineError::InvalidResponse);
            }
            for vuln in result.vulns {
                if !valid_id(&vuln.id) {
                    return Err(OnlineError::InvalidResponse);
                }
                ids.insert(vuln.id);
                if ids.len() > MAX_ADVISORIES {
                    return Err(OnlineError::TooManyAdvisories);
                }
            }
        }
    }
    let mut builder = SnapshotBuilder::default();
    for id in ids {
        let bytes = transport(OsvRequest::Vulnerability(id.clone()))?;
        builder
            .add(&format!("{id}.json"), &bytes)
            .map_err(OnlineError::Record)?;
    }
    Ok(builder.finish())
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
        && !id.starts_with('.')
}

/// HTTPS transport for `query_npm`. No credentials are sent, redirects are
/// refused, and every exchange shares one collection deadline. Standard proxy
/// environment variables are honoured so agents behind egress proxies work.
pub fn https_transport(
    base: &str,
    request_timeout: Duration,
    collection_timeout: Duration,
) -> Result<impl FnMut(OsvRequest) -> Result<Vec<u8>, OnlineError>, OnlineError> {
    let client = tapid_registry_client::with_extra_roots(
        reqwest::blocking::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(request_timeout)
            .timeout(request_timeout)
            .user_agent(concat!("tapid-advisories/", env!("CARGO_PKG_VERSION"))),
    )
    .map_err(|_| OnlineError::Unavailable)?
    .build()
    .map_err(|_| OnlineError::Unavailable)?;
    let deadline = Instant::now()
        .checked_add(collection_timeout)
        .ok_or(OnlineError::Unavailable)?;
    let base = base.trim_end_matches('/').to_owned();
    Ok(move |request: OsvRequest| {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(OnlineError::Unavailable);
        }
        let (builder, limit) = match request {
            OsvRequest::QueryBatch(body) => (
                client
                    .post(format!("{base}/v1/querybatch"))
                    .header(reqwest::header::CONTENT_TYPE, "application/json")
                    .body(body),
                MAX_BATCH_RESPONSE,
            ),
            OsvRequest::Vulnerability(id) => (
                client.get(format!("{base}/v1/vulns/{id}")),
                MAX_RECORD_RESPONSE,
            ),
        };
        let response = builder
            .timeout(remaining.min(request_timeout))
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .map_err(|_| OnlineError::Unavailable)?;
        if response.status() != reqwest::StatusCode::OK {
            return Err(OnlineError::Unavailable);
        }
        let mut bytes = Vec::new();
        response
            .take(limit + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| OnlineError::Unavailable)?;
        if bytes.len() as u64 > limit {
            return Err(OnlineError::InvalidResponse);
        }
        Ok(bytes)
    })
}
