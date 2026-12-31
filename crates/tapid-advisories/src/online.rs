//! Live OSV queries. Sends only exact public npm name/version pairs that
//! the caller selected; never credentials, paths or other registry identities.
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    time::{Duration, Instant},
};

use crate::{OsvSnapshot, ReviewedFix, SnapshotError, osv::SnapshotBuilder};

/// OSV's documented maximum number of queries per batch request.
const BATCH: usize = 1000;
const MAX_BATCH_RESPONSE: u64 = 32 * 1024 * 1024;
const MAX_RECORD_RESPONSE: u64 = 4 * 1024 * 1024;
/// Upper bound on distinct advisories fetched in one audit.
const MAX_ADVISORIES: usize = 20_000;
/// Upper bound on distinct advisories fetched to look for security fixes.
const MAX_FIX_ADVISORIES: usize = 200;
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
        for result in query_batch(chunk, transport)? {
            // A further page means advisories this audit did not receive.
            if result.next_page_token.is_some() {
                return Err(OnlineError::InvalidResponse);
            }
            for vuln in result.vulns {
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

/// One batch exchange: results in the order of `chunk`, with every id validated.
fn query_batch(
    chunk: &[(String, String)],
    transport: &mut dyn FnMut(OsvRequest) -> Result<Vec<u8>, OnlineError>,
) -> Result<Vec<BatchResult>, OnlineError> {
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
    if response.results.len() != chunk.len()
        || response
            .results
            .iter()
            .flat_map(|result| &result.vulns)
            .any(|vuln| !valid_id(&vuln.id))
    {
        return Err(OnlineError::InvalidResponse);
    }
    Ok(response.results)
}

/// Whether `version` of a public npm package fixes something in `older`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FixQuery {
    pub name: String,
    pub version: String,
    pub older: String,
}

/// Ask OSV which GitHub-reviewed vulnerabilities of `older` each `version` is the lowest
/// fix for, in the order of `queries`.
///
/// A version with a report that `older` does not have gets no answer, because the new
/// report may say that this version is malware. Only the records of advisories that
/// `older` has and `version` does not are fetched; most queries need none. A record that
/// cannot be used names no fix. Any transport failure fails the whole query.
pub fn query_npm_fixes(
    queries: &[FixQuery],
    transport: &mut dyn FnMut(OsvRequest) -> Result<Vec<u8>, OnlineError>,
) -> Result<Vec<Vec<ReviewedFix>>, OnlineError> {
    let pairs = queries
        .iter()
        .flat_map(|query| [&query.older, &query.version].map(|v| (query.name.clone(), v.clone())))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let mut reports = BTreeMap::<&(String, String), BTreeSet<String>>::new();
    for chunk in pairs.chunks(BATCH) {
        for (pair, result) in chunk.iter().zip(query_batch(chunk, transport)?) {
            // A further page could hold a report of malware, so this is not an answer.
            if result.next_page_token.is_none() {
                reports.insert(pair, result.vulns.into_iter().map(|vuln| vuln.id).collect());
            }
        }
    }
    let fixed_ids = |query: &FixQuery| -> Vec<&String> {
        let of = |version: &String| reports.get(&(query.name.clone(), version.clone()));
        match (of(&query.older), of(&query.version)) {
            (Some(older), Some(newer)) if newer.is_subset(older) => older
                .difference(newer)
                .filter(|id| id.starts_with("GHSA-"))
                .collect(),
            _ => Vec::new(),
        }
    };
    let ids = queries.iter().flat_map(fixed_ids).collect::<BTreeSet<_>>();
    if ids.len() > MAX_FIX_ADVISORIES {
        return Err(OnlineError::TooManyAdvisories);
    }
    let mut builder = SnapshotBuilder::default();
    for id in ids {
        let bytes = transport(OsvRequest::Vulnerability(id.clone()))?;
        let _ = builder.add(&format!("{id}.json"), &bytes);
    }
    let snapshot = builder.finish();
    Ok(queries
        .iter()
        .map(|query| {
            let fixed = fixed_ids(query);
            let mut fixes = snapshot.reviewed_fixes(&query.name, &query.older);
            fixes.retain(|fix| fix.version == query.version && fixed.contains(&&fix.advisory));
            fixes
        })
        .collect())
}

/// What OSV said about a set of exact versions. A report stands even when other
/// packages in the same query went unanswered.
#[derive(Debug, Default, Eq, PartialEq)]
pub struct MalwareAnswer {
    /// `MAL-` record ids per version that OSV answered for; empty means none. A
    /// requested version that is absent has no usable answer, also without an `error`.
    pub answered: BTreeMap<(String, String), Vec<String>>,
    /// Why the service failed for every version it had not answered yet.
    pub error: Option<OnlineError>,
}

/// Ask OSV which exact npm versions have a malicious-package report (`MAL-`).
///
/// The ids come from the batch response itself, so this makes one request per
/// `BATCH` versions and fetches no records. GitHub advisories that describe malware
/// without a `MAL-` record are therefore not seen here; `query_npm` sees them.
pub fn query_npm_malware(
    packages: &[(String, String)],
    transport: &mut dyn FnMut(OsvRequest) -> Result<Vec<u8>, OnlineError>,
) -> MalwareAnswer {
    let mut answer = MalwareAnswer::default();
    for chunk in packages.chunks(BATCH) {
        let results = match query_batch(chunk, transport) {
            Ok(results) => results,
            Err(error) => {
                answer.error = Some(error);
                break;
            }
        };
        for (package, result) in chunk.iter().zip(results) {
            let ids: Vec<String> = result
                .vulns
                .into_iter()
                .map(|vuln| vuln.id)
                .filter(|id| id.starts_with("MAL-"))
                .collect();
            // A further page could still name malware, so silence is not an answer.
            if ids.is_empty() && result.next_page_token.is_some() {
                continue;
            }
            answer.answered.insert(package.clone(), ids);
        }
    }
    answer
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
            // The registry client enables gzip for every client that does not turn it off.
            .no_gzip()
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
