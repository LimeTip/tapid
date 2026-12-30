//! Rekor signed entry timestamp and binding of the log entry to the envelope.
use crate::{
    bundle::{LogEntry, decode},
    error::ProvenanceError,
    trust::TrustRoot,
};
use p256::ecdsa::{Signature, signature::Verifier};
use serde::Deserialize;
use sha2::{Digest, Sha256};

/// What the log attests, after verification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LogEvidence {
    pub log_index: u64,
    pub integrated_time: i64,
}

pub(crate) struct Bound<'a> {
    pub(crate) payload: &'a [u8],
    pub(crate) envelope_signature: &'a str,
    pub(crate) certificate_der: &'a [u8],
}

#[derive(Deserialize)]
struct Body {
    kind: String,
    spec: serde_json::Value,
}

/// Rekor `dsse` entries: payload hash plus the signature and certificate, each base64 once.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DsseSpec {
    payload_hash: Hash,
    signatures: Vec<DsseSignature>,
}

#[derive(Deserialize)]
struct DsseSignature {
    signature: String,
    verifier: String,
}

#[derive(Deserialize)]
struct Spec {
    content: Content,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Content {
    envelope: BodyEnvelope,
    payload_hash: Hash,
}

#[derive(Deserialize)]
struct BodyEnvelope {
    signatures: Vec<BodySignature>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BodySignature {
    sig: String,
    public_key: String,
}

#[derive(Deserialize)]
struct Hash {
    algorithm: String,
    value: String,
}

/// Read the integrated time without trusting it; callers verify it with `verify`.
pub(crate) fn claimed_time(entry: &LogEntry) -> Result<i64, ProvenanceError> {
    entry
        .integrated_time
        .parse()
        .map_err(|_| ProvenanceError::Malformed("integratedTime".into()))
}

pub(crate) fn verify(
    entry: &LogEntry,
    trust: &TrustRoot,
    bound: &Bound<'_>,
) -> Result<LogEvidence, ProvenanceError> {
    let time = claimed_time(entry)?;
    let index: u64 = entry
        .log_index
        .parse()
        .map_err(|_| ProvenanceError::Malformed("logIndex".into()))?;
    let key_id = decode(&entry.log_id.key_id, "logId")?;
    let log = trust
        .logs
        .iter()
        .find(|log| log.key_id == key_id && log.window.contains(time))
        .ok_or(ProvenanceError::MissingLogEvidence)?;
    let promise = entry
        .inclusion_promise
        .as_ref()
        .ok_or(ProvenanceError::MissingLogEvidence)?;
    let signature = Signature::from_der(&decode(
        &promise.signed_entry_timestamp,
        "signedEntryTimestamp",
    )?)
    .map_err(|_| ProvenanceError::LogSignatureInvalid)?;
    let signed = format!(
        "{{\"body\":{},\"integratedTime\":{time},\"logID\":\"{}\",\"logIndex\":{index}}}",
        serde_json::to_string(&entry.canonicalized_body).expect("string encodes"),
        hex(&key_id),
    );
    log.key
        .verify(signed.as_bytes(), &signature)
        .map_err(|_| ProvenanceError::LogSignatureInvalid)?;
    bind(entry, bound)?;
    Ok(LogEvidence {
        log_index: index,
        integrated_time: time,
    })
}

/// The signed log body must describe this payload, signature, and certificate.
///
/// Both Rekor body kinds npm publishes with are accepted: the legacy `intoto` kind and the
/// `dsse` kind used by newer bundles. The `dsse` envelope hash is not checked: Rekor hashes
/// the submitted envelope bytes, which a verifier cannot reproduce, and the payload hash,
/// signature and certificate already bind the entry to this envelope.
fn bind(entry: &LogEntry, bound: &Bound<'_>) -> Result<(), ProvenanceError> {
    let mismatch = || ProvenanceError::LogEntryMismatch;
    let body: Body =
        serde_json::from_slice(&decode(&entry.canonicalized_body, "canonicalizedBody")?)
            .map_err(|_| mismatch())?;
    let (payload_hash, logged_signature, logged_certificate) = match body.kind.as_str() {
        "intoto" => {
            let spec: Spec = serde_json::from_value(body.spec).map_err(|_| mismatch())?;
            let content = spec.content;
            let [signature] = content.envelope.signatures.as_slice() else {
                return Err(mismatch());
            };
            // Rekor stores the envelope signature and certificate base64-encoded a second time.
            (
                content.payload_hash,
                decode(&signature.sig, "logged signature")?,
                decode(&signature.public_key, "logged certificate")?,
            )
        }
        "dsse" => {
            let spec: DsseSpec = serde_json::from_value(body.spec).map_err(|_| mismatch())?;
            let [signature] = spec.signatures.as_slice() else {
                return Err(mismatch());
            };
            (
                spec.payload_hash,
                // Compare decoded signatures: the bundle and the log both carry base64 DER.
                decode(&signature.signature, "logged signature")?,
                decode(&signature.verifier, "logged certificate")?,
            )
        }
        _ => return Err(mismatch()),
    };
    let bundle_signature = match body.kind.as_str() {
        "dsse" => decode(bound.envelope_signature, "signature")?,
        _ => bound.envelope_signature.as_bytes().to_vec(),
    };
    let logged_der = pem_body(&logged_certificate).ok_or_else(mismatch)?;
    if payload_hash.algorithm != "sha256"
        || payload_hash.value != hex(&Sha256::digest(bound.payload))
        || logged_signature != bundle_signature
        || logged_der != bound.certificate_der
    {
        return Err(mismatch());
    }
    Ok(())
}

fn pem_body(pem: &[u8]) -> Option<Vec<u8>> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let text = std::str::from_utf8(pem).ok()?;
    let inner = text
        .trim()
        .strip_prefix("-----BEGIN CERTIFICATE-----")?
        .strip_suffix("-----END CERTIFICATE-----")?;
    STANDARD
        .decode(inner.split_whitespace().collect::<String>())
        .ok()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
