//! The npm attestation document and the Sigstore bundle inside it.
use crate::error::ProvenanceError;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;

pub(crate) const SLSA_PROVENANCE_V1: &str = "https://slsa.dev/provenance/v1";
pub(crate) const IN_TOTO_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
/// Bound on the attestation document; npm bundles are a few kilobytes.
pub const MAX_DOCUMENT_BYTES: usize = 1024 * 1024;

#[derive(Deserialize)]
struct Document {
    attestations: Vec<Attestation>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Attestation {
    predicate_type: String,
    bundle: Bundle,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Bundle {
    pub(crate) dsse_envelope: Envelope,
    pub(crate) verification_material: Material,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Envelope {
    pub(crate) payload: String,
    pub(crate) payload_type: String,
    pub(crate) signatures: Vec<EnvelopeSignature>,
}

#[derive(Deserialize)]
pub(crate) struct EnvelopeSignature {
    pub(crate) sig: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Material {
    /// Bundle versions up to 0.2 carry a certificate chain.
    pub(crate) x509_certificate_chain: Option<CertificateChain>,
    /// Bundle version 0.3 carries the leaf certificate alone.
    pub(crate) certificate: Option<RawCertificate>,
    #[serde(default)]
    pub(crate) tlog_entries: Vec<LogEntry>,
}

#[derive(Deserialize)]
pub(crate) struct CertificateChain {
    pub(crate) certificates: Vec<RawCertificate>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RawCertificate {
    pub(crate) raw_bytes: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LogEntry {
    pub(crate) log_index: String,
    pub(crate) log_id: LogId,
    pub(crate) integrated_time: String,
    pub(crate) inclusion_promise: Option<InclusionPromise>,
    pub(crate) canonicalized_body: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LogId {
    pub(crate) key_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct InclusionPromise {
    pub(crate) signed_entry_timestamp: String,
}

/// Select the single SLSA provenance bundle from an npm attestation document.
pub(crate) fn provenance_bundle(document: &[u8]) -> Result<Bundle, ProvenanceError> {
    if document.len() > MAX_DOCUMENT_BYTES {
        return Err(ProvenanceError::Malformed(
            "attestation document too large".into(),
        ));
    }
    let document: Document =
        serde_json::from_slice(document).map_err(|e| ProvenanceError::Malformed(e.to_string()))?;
    let mut matching = document
        .attestations
        .into_iter()
        .filter(|a| a.predicate_type == SLSA_PROVENANCE_V1);
    let bundle = matching.next().ok_or(ProvenanceError::NoProvenance)?.bundle;
    if matching.next().is_some() {
        return Err(ProvenanceError::Malformed(
            "more than one provenance attestation".into(),
        ));
    }
    Ok(bundle)
}

impl Material {
    /// The one leaf certificate; missing or competing representations are rejected.
    pub(crate) fn leaf(&self) -> Result<&RawCertificate, ProvenanceError> {
        match (&self.x509_certificate_chain, &self.certificate) {
            (Some(chain), None) => chain.certificates.first(),
            (None, Some(certificate)) => Some(certificate),
            _ => None,
        }
        .ok_or_else(|| {
            ProvenanceError::UntrustedChain("bundle needs exactly one certificate form".into())
        })
    }
}

pub(crate) fn decode(value: &str, what: &str) -> Result<Vec<u8>, ProvenanceError> {
    STANDARD
        .decode(value)
        .map_err(|_| ProvenanceError::Malformed(format!("{what} is not base64")))
}
