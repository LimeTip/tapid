//! Offline verification of npm package provenance against pinned Sigstore trust.
//!
//! `verify_npm_provenance` accepts the registry's attestation document and
//! succeeds only when the SLSA provenance statement is signed by a Fulcio
//! certificate that chains to a pinned authority, the transparency log signed
//! an entry describing that envelope while the certificate was valid, and the
//! statement names the expected package and tarball digest. There is no partial
//! success: callers receive verified claims or an error.
//!
//! "Verified" establishes the build identity the OIDC provider asserted. It
//! does not establish that the package is safe or that the source is benign.
#![deny(unsafe_code)]

mod bundle;
mod certificate;
mod dsse;
mod error;
mod rekor;
mod statement;
mod trust;

pub use bundle::MAX_DOCUMENT_BYTES;
pub use certificate::SignerIdentity;
pub use error::ProvenanceError;
pub use rekor::LogEvidence;
pub use statement::{BuildClaims, ExpectedPackage};
pub use trust::TrustRoot;

use der::Decode;
use x509_cert::Certificate;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Claims that passed every check.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedProvenance {
    pub signer: SignerIdentity,
    pub build: BuildClaims,
    pub log: LogEvidence,
}

/// Verify the SLSA provenance in an npm attestation document for one exact tarball.
pub fn verify_npm_provenance(
    document: &[u8],
    expected: &ExpectedPackage<'_>,
    trust: &TrustRoot,
) -> Result<VerifiedProvenance, ProvenanceError> {
    let bundle = bundle::provenance_bundle(document)?;
    let [signature] = bundle.dsse_envelope.signatures.as_slice() else {
        return Err(ProvenanceError::Malformed(
            "envelope needs exactly one signature".into(),
        ));
    };
    if bundle.dsse_envelope.payload_type != bundle::IN_TOTO_PAYLOAD_TYPE {
        return Err(ProvenanceError::Malformed("unexpected payload type".into()));
    }
    let [entry] = bundle.verification_material.tlog_entries.as_slice() else {
        return Err(ProvenanceError::MissingLogEvidence);
    };
    let chain = bundle
        .verification_material
        .x509_certificate_chain
        .as_ref()
        .and_then(|chain| chain.certificates.first())
        .ok_or_else(|| ProvenanceError::UntrustedChain("bundle carries no certificate".into()))?;
    let certificate_der = bundle::decode(&chain.raw_bytes, "certificate")?;
    let leaf = Certificate::from_der(&certificate_der)
        .map_err(|_| ProvenanceError::Malformed("certificate DER".into()))?;
    let payload = bundle::decode(&bundle.dsse_envelope.payload, "payload")?;
    let signature_der = bundle::decode(&signature.sig, "signature")?;

    let time = rekor::claimed_time(entry)?;
    let signer = certificate::verify_leaf(&leaf, trust, time)?;
    let key = leaf
        .tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .raw_bytes();
    dsse::verify(&bundle.dsse_envelope, &payload, &signature_der, key)?;
    let log = rekor::verify(
        entry,
        trust,
        &rekor::Bound {
            payload: &payload,
            envelope_signature: &signature.sig,
            certificate_der: &certificate_der,
        },
    )?;
    let build = statement::check(&payload, expected, &signer)?;
    Ok(VerifiedProvenance { signer, build, log })
}
