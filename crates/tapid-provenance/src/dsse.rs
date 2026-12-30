use crate::{bundle::Envelope, error::ProvenanceError};
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};

/// DSSE pre-authentication encoding.
fn pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload.len()
    )
    .into_bytes();
    out.extend_from_slice(payload);
    out
}

/// Verify the envelope's only signature under the certificate key.
pub(crate) fn verify(
    envelope: &Envelope,
    payload: &[u8],
    signature: &[u8],
    key: &[u8],
) -> Result<(), ProvenanceError> {
    let key = VerifyingKey::from_sec1_bytes(key).map_err(|_| ProvenanceError::BadSignature)?;
    let signature = Signature::from_der(signature).map_err(|_| ProvenanceError::BadSignature)?;
    key.verify(&pae(&envelope.payload_type, payload), &signature)
        .map_err(|_| ProvenanceError::BadSignature)
}
