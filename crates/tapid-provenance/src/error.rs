use std::fmt;

/// Why provenance could not be verified. Every variant is a failure; callers
/// must never treat any of them as "verified".
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProvenanceError {
    /// The attestation document or an embedded value is malformed or oversized.
    Malformed(String),
    /// The registry response holds no SLSA provenance attestation.
    NoProvenance,
    /// The trust root file could not be read.
    InvalidTrustRoot(String),
    /// The leaf certificate does not chain to a pinned Fulcio authority, or violates its constraints.
    UntrustedChain(String),
    /// The certificate was not valid at the time the log integrated the entry.
    CertificateNotValidAtLogTime,
    /// The certificate lacks the OIDC issuer, identity, or source repository.
    IdentityMissing(&'static str),
    /// The DSSE signature does not verify under the certificate's key.
    BadSignature,
    /// No transparency log entry, or none from a pinned log valid at that time.
    MissingLogEvidence,
    /// The log's signed entry timestamp does not verify.
    LogSignatureInvalid,
    /// The log entry does not describe this envelope, signature, and certificate.
    LogEntryMismatch,
    /// The statement is not about the expected package name and version.
    SubjectMismatch,
    /// The statement digest differs from the expected tarball digest.
    DigestMismatch,
    /// The predicate disagrees with the signing certificate.
    PredicateMismatch(&'static str),
}

impl ProvenanceError {
    /// Stable machine-readable code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Malformed(_) => "PROVENANCE_MALFORMED",
            Self::NoProvenance => "PROVENANCE_MISSING",
            Self::InvalidTrustRoot(_) => "PROVENANCE_TRUST_ROOT_INVALID",
            Self::UntrustedChain(_) => "PROVENANCE_UNTRUSTED_CHAIN",
            Self::CertificateNotValidAtLogTime => "PROVENANCE_CERTIFICATE_EXPIRED_AT_LOG_TIME",
            Self::IdentityMissing(_) => "PROVENANCE_IDENTITY_MISSING",
            Self::BadSignature => "PROVENANCE_BAD_SIGNATURE",
            Self::MissingLogEvidence => "PROVENANCE_LOG_EVIDENCE_MISSING",
            Self::LogSignatureInvalid => "PROVENANCE_LOG_SIGNATURE_INVALID",
            Self::LogEntryMismatch => "PROVENANCE_LOG_ENTRY_MISMATCH",
            Self::SubjectMismatch => "PROVENANCE_SUBJECT_MISMATCH",
            Self::DigestMismatch => "PROVENANCE_DIGEST_MISMATCH",
            Self::PredicateMismatch(_) => "PROVENANCE_PREDICATE_MISMATCH",
        }
    }
}

impl fmt::Display for ProvenanceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(why) => write!(f, "malformed attestation: {why}"),
            Self::NoProvenance => f.write_str("no SLSA provenance attestation present"),
            Self::InvalidTrustRoot(why) => write!(f, "invalid trust root: {why}"),
            Self::UntrustedChain(why) => write!(f, "untrusted certificate chain: {why}"),
            Self::CertificateNotValidAtLogTime => {
                f.write_str("signing certificate was not valid when the log recorded the entry")
            }
            Self::IdentityMissing(field) => write!(f, "certificate lacks {field}"),
            Self::BadSignature => f.write_str("envelope signature does not verify"),
            Self::MissingLogEvidence => f.write_str("no valid transparency log evidence"),
            Self::LogSignatureInvalid => f.write_str("log signed entry timestamp does not verify"),
            Self::LogEntryMismatch => {
                f.write_str("log entry does not match the envelope and certificate")
            }
            Self::SubjectMismatch => f.write_str("statement is not about the expected package"),
            Self::DigestMismatch => f.write_str("statement digest differs from the tarball digest"),
            Self::PredicateMismatch(field) => {
                write!(
                    f,
                    "predicate {field} disagrees with the signing certificate"
                )
            }
        }
    }
}

impl std::error::Error for ProvenanceError {}
