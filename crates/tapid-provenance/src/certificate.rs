//! Fulcio leaf validation: chain to a pinned authority at log time, and identity extraction.
use crate::{error::ProvenanceError, trust::TrustRoot};
use der::{Decode, Encode, asn1::Utf8StringRef};
use x509_cert::{
    Certificate,
    ext::pkix::{
        BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages, SubjectAltName, name::GeneralName,
    },
};

const MAX_DEPTH: usize = 4;
const CODE_SIGNING: &str = "1.3.6.1.5.5.7.3.3";
const ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";
const ECDSA_SHA384: &str = "1.2.840.10045.4.3.3";
const OIDC_ISSUER_V1: &str = "1.3.6.1.4.1.57264.1.1";
const OIDC_ISSUER_V2: &str = "1.3.6.1.4.1.57264.1.8";
const SOURCE_COMMIT_V1: &str = "1.3.6.1.4.1.57264.1.3";
const BUILD_CONFIG_URI: &str = "1.3.6.1.4.1.57264.1.18";
const SOURCE_REPOSITORY: &str = "1.3.6.1.4.1.57264.1.12";
const SOURCE_DIGEST: &str = "1.3.6.1.4.1.57264.1.13";
const SOURCE_REF: &str = "1.3.6.1.4.1.57264.1.14";
/// Numbers the host gives a repository and its owner; a rename keeps them.
const SOURCE_REPOSITORY_ID: &str = "1.3.6.1.4.1.57264.1.15";
const SOURCE_OWNER_ID: &str = "1.3.6.1.4.1.57264.1.17";
const BUILD_TRIGGER: &str = "1.3.6.1.4.1.57264.1.20";
const RUN_INVOCATION: &str = "1.3.6.1.4.1.57264.1.21";

/// Identity a Fulcio certificate binds to the signing key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignerIdentity {
    /// Certificate subject alternative name (for GitHub Actions, the workflow URI with ref).
    pub subject: String,
    pub oidc_issuer: String,
    pub source_repository: String,
    /// The host's permanent number for the repository, unchanged by a rename or transfer.
    pub source_repository_id: Option<String>,
    /// The host's permanent number for the account that owns the repository.
    pub source_owner_id: Option<String>,
    pub source_commit: Option<String>,
    pub source_ref: Option<String>,
    pub build_config_uri: Option<String>,
    pub build_trigger: Option<String>,
    pub run_invocation: Option<String>,
}

impl SignerIdentity {
    /// Whether both builds came from the same repository or the same owner's account.
    ///
    /// Names are not compared: a renamed or transferred repository keeps its number,
    /// and a new repository under a released name does not get the old one. Numbers
    /// mean something only within one host. `None` when either side lacks them.
    pub fn same_source(&self, other: &Self) -> Option<bool> {
        let numbers = |identity: &Self| {
            Some((
                identity.source_repository_id.clone()?,
                identity.source_owner_id.clone()?,
            ))
        };
        let (repository, owner) = numbers(self)?;
        let (other_repository, other_owner) = numbers(other)?;
        Some(
            issuer_host(&self.oidc_issuer) == issuer_host(&other.oidc_issuer)
                && (repository == other_repository || owner == other_owner),
        )
    }
}

/// An enterprise can add its own path to the issuer, so only the host counts.
fn issuer_host(issuer: &str) -> &str {
    issuer.split('/').nth(2).unwrap_or(issuer)
}

/// Validate the leaf against the trust root as of `time` (the log's integrated time).
pub(crate) fn verify_leaf(
    leaf: &Certificate,
    trust: &TrustRoot,
    time: i64,
) -> Result<SignerIdentity, ProvenanceError> {
    let untrusted = |why: &str| ProvenanceError::UntrustedChain(why.into());
    if !within(leaf, time)? {
        return Err(ProvenanceError::CertificateNotValidAtLogTime);
    }
    check_leaf_constraints(leaf)?;
    let authority = trust
        .authorities
        .iter()
        .find(|authority| authority.window.contains(time))
        .ok_or_else(|| untrusted("no pinned authority valid at log time"))?;
    let mut current = leaf;
    for _ in 0..MAX_DEPTH {
        let issuer = authority
            .certificates
            .iter()
            .find(|candidate| {
                same_name(
                    candidate.tbs_certificate().subject(),
                    current.tbs_certificate().issuer(),
                ) && signed_by(current, candidate)
            })
            .ok_or_else(|| untrusted("issuer is not in the pinned chain"))?;
        if !within(issuer, time)? {
            return Err(untrusted("pinned issuer not valid at log time"));
        }
        if same_name(
            issuer.tbs_certificate().subject(),
            issuer.tbs_certificate().issuer(),
        ) && signed_by(issuer, issuer)
        {
            return identity(leaf);
        }
        current = issuer;
    }
    Err(untrusted("chain does not reach a pinned root"))
}

fn within(certificate: &Certificate, time: i64) -> Result<bool, ProvenanceError> {
    let validity = &certificate.tbs_certificate().validity();
    let secs = |t: x509_cert::time::Time| i64::try_from(t.to_unix_duration().as_secs());
    let (start, end) = (secs(validity.not_before), secs(validity.not_after));
    match (start, end) {
        (Ok(start), Ok(end)) => Ok(time >= start && time <= end),
        _ => Err(ProvenanceError::Malformed("certificate validity".into())),
    }
}

fn same_name(a: &x509_cert::name::Name, b: &x509_cert::name::Name) -> bool {
    matches!((a.to_der(), b.to_der()), (Ok(a), Ok(b)) if a == b)
}

fn signed_by(subject: &Certificate, issuer: &Certificate) -> bool {
    use p256::ecdsa::signature::Verifier;
    let Ok(message) = subject.tbs_certificate().to_der() else {
        return false;
    };
    let Some(signature) = subject.signature().as_bytes() else {
        return false;
    };
    let point = issuer
        .tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .raw_bytes();
    match subject.signature_algorithm().oid.to_string().as_str() {
        ECDSA_SHA256 => matches!(
            (
                p256::ecdsa::VerifyingKey::from_sec1_bytes(point),
                p256::ecdsa::Signature::from_der(signature)
            ),
            (Ok(key), Ok(sig)) if key.verify(&message, &sig).is_ok()
        ),
        ECDSA_SHA384 => matches!(
            (
                p384::ecdsa::VerifyingKey::from_sec1_bytes(point),
                p384::ecdsa::Signature::from_der(signature)
            ),
            (Ok(key), Ok(sig)) if key.verify(&message, &sig).is_ok()
        ),
        _ => false,
    }
}

fn check_leaf_constraints(leaf: &Certificate) -> Result<(), ProvenanceError> {
    let untrusted = |why: &str| ProvenanceError::UntrustedChain(why.into());
    let extensions = leaf
        .tbs_certificate()
        .extensions()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let find = |oid: &str| extensions.iter().find(|e| e.extn_id.to_string() == oid);
    if let Some(basic) = find("2.5.29.19") {
        let basic = BasicConstraints::from_der(basic.extn_value.as_bytes())
            .map_err(|_| untrusted("basic constraints"))?;
        if basic.ca {
            return Err(untrusted("leaf is a certificate authority"));
        }
    }
    let usage = find("2.5.29.15").ok_or_else(|| untrusted("leaf lacks key usage"))?;
    let usage =
        KeyUsage::from_der(usage.extn_value.as_bytes()).map_err(|_| untrusted("key usage"))?;
    if !usage.0.contains(KeyUsages::DigitalSignature) {
        return Err(untrusted("leaf key usage lacks digital signature"));
    }
    let eku = find("2.5.29.37").ok_or_else(|| untrusted("leaf lacks extended key usage"))?;
    let eku = ExtendedKeyUsage::from_der(eku.extn_value.as_bytes())
        .map_err(|_| untrusted("extended key usage"))?;
    if !eku.0.iter().any(|oid| oid.to_string() == CODE_SIGNING) {
        return Err(untrusted("leaf is not valid for code signing"));
    }
    Ok(())
}

fn identity(leaf: &Certificate) -> Result<SignerIdentity, ProvenanceError> {
    let extensions = leaf
        .tbs_certificate()
        .extensions()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let raw = |oid: &str| {
        extensions
            .iter()
            .find(|e| e.extn_id.to_string() == oid)
            .map(|e| e.extn_value.as_bytes())
    };
    let der_string = |oid: &str| {
        raw(oid).and_then(|bytes| {
            Utf8StringRef::from_der(bytes)
                .ok()
                .map(|s| s.as_str().to_owned())
        })
    };
    let legacy_string =
        |oid: &str| raw(oid).and_then(|bytes| std::str::from_utf8(bytes).ok().map(str::to_owned));
    let san =
        raw("2.5.29.17").ok_or(ProvenanceError::IdentityMissing("subject alternative name"))?;
    let san = SubjectAltName::from_der(san)
        .map_err(|_| ProvenanceError::IdentityMissing("subject alternative name"))?;
    let subject = san
        .0
        .iter()
        .find_map(|name| match name {
            GeneralName::UniformResourceIdentifier(uri) => Some(uri.to_string()),
            GeneralName::Rfc822Name(email) => Some(email.to_string()),
            _ => None,
        })
        .ok_or(ProvenanceError::IdentityMissing("URI or email identity"))?;
    let oidc_issuer = der_string(OIDC_ISSUER_V2)
        .or_else(|| legacy_string(OIDC_ISSUER_V1))
        .ok_or(ProvenanceError::IdentityMissing("OIDC issuer"))?;
    let source_repository = der_string(SOURCE_REPOSITORY)
        .ok_or(ProvenanceError::IdentityMissing("source repository"))?;
    Ok(SignerIdentity {
        subject,
        oidc_issuer,
        source_repository,
        source_repository_id: der_string(SOURCE_REPOSITORY_ID),
        source_owner_id: der_string(SOURCE_OWNER_ID),
        source_commit: der_string(SOURCE_DIGEST).or_else(|| legacy_string(SOURCE_COMMIT_V1)),
        source_ref: der_string(SOURCE_REF),
        build_config_uri: der_string(BUILD_CONFIG_URI),
        build_trigger: der_string(BUILD_TRIGGER),
        run_invocation: der_string(RUN_INVOCATION),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn built_from(host: &str, repository: Option<&str>, owner: Option<&str>) -> SignerIdentity {
        SignerIdentity {
            subject: "workflow".into(),
            oidc_issuer: format!("https://{host}"),
            source_repository: "https://example.test/o/r".into(),
            source_repository_id: repository.map(str::to_owned),
            source_owner_id: owner.map(str::to_owned),
            source_commit: None,
            source_ref: None,
            build_config_uri: None,
            build_trigger: None,
            run_invocation: None,
        }
    }

    #[test]
    fn a_source_is_the_same_by_repository_or_owner_number_on_one_host() {
        let github = "token.actions.githubusercontent.com";
        let known = built_from(github, Some("1"), Some("10"));
        for (other, same) in [
            // Transferred to another account, or another repository of the same account.
            (built_from(github, Some("1"), Some("11")), Some(true)),
            (built_from(github, Some("2"), Some("10")), Some(true)),
            // The name is equal in every case, so a re-registered name does not pass.
            (built_from(github, Some("2"), Some("11")), Some(false)),
            (built_from("gitlab.com", Some("1"), Some("10")), Some(false)),
            (
                built_from(&format!("{github}/acme"), Some("1"), Some("10")),
                Some(true),
            ),
            (built_from(github, None, Some("10")), None),
            (built_from(github, Some("1"), None), None),
        ] {
            assert_eq!(known.same_source(&other), same, "{other:?}");
            assert_eq!(other.same_source(&known), same, "{other:?}");
        }
    }
}
