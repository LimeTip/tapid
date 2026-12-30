use crate::error::ProvenanceError;
use base64::{Engine, engine::general_purpose::STANDARD};
use der::Decode;
use serde::Deserialize;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use x509_cert::{Certificate, spki::SubjectPublicKeyInfoOwned};

const PUBLIC_GOOD: &[u8] = include_bytes!("sigstore-public-good-trusted-root.json");

/// Pinned Sigstore authorities: Fulcio certificate chains and Rekor log keys.
#[derive(Clone, Debug)]
pub struct TrustRoot {
    pub(crate) authorities: Vec<CertificateAuthority>,
    pub(crate) logs: Vec<TransparencyLog>,
}

#[derive(Clone, Debug)]
pub(crate) struct CertificateAuthority {
    pub(crate) window: Window,
    pub(crate) certificates: Vec<Certificate>,
}

#[derive(Clone, Debug)]
pub(crate) struct TransparencyLog {
    pub(crate) window: Window,
    pub(crate) key_id: Vec<u8>,
    pub(crate) key: p256::ecdsa::VerifyingKey,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Window {
    start: i64,
    end: Option<i64>,
}

impl Window {
    pub(crate) fn contains(&self, time: i64) -> bool {
        time >= self.start && self.end.is_none_or(|end| time <= end)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RootFile {
    #[serde(default)]
    tlogs: Vec<LogFile>,
    #[serde(default)]
    certificate_authorities: Vec<AuthorityFile>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LogFile {
    public_key: KeyFile,
    log_id: LogIdFile,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeyFile {
    raw_bytes: String,
    key_details: String,
    valid_for: ValidFor,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LogIdFile {
    key_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuthorityFile {
    valid_for: ValidFor,
    cert_chain: CertChainFile,
}

#[derive(Deserialize)]
struct CertChainFile {
    certificates: Vec<RawCert>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawCert {
    raw_bytes: String,
}

#[derive(Deserialize)]
struct ValidFor {
    start: String,
    end: Option<String>,
}

impl TrustRoot {
    /// Snapshot of the Sigstore public-good instance (see ADR 0017).
    pub fn sigstore_public_good() -> Self {
        Self::from_json(PUBLIC_GOOD).expect("embedded Sigstore trusted root is valid")
    }

    /// Parse a Sigstore `trusted_root.json`. Log keys other than ECDSA P-256 are ignored.
    pub fn from_json(bytes: &[u8]) -> Result<Self, ProvenanceError> {
        let invalid = |why: &str| ProvenanceError::InvalidTrustRoot(why.into());
        let file: RootFile = serde_json::from_slice(bytes)
            .map_err(|e| ProvenanceError::InvalidTrustRoot(e.to_string()))?;
        let mut authorities = Vec::new();
        for authority in file.certificate_authorities {
            let certificates = authority
                .cert_chain
                .certificates
                .iter()
                .map(|raw| {
                    let der = STANDARD
                        .decode(&raw.raw_bytes)
                        .map_err(|_| invalid("certificate base64"))?;
                    Certificate::from_der(&der).map_err(|_| invalid("certificate DER"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            authorities.push(CertificateAuthority {
                window: window(&authority.valid_for)?,
                certificates,
            });
        }
        let mut logs = Vec::new();
        for log in file.tlogs {
            if log.public_key.key_details != "PKIX_ECDSA_P256_SHA_256" {
                continue;
            }
            let der = STANDARD
                .decode(&log.public_key.raw_bytes)
                .map_err(|_| invalid("log key base64"))?;
            let spki =
                SubjectPublicKeyInfoOwned::from_der(&der).map_err(|_| invalid("log key DER"))?;
            let point = spki.subject_public_key.raw_bytes();
            let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(point)
                .map_err(|_| invalid("log key point"))?;
            logs.push(TransparencyLog {
                window: window(&log.public_key.valid_for)?,
                key_id: STANDARD
                    .decode(&log.log_id.key_id)
                    .map_err(|_| invalid("log id base64"))?,
                key,
            });
        }
        if authorities.is_empty() || logs.is_empty() {
            return Err(invalid(
                "needs at least one certificate authority and one P-256 log",
            ));
        }
        Ok(Self { authorities, logs })
    }

    /// A root with its certificate authorities removed, for tests of untrusted chains.
    #[doc(hidden)]
    pub fn without_authorities(mut self) -> Self {
        self.authorities.clear();
        self
    }
}

fn window(valid: &ValidFor) -> Result<Window, ProvenanceError> {
    let parse = |value: &str| {
        OffsetDateTime::parse(value, &Rfc3339)
            .map(|t| t.unix_timestamp())
            .map_err(|_| ProvenanceError::InvalidTrustRoot("validity timestamp".into()))
    };
    Ok(Window {
        start: parse(&valid.start)?,
        end: valid.end.as_deref().map(parse).transpose()?,
    })
}
