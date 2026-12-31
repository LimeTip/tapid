use super::outcome::{ErrorKind, OperationalError};
use std::{collections::BTreeMap, path::Path};
use tapid_core::PackageVersion;
use tapid_registry_client::{NpmPackageEvidence, NpmRegistry, RegistryClientError};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

#[derive(Clone, Copy, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ByteIntegrity {
    NotChecked,
    VerifiedMatch,
    Mismatch,
    MissingExpectedIntegrity,
}

/// How provenance should be obtained for `explain`.
pub(crate) enum ProvenanceSource<'a> {
    /// Leave the registry's attestation reference unverified and unfetched.
    Off,
    /// Fetch the attestation document from the package's configured registry.
    Registry,
    /// Read a local attestation document (offline verification).
    File(&'a Path),
}

pub(crate) enum ProvenanceReport {
    NotChecked,
    /// The registry reported no attestation for this version.
    NotReported,
    Verified {
        claims: Box<tapid_provenance::VerifiedProvenance>,
        /// What the statement digest was compared with.
        bound_to: &'static str,
    },
    Failed {
        code: &'static str,
        message: String,
    },
}

pub(crate) struct ExplainReport {
    /// The attestation document came from `--attestations-file`, not a registry request.
    pub(crate) attestation_from_file: bool,
    pub(crate) evidence: NpmPackageEvidence,
    pub(crate) source: String,
    pub(crate) byte_integrity: ByteIntegrity,
    pub(crate) actual_integrity: Option<String>,
    pub(crate) metadata_fetched_at: Option<String>,
    pub(crate) metadata_read_at: Option<String>,
    pub(crate) bytes_checked_at: Option<String>,
    pub(crate) provenance: ProvenanceReport,
}

pub(crate) fn explain(
    spec: &str,
    project: &Path,
    metadata_file: Option<&Path>,
    artifact_file: Option<&Path>,
    provenance: ProvenanceSource<'_>,
) -> Result<ExplainReport, OperationalError> {
    let (package, version) = crate::package_spec::parse(spec);
    let version: PackageVersion = version.parse().map_err(|_| {
        OperationalError::new(
            ErrorKind::InvalidRequest,
            "explain requires <package>@<exact-version>",
        )
    })?;
    if package.starts_with("jsr:") {
        return Err(OperationalError::new(
            ErrorKind::InvalidRequest,
            "explain currently supports npm packages only",
        ));
    }
    let config = crate::registry::RegistryConfig::load(project)
        .map_err(|error| OperationalError::new(ErrorKind::RegistryConfiguration, error))?;
    let (origin, name) = config
        .identity_for_spec(package)
        .map_err(|error| OperationalError::new(ErrorKind::InvalidRequest, error))?;
    let mut cache = BTreeMap::new();
    let (evidence, source, metadata_fetched_at, metadata_read_at) = if let Some(path) =
        metadata_file
    {
        let body =
            crate::filesystem::read::read_bounded_file(path, 32 * 1024 * 1024).map_err(|_| {
                OperationalError::new(
                    ErrorKind::RegistryMetadata,
                    "cannot read metadata snapshot as a regular file within 32 MiB",
                )
            })?;
        let evidence = NpmPackageEvidence::from_metadata(&origin, name.clone(), &version, &body)
            .map_err(|error| OperationalError::from_source(ErrorKind::RegistryMetadata, error))?;
        (
            evidence,
            format!("local metadata snapshot {}", path.display()),
            None,
            Some(observed_at()?),
        )
    } else {
        let transport = crate::online::metadata_transport_for_package(
            &mut cache,
            &config,
            &origin,
            &name,
            &config.configured_origins(),
        )?;
        let evidence = NpmRegistry::new(transport, origin.clone())
            .inspect(name.as_str(), &version)
            .map_err(|error| {
                let kind = match &error {
                    RegistryClientError::Transport(_) => ErrorKind::RegistryTransport,
                    RegistryClientError::Metadata(_) => ErrorKind::RegistryMetadata,
                };
                OperationalError::from_source(kind, error)
            })?;
        (
            evidence,
            format!("{}/{}", origin, name.as_str().replace('/', "%2F")),
            Some(observed_at()?),
            None,
        )
    };
    let mut local_digest = None;
    let mut report = ExplainReport {
        attestation_from_file: false,
        evidence,
        source,
        byte_integrity: ByteIntegrity::NotChecked,
        actual_integrity: None,
        metadata_fetched_at,
        metadata_read_at,
        bytes_checked_at: None,
        provenance: ProvenanceReport::NotChecked,
    };
    if let Some(path) = artifact_file {
        let bytes =
            crate::filesystem::read::read_bounded_file(path, 512 * 1024 * 1024).map_err(|_| {
                OperationalError::new(
                    ErrorKind::InvalidData,
                    "cannot read artifact as a regular file within 512 MiB",
                )
            })?;
        let actual = crate::online::integrity(&bytes);
        report.byte_integrity = match &report.evidence.integrity {
            Some(expected) if *expected == actual => ByteIntegrity::VerifiedMatch,
            Some(_) => ByteIntegrity::Mismatch,
            None => ByteIntegrity::MissingExpectedIntegrity,
        };
        report.actual_integrity = Some(actual.to_string());
        report.bytes_checked_at = Some(observed_at()?);
        local_digest = Some(actual);
    }
    report.provenance = match provenance {
        ProvenanceSource::Off => ProvenanceReport::NotChecked,
        ProvenanceSource::File(path) => {
            report.attestation_from_file = true;
            let document = crate::filesystem::read::read_bounded_file(
                path,
                tapid_provenance::MAX_DOCUMENT_BYTES,
            )
            .map_err(|_| {
                OperationalError::new(
                    ErrorKind::InvalidData,
                    "cannot read attestation document as a regular file within 1 MiB",
                )
            })?;
            verify_provenance(&report.evidence, local_digest.as_ref(), &document)
        }
        ProvenanceSource::Registry => {
            if metadata_file.is_some() {
                return Err(OperationalError::new(
                    ErrorKind::InvalidRequest,
                    "--provenance fetches from the registry; use --attestations-file with --registry-metadata",
                ));
            }
            let transport = crate::online::metadata_transport_for_package(
                &mut cache,
                &config,
                &origin,
                &name,
                &config.configured_origins(),
            )?;
            match NpmRegistry::new(transport, origin.clone()).fetch_attestations(&report.evidence) {
                Ok(None) => ProvenanceReport::NotReported,
                Ok(Some(document)) => {
                    verify_provenance(&report.evidence, local_digest.as_ref(), &document)
                }
                Err(error) => {
                    let kind = match &error {
                        RegistryClientError::Transport(_) => ErrorKind::RegistryTransport,
                        RegistryClientError::Metadata(_) => ErrorKind::RegistryMetadata,
                    };
                    return Err(OperationalError::from_source(kind, error));
                }
            }
        }
    };
    Ok(report)
}

/// Verify against the local artifact's digest when supplied, otherwise the
/// registry-declared integrity. Either way the statement must name this exact
/// package version; a missing digest is a failure, never a pass.
fn verify_provenance(
    evidence: &NpmPackageEvidence,
    local_digest: Option<&tapid_core::PackageIntegrity>,
    document: &[u8],
) -> ProvenanceReport {
    let (integrity, bound_to) = match (local_digest, &evidence.integrity) {
        (Some(local), _) => (local, "local_artifact"),
        (None, Some(registry)) => (registry, "registry_integrity"),
        (None, None) => {
            return ProvenanceReport::Failed {
                code: "PROVENANCE_DIGEST_UNAVAILABLE",
                message: "registry integrity is missing and no --artifact-file was supplied".into(),
            };
        }
    };
    match verify_attestation(
        evidence.identity.name.as_str(),
        &evidence.identity.version.to_string(),
        integrity,
        document,
    ) {
        Ok(claims) => ProvenanceReport::Verified {
            claims: Box::new(claims),
            bound_to,
        },
        Err(error) => ProvenanceReport::Failed {
            code: error.code(),
            message: error.to_string(),
        },
    }
}

/// Verify an attestation document for one exact package version and archive digest.
pub(crate) fn verify_attestation(
    name: &str,
    version: &str,
    integrity: &tapid_core::PackageIntegrity,
    document: &[u8],
) -> Result<tapid_provenance::VerifiedProvenance, tapid_provenance::ProvenanceError> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let digest = integrity
        .as_str()
        .strip_prefix("sha512-")
        .and_then(|encoded| STANDARD.decode(encoded).ok())
        .unwrap_or_default();
    tapid_provenance::verify_npm_provenance(
        document,
        &tapid_provenance::ExpectedPackage {
            name,
            version,
            sha512: &digest,
        },
        &tapid_provenance::TrustRoot::sigstore_public_good(),
    )
}

fn observed_at() -> Result<String, OperationalError> {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .map_err(|error| OperationalError::from_source(ErrorKind::InvalidData, error))
}
