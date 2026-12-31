//! The in-toto statement: subject binding and agreement with the signing certificate.
use crate::{bundle::SLSA_PROVENANCE_V1, certificate::SignerIdentity, error::ProvenanceError};
use serde::Deserialize;
use serde_json::Value;

const STATEMENT_V1: &str = "https://in-toto.io/Statement/v1";

/// The exact registry package and tarball the caller expects.
#[derive(Clone, Copy, Debug)]
pub struct ExpectedPackage<'a> {
    /// npm package name, scoped names included (`@scope/name`).
    pub name: &'a str,
    pub version: &'a str,
    /// SHA-512 of the tarball, from the registry integrity or computed from local bytes.
    pub sha512: &'a [u8],
}

#[derive(Deserialize)]
struct Statement {
    #[serde(rename = "_type")]
    kind: String,
    #[serde(rename = "predicateType")]
    predicate_type: String,
    subject: Vec<Subject>,
    predicate: Value,
}

#[derive(Deserialize)]
struct Subject {
    name: String,
    #[serde(default)]
    digest: std::collections::BTreeMap<String, String>,
}

/// Build details the predicate states, after agreement with the certificate.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BuildClaims {
    pub build_type: Option<String>,
    pub workflow_path: Option<String>,
}

pub(crate) fn check(
    payload: &[u8],
    expected: &ExpectedPackage<'_>,
    signer: &SignerIdentity,
) -> Result<BuildClaims, ProvenanceError> {
    let statement: Statement =
        serde_json::from_slice(payload).map_err(|e| ProvenanceError::Malformed(e.to_string()))?;
    if statement.kind != STATEMENT_V1 || statement.predicate_type != SLSA_PROVENANCE_V1 {
        return Err(ProvenanceError::Malformed(
            "not an in-toto v1 SLSA provenance statement".into(),
        ));
    }
    let purl = format!(
        "pkg:npm/{}@{}",
        expected.name.replacen('@', "%40", 1),
        expected.version
    );
    let digest = hex(expected.sha512);
    let named: Vec<&Subject> = statement
        .subject
        .iter()
        .filter(|s| s.name == purl)
        .collect();
    if named.is_empty() {
        return Err(ProvenanceError::SubjectMismatch);
    }
    // A subject named for this package must bind exactly this tarball.
    if !named
        .iter()
        .all(|s| s.digest.get("sha512").is_some_and(|d| *d == digest))
    {
        return Err(ProvenanceError::DigestMismatch);
    }
    let params = &statement.predicate["buildDefinition"]["externalParameters"]["workflow"];
    agree(
        params["repository"].as_str(),
        Some(&signer.source_repository),
        "repository",
    )?;
    agree(params["ref"].as_str(), signer.source_ref.as_deref(), "ref")?;
    Ok(BuildClaims {
        build_type: statement.predicate["buildDefinition"]["buildType"]
            .as_str()
            .map(str::to_owned),
        workflow_path: params["path"].as_str().map(str::to_owned),
    })
}

/// Both sides must agree whenever both state a value.
fn agree(
    predicate: Option<&str>,
    certificate: Option<&str>,
    field: &'static str,
) -> Result<(), ProvenanceError> {
    match (predicate, certificate) {
        (Some(a), Some(b)) if a != b => Err(ProvenanceError::PredicateMismatch(field)),
        _ => Ok(()),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signer(repository: &str, reference: Option<&str>) -> SignerIdentity {
        SignerIdentity {
            subject: "https://github.com/o/r/.github/workflows/release.yml@refs/heads/main".into(),
            oidc_issuer: "https://token.actions.githubusercontent.com".into(),
            source_repository: repository.into(),
            source_repository_id: None,
            source_owner_id: None,
            source_commit: None,
            source_ref: reference.map(str::to_owned),
            build_config_uri: None,
            build_trigger: None,
            run_invocation: None,
        }
    }

    fn payload(repository: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "_type": STATEMENT_V1,
            "predicateType": SLSA_PROVENANCE_V1,
            "subject": [{"name": "pkg:npm/%40o/p@1.0.0", "digest": {"sha512": "ab"}}],
            "predicate": {"buildDefinition": {"externalParameters": {"workflow": {
                "repository": repository, "ref": "refs/heads/main", "path": ".github/workflows/release.yml"
            }}}}
        }))
        .unwrap()
    }

    const EXPECTED: ExpectedPackage<'static> = ExpectedPackage {
        name: "@o/p",
        version: "1.0.0",
        sha512: &[0xab],
    };

    #[test]
    fn scoped_names_use_percent_encoded_purls() {
        let claims = check(
            &payload("https://github.com/o/r"),
            &EXPECTED,
            &signer("https://github.com/o/r", Some("refs/heads/main")),
        )
        .unwrap();
        assert_eq!(
            claims.workflow_path.as_deref(),
            Some(".github/workflows/release.yml")
        );
    }

    #[test]
    fn predicate_must_agree_with_the_certificate() {
        let forged = payload("https://github.com/attacker/r");
        let error = check(&forged, &EXPECTED, &signer("https://github.com/o/r", None)).unwrap_err();
        assert_eq!(error, ProvenanceError::PredicateMismatch("repository"));
        let error = check(
            &payload("https://github.com/o/r"),
            &EXPECTED,
            &signer("https://github.com/o/r", Some("refs/heads/evil")),
        )
        .unwrap_err();
        assert_eq!(error, ProvenanceError::PredicateMismatch("ref"));
    }
}
