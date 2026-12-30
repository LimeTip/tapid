use super::{diagnostic, emit, envelope, recorded_text};
use serde_json::json;
use std::process::ExitCode;

pub(crate) fn explain(
    report: Result<
        &crate::application::explain::ExplainReport,
        &crate::application::outcome::OperationalError,
    >,
) -> ExitCode {
    let report = match report {
        Ok(report) => report,
        Err(error) => {
            let mut result = envelope("explain", "failure", None);
            diagnostic::record(&mut result, error, "operation");
            return emit(result, 1);
        }
    };
    use crate::application::explain::ProvenanceReport;
    let mismatch = report.byte_integrity == crate::application::explain::ByteIntegrity::Mismatch;
    let provenance_failed = matches!(report.provenance, ProvenanceReport::Failed { .. });
    let mut result = envelope(
        "explain",
        if mismatch || provenance_failed {
            "failure"
        } else {
            "success"
        },
        None,
    );
    let mut truncated = Vec::new();
    let evidence = &report.evidence;
    let source = recorded_text(&report.source, "/data/source", &mut truncated);
    let artifact = evidence
        .artifact_url
        .as_ref()
        .map(|url| recorded_text(url, "/data/artifact", &mut truncated));
    let attestation = evidence
        .attestation_url
        .as_ref()
        .map(|url| recorded_text(url, "/data/provenance/reference", &mut truncated));
    let name = recorded_text(&evidence.identity.name, "/data/package", &mut truncated);
    let version = recorded_text(&evidence.identity.version, "/data/version", &mut truncated);
    let registry = recorded_text(
        &evidence.identity.registry,
        "/data/registry",
        &mut truncated,
    );
    result["data"] = json!({
        "package": name,
        "version": version,
        "registry": registry,
        "source": source,
        "metadata_fetched_at": report.metadata_fetched_at,
        "metadata_read_at": report.metadata_read_at,
        "source_timestamp": evidence.modified_at,
        "source_timestamp_status": if evidence.modified_at.is_some() { "reported" } else { "missing" },
        "published_at": evidence.published_at,
        "freshness": "unknown",
        "artifact": artifact,
        "registry_integrity": {
            "status": if evidence.integrity.is_some() { "reported" } else { "missing" },
            "value": evidence.integrity.as_ref().map(ToString::to_string),
        },
        "byte_integrity": {"status": report.byte_integrity, "actual": report.actual_integrity, "scope": report.actual_integrity.as_ref().map(|_| "supplied_local_artifact"), "checked_at": report.bytes_checked_at},
        "registry_signatures": {"status": if evidence.signature_count.is_some() { "unverified" } else { "missing" }, "count": evidence.signature_count},
        "provenance": provenance_data(report, attestation, &mut truncated),
        "publisher_identity": publisher_identity(&report.provenance),
        "vulnerabilities": {"status": "unavailable", "reason": "no_provider_queried"},
        "malware_analysis": {"status": "not_performed"},
        "human_review": {"status": "unavailable"},
        "limitations": ["Digest matches do not establish package safety, publisher identity, or intended content.", "Registry signatures are not verified. Attestation references are verified only with --provenance or --attestations-file.", "Observation times and registry-reported timestamps do not establish evidence freshness."]
    });
    truncated.sort();
    result["truncated_fields"] = json!(truncated);
    if mismatch {
        let context = crate::application::outcome::DiagnosticContext::comparison(
            "artifact_integrity",
            Some("sha512"),
            evidence
                .integrity
                .as_ref()
                .expect("mismatch requires expected integrity"),
            report
                .actual_integrity
                .as_ref()
                .expect("mismatch requires observed integrity"),
        );
        let error = crate::application::outcome::OperationalError::new(
            crate::application::outcome::ErrorKind::Integrity,
            "integrity mismatch",
        )
        .with_diagnostic(context)
        .for_package((&evidence.identity).into());
        diagnostic::record(&mut result, &error, "operation");
    }
    if let ProvenanceReport::Failed { code, message } = &report.provenance {
        let error = crate::application::outcome::OperationalError::new(
            crate::application::outcome::ErrorKind::InvalidData,
            format!("provenance verification failed ({code}): {message}"),
        )
        .for_package((&evidence.identity).into());
        diagnostic::record(&mut result, &error, "operation");
    }
    emit(result, u8::from(mismatch || provenance_failed))
}

fn provenance_data(
    report: &crate::application::explain::ExplainReport,
    reference: Option<String>,
    truncated: &mut Vec<String>,
) -> serde_json::Value {
    use crate::application::explain::ProvenanceReport;
    let reported = report.evidence.attestation_url.is_some();
    let (document_source, fetched) = if report.attestation_from_file {
        ("local_file", false)
    } else {
        ("registry", true)
    };
    match &report.provenance {
        ProvenanceReport::NotChecked => json!({
            "status": if reported { "unverified" } else { "missing" },
            "reference": reference,
            "fetched": false,
        }),
        ProvenanceReport::NotReported => {
            json!({"status": "missing", "reference": reference, "fetched": reported})
        }
        ProvenanceReport::Failed { code, message } => json!({
            "status": "failed",
            "code": code,
            "message": recorded_text(message, "/data/provenance/message", truncated),
            "reference": reference,
            "document_source": document_source,
            "fetched": fetched,
        }),
        ProvenanceReport::Verified { claims, bound_to } => {
            let signer = &claims.signer;
            let mut field = |value: &str, name: &str| {
                recorded_text(value, &format!("/data/provenance/{name}"), truncated)
            };
            json!({
                "status": "verified",
                "reference": reference,
                "document_source": document_source,
                "fetched": fetched,
                "trust_root": "sigstore_public_good",
                "digest_bound_to": bound_to,
                "source_repository": field(&signer.source_repository, "source_repository"),
                "source_commit": signer.source_commit.as_deref().map(|v| field(v, "source_commit")),
                "source_ref": signer.source_ref.as_deref().map(|v| field(v, "source_ref")),
                "workflow_path": claims.build.workflow_path.as_deref().map(|v| field(v, "workflow_path")),
                "build_type": claims.build.build_type.as_deref().map(|v| field(v, "build_type")),
                "signer_identity": field(&signer.subject, "signer_identity"),
                "oidc_issuer": field(&signer.oidc_issuer, "oidc_issuer"),
                "transparency_log": {"index": claims.log.log_index, "integrated_time": claims.log.integrated_time},
            })
        }
    }
}

fn publisher_identity(
    provenance: &crate::application::explain::ProvenanceReport,
) -> serde_json::Value {
    match provenance {
        crate::application::explain::ProvenanceReport::Verified { .. } => {
            json!({"status": "oidc_identity_verified"})
        }
        _ => json!({"status": "not_verified"}),
    }
}
