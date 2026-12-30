use crate::application::explain::{ByteIntegrity, ProvenanceReport, ProvenanceSource};
use crate::output::json::text;
use clap::Args as ClapArgs;
use std::{path::PathBuf, process::ExitCode};

#[derive(Debug, ClapArgs)]
pub(crate) struct Args {
    /// Exact npm package version, including scoped names.
    pub(crate) package: String,
    /// Directory whose tapid.toml supplies registry routing. No manifest is required.
    #[arg(long, default_value = ".")]
    pub(crate) project_dir: PathBuf,
    /// Read a local full npm metadata snapshot instead of contacting the registry.
    #[arg(long)]
    pub(crate) registry_metadata: Option<PathBuf>,
    /// Check a local artifact's bytes against the registry-declared SHA-512 integrity.
    #[arg(long)]
    pub(crate) artifact_file: Option<PathBuf>,
    /// Fetch the registry's attestation and verify its Sigstore provenance for this exact package.
    #[arg(long, conflicts_with = "attestations_file")]
    pub(crate) provenance: bool,
    /// Verify provenance from a local npm attestation document instead of the registry.
    #[arg(long)]
    pub(crate) attestations_file: Option<PathBuf>,
}

pub(crate) fn run(args: Args, json: bool) -> ExitCode {
    let report = match crate::application::explain::explain(
        &args.package,
        &args.project_dir,
        args.registry_metadata.as_deref(),
        args.artifact_file.as_deref(),
        match (&args.attestations_file, args.provenance) {
            (Some(path), _) => ProvenanceSource::File(path),
            (None, true) => ProvenanceSource::Registry,
            (None, false) => ProvenanceSource::Off,
        },
    ) {
        Ok(report) => report,
        Err(error) => {
            if json {
                return crate::output::json::explain(Err(&error));
            }
            eprintln!("error: {error}");
            eprintln!("diagnostic: {}", error.kind.code());
            return ExitCode::from(1);
        }
    };
    if json {
        return crate::output::json::explain(Ok(&report));
    }
    let evidence = &report.evidence;
    println!(
        "{}@{}",
        evidence.identity.name,
        text(&evidence.identity.version).0
    );
    println!("Registry: {}", evidence.identity.registry);
    println!("Evidence source: {}", text(&report.source).0);
    if let Some(timestamp) = &report.metadata_fetched_at {
        println!("Metadata fetched at: {timestamp}");
    }
    if let Some(timestamp) = &report.metadata_read_at {
        println!("Metadata snapshot read at: {timestamp}");
    }
    match &evidence.modified_at {
        Some(timestamp) => {
            println!("Registry-reported metadata modification time: {timestamp}, unverified")
        }
        None => println!("Evidence source timestamp: unavailable"),
    }
    match &evidence.published_at {
        Some(timestamp) => println!("Registry-reported publication time: {timestamp}, unverified"),
        None => println!("Registry-reported publication time: unavailable"),
    }
    println!("Evidence freshness: unknown; observation times do not establish source freshness");
    match &evidence.artifact_url {
        Some(url) => println!("Registry-reported artifact: {}", text(url).0),
        None => println!("Registry-reported artifact: missing"),
    }
    match &evidence.integrity {
        Some(integrity) => println!("Registry-reported integrity: {integrity}"),
        None => println!("Registry-reported integrity: missing"),
    }
    println!(
        "Byte integrity: {}",
        match report.byte_integrity {
            ByteIntegrity::VerifiedMatch => "verified match for the supplied local artifact",
            ByteIntegrity::Mismatch => "MISMATCH for the supplied local artifact",
            ByteIntegrity::MissingExpectedIntegrity =>
                "unavailable; registry-declared integrity is missing",
            ByteIntegrity::NotChecked => "not checked; use --artifact-file to check local bytes",
        }
    );
    if let Some(actual) = &report.actual_integrity {
        println!("Observed local artifact integrity: {actual}");
    }
    if let Some(timestamp) = &report.bytes_checked_at {
        println!("Local bytes checked at: {timestamp}");
    }
    match evidence.signature_count {
        Some(count) => println!("Registry signatures: {count} reported, unverified"),
        None => println!("Registry signatures: missing; not verified"),
    }
    match &report.provenance {
        ProvenanceReport::NotChecked => match &evidence.attestation_url {
            Some(url) => println!(
                "Provenance: registry-reported attestation reference {}, unverified; not fetched; use --provenance to verify",
                text(url).0
            ),
            None => println!("Provenance: missing attestation reference; not verified"),
        },
        ProvenanceReport::NotReported => {
            println!("Provenance: the registry reported no attestation; not verified")
        }
        ProvenanceReport::Failed { code, message } => {
            println!(
                "Provenance: VERIFICATION FAILED ({code}): {}",
                text(message).0
            )
        }
        ProvenanceReport::Verified { claims, bound_to } => {
            let signer = &claims.signer;
            println!("Provenance: verified Sigstore SLSA provenance (digest bound to {bound_to})");
            println!(
                "Provenance source repository: {}",
                text(&signer.source_repository).0
            );
            if let Some(commit) = &signer.source_commit {
                println!("Provenance source commit: {}", text(commit).0);
            }
            if let Some(reference) = &signer.source_ref {
                println!("Provenance source ref: {}", text(reference).0);
            }
            println!("Provenance signer identity: {}", text(&signer.subject).0);
            println!("Provenance OIDC issuer: {}", text(&signer.oidc_issuer).0);
            println!(
                "Provenance transparency log index: {}",
                claims.log.log_index
            );
        }
    }
    if matches!(report.provenance, ProvenanceReport::Verified { .. }) {
        println!(
            "Publisher identity: the OIDC identity above signed this build; it does not establish package safety"
        );
    } else {
        println!("Publisher identity: not verified");
    }
    println!("Vulnerabilities: unavailable; no vulnerability provider queried, status unknown");
    println!("Malware analysis: not performed");
    println!("Human review: unavailable");
    println!(
        "A digest match does not establish package safety, publisher identity, or intended content."
    );
    if let ProvenanceReport::Failed { code, .. } = &report.provenance {
        eprintln!("diagnostic: {code}");
        return ExitCode::from(1);
    }
    if report.byte_integrity == ByteIntegrity::Mismatch {
        eprintln!("diagnostic: INTEGRITY_MISMATCH");
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}
