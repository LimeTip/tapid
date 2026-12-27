use crate::application::outcome::{OperationFailure, OperationOutcome};
use clap::{Args as ClapArgs, ValueEnum};
use serde_json::json;
use std::{path::PathBuf, process::ExitCode};

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub(crate) enum Format {
    /// CycloneDX 1.6 JSON.
    Cyclonedx,
    /// SPDX 2.3 JSON.
    Spdx,
}

impl Format {
    fn name(self) -> &'static str {
        match self {
            Self::Cyclonedx => "cyclonedx",
            Self::Spdx => "spdx",
        }
    }
}

#[derive(Debug, ClapArgs)]
pub(crate) struct Args {
    /// Document format to print.
    #[arg(long, value_enum, default_value = "cyclonedx")]
    pub(crate) format: Format,
    /// Project directory containing package.json and tapid.lock.
    #[arg(long, value_name = "PATH", default_value = ".")]
    pub(crate) project_dir: PathBuf,
}

/// RFC 3339 UTC time from `SOURCE_DATE_EPOCH`, the reproducible-builds convention.
fn source_date() -> Option<String> {
    let seconds = std::env::var("SOURCE_DATE_EPOCH")
        .ok()?
        .trim()
        .parse::<i64>()
        .ok()?;
    time::OffsetDateTime::from_unix_timestamp(seconds)
        .ok()?
        .format(&time::format_description::well_known::Rfc3339)
        .ok()
}

/// Print one SBOM document derived from `tapid.lock`. Reads project files only.
pub(crate) fn run(args: Args, json: bool) -> ExitCode {
    let inventory = match crate::application::sbom::inventory(&args.project_dir) {
        Ok(inventory) => inventory,
        Err(error) => {
            let failure = OperationFailure::unchanged(&args.project_dir, error);
            return crate::output::json::failure_or_human(&failure, "sbom", json);
        }
    };
    let timestamp = source_date();
    let (document, spec) = match args.format {
        Format::Cyclonedx => (
            crate::output::sbom::cyclonedx(&inventory, timestamp.as_deref()),
            crate::output::sbom::CYCLONEDX_SPEC,
        ),
        Format::Spdx => (
            // SPDX requires a creation time; without SOURCE_DATE_EPOCH the Unix epoch
            // stands in so output stays reproducible. It is not the generation time.
            crate::output::sbom::spdx(
                &inventory,
                timestamp.as_deref().unwrap_or("1970-01-01T00:00:00Z"),
            ),
            crate::output::sbom::SPDX_SPEC,
        ),
    };
    if json {
        let mut limitations = vec![
            "licenses are not recorded in tapid.lock and are reported as NOASSERTION or omitted",
            "derived from the lockfile; installed node_modules content is not inspected",
        ];
        limitations.push(
            "peer dependencies with several candidate providers get no dependency edge; see tapid:unresolved-peers",
        );
        if !inventory.roots_recorded {
            limitations.push("lockfile records no roots; every locked package is listed");
        }
        return crate::output::json::completed(
            &OperationOutcome::unchanged(&args.project_dir),
            "sbom",
            json!({
                "format": args.format.name(),
                "spec_version": spec,
                "component_count": inventory.components.len(),
                "document": document,
                "limitations": limitations,
            }),
        );
    }
    match serde_json::to_string_pretty(&document) {
        Ok(text) => {
            println!("{text}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("error: cannot render SBOM: {error}");
            ExitCode::from(1)
        }
    }
}
