//! Read-only registry metadata clients with an injected HTTP boundary.
#![deny(unsafe_code)]

mod artifact;
mod client;
mod errors;
mod host_program;
mod jsr;
mod models;
mod npm;
mod response;
mod tls;
mod transport;

pub use artifact::download_artifact;
pub use client::{RegistryClient, RegistryTransport};
pub use errors::{ClientError, MetadataError, RegistryClientError, TransportError};
pub use host_program::{find_host_program, host_program_directories};
pub use jsr::{JsrRegistry, jsr_dependency_name, validate_jsr_artifact_manifest};
pub use models::{
    FetchMode, PackageMetadata, RawPackageMetadata, RawRegistrySnapshot, RegistryArtifact,
    RegistryKind, RegistryPackageId, RegistrySnapshot,
};
pub use npm::{NPM_ATTESTATION_MAX_BYTES, NpmPackageEvidence, NpmRegistry};
pub use tls::{CA_BUNDLE_VARIABLES, extra_root_certificates, with_extra_roots};
pub use transport::{HttpResponse, HttpTransport, HttpsTransport};

mod git;
pub use git::GitDependency;

pub use tapid_core::PackagePlatform;
