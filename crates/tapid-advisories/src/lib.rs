//! Offline matching of public OSV advisory snapshots.
//!
//! OSV data is unsigned. A match says that the supplied snapshot lists the
//! exact package version, not that an authenticated issuer reported it, and
//! an empty result says nothing about bytes or runtime safety. Callers must
//! apply only npm-registry identities: the OSV `npm` ecosystem describes the
//! public npm registry, and a private package with the same name is unrelated.
//! Live queries happen only through `query_npm`, which callers must gate behind
//! an explicit opt-in.
#![deny(unsafe_code)]

mod online;
mod osv;
mod time;

pub use online::{
    MalwareAnswer, OSV_API, OnlineError, OsvRequest, https_transport, query_npm, query_npm_malware,
};

pub use osv::{OsvSnapshot, PackageCheck, SnapshotError};
