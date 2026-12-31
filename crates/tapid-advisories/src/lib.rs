//! Offline matching of public OSV advisory snapshots.
//!
//! OSV data is unsigned. A match says that the supplied snapshot lists the
//! exact package version, not that an authenticated issuer reported it, and
//! an empty result says nothing about bytes or runtime safety. Callers must
//! apply only npm-registry identities: the OSV `npm` ecosystem describes the
//! public npm registry, and a private package with the same name is unrelated.
//! Live queries happen only through the `query_npm` functions. Callers decide when a
//! query may happen and must let the project turn it off.
#![deny(unsafe_code)]

mod online;
mod osv;
mod time;

pub use online::{
    FixQuery, MalwareAnswer, OSV_API, OnlineError, OsvRequest, https_transport, query_npm,
    query_npm_fixes, query_npm_malware,
};

pub use osv::{OsvSnapshot, PackageCheck, ReviewedFix, SnapshotError};
