//! Asks OSV which versions inside the release-age cooldown fix a serious advisory in the
//! version a project would get instead.
//!
//! OSV data is unsigned, so this module only collects what GitHub-reviewed advisories say.
//! `tapid_policy::release_age` decides whether that ends a cooldown. Only exact public npm
//! names and versions are sent, and only for a package with a version inside the cooldown.
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tapid_advisories::{FixQuery, OnlineError};
use tapid_policy::release_age::ReviewedFix;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(8);
const TOTAL_TIMEOUT: Duration = Duration::from_secs(20);
const UNAVAILABLE: &str = "RELEASE_AGE_FAST_PATH_OSV_UNAVAILABLE";
const RESPONSE_INVALID: &str = "RELEASE_AGE_FAST_PATH_OSV_RESPONSE_INVALID";

type Answer = Result<Vec<Vec<tapid_advisories::ReviewedFix>>, OnlineError>;
type Ask = dyn FnMut(&[FixQuery]) -> Answer + Send;

/// Shared between every configuration load in one invocation, so that a service that
/// does not answer is waited for once.
#[derive(Clone, Default)]
pub(crate) struct SecurityFixLookup(Arc<Mutex<State>>);

#[derive(Default)]
struct State {
    failed: Option<&'static str>,
    ask: Option<Box<Ask>>,
}

impl std::fmt::Debug for SecurityFixLookup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("SecurityFixLookup").finish()
    }
}

impl SecurityFixLookup {
    #[cfg(test)]
    pub(crate) fn answering(ask: impl FnMut(&[FixQuery]) -> Answer + Send + 'static) -> Self {
        let lookup = Self::default();
        lookup.0.lock().unwrap().ask = Some(Box::new(ask));
        lookup
    }

    /// What reviewed advisories say about each version in `queries`, in that order.
    pub(crate) fn claims(
        &self,
        queries: &[FixQuery],
    ) -> Result<Vec<Vec<ReviewedFix>>, &'static str> {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(code) = state.failed {
            return Err(code);
        }
        let answer = match &mut state.ask {
            Some(ask) => ask(queries),
            None => osv(queries),
        };
        let fixes = answer.map_err(|error| {
            let code = match error {
                OnlineError::Unavailable => UNAVAILABLE,
                _ => RESPONSE_INVALID,
            };
            state.failed = Some(code);
            code
        })?;
        let claim = |query: &FixQuery, fix: tapid_advisories::ReviewedFix| ReviewedFix {
            advisory: fix.advisory,
            severity: fix.severity,
            affected_version: query.older.clone(),
            version: fix.version,
            reviewed_at: fix.reviewed_at,
        };
        Ok(queries
            .iter()
            .zip(fixes)
            .map(|(query, fixes)| fixes.into_iter().map(|fix| claim(query, fix)).collect())
            .collect())
    }
}

#[cfg(not(test))]
fn osv(queries: &[FixQuery]) -> Answer {
    let mut transport = tapid_advisories::https_transport(
        tapid_advisories::OSV_API,
        REQUEST_TIMEOUT,
        TOTAL_TIMEOUT,
    )?;
    tapid_advisories::query_npm_fixes(queries, &mut transport)
}

/// Tests must not use the network.
#[cfg(test)]
fn osv(_: &[FixQuery]) -> Answer {
    let _ = (REQUEST_TIMEOUT, TOTAL_TIMEOUT);
    Err(OnlineError::Unavailable)
}
