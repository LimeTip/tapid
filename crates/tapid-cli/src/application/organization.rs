//! Rules an organization sets for all its repositories, read with `TAPID_ORG_TOKEN`.
//!
//! With a token set, resolving new versions needs the rules: fetched, or cached for at
//! most a week when they cannot be fetched. Going on without them would let anyone who
//! can block one request turn the organization's rules off. The address is fixed, so a
//! project file cannot send the token elsewhere.

use super::outcome::Warning;
use crate::registry::RegistryConfig;
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};
use tapid_policy::OrganizationRules;
use tapid_registry_client::{HttpTransport, HttpsTransport};

const TOKEN_VARIABLE: &str = "TAPID_ORG_TOKEN";
const ORIGIN: &str = "https://app.limetip.com";
const RULES_URL: &str = "https://app.limetip.com/api/cli/rules";
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_CACHE_SECONDS: i64 = 7 * 86_400;

/// Whether this command may refresh the cached copy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Cache {
    Update,
    ReadOnly,
}

/// Kept as received, so an upgraded Tapid reads it with its own rules.
#[derive(Deserialize, Serialize)]
struct Cached {
    fetched_at: i64,
    body: String,
}

#[derive(Deserialize)]
struct Response {
    rules: OrganizationRules,
}

#[derive(Debug, Eq, PartialEq)]
enum Fetch {
    /// The portal answered with this body.
    Rules(String),
    /// The portal does not know the token.
    Refused,
    Unavailable,
}

pub(crate) fn token() -> Option<std::ffi::OsString> {
    std::env::var_os(TOKEN_VARIABLE).filter(|token| !token.is_empty())
}

/// Puts the organization's rules over the committed ones when a token is set.
pub(crate) fn apply(
    config: RegistryConfig,
    cache: Cache,
    warnings: &mut Vec<Warning>,
) -> Result<RegistryConfig, String> {
    let Some(token) = token() else {
        if config.organization_required() {
            return Err(format!(
                "tapid.toml requires your organization's rules, but {TOKEN_VARIABLE} is not set"
            ));
        }
        return Ok(config);
    };
    let token = token
        .to_str()
        .filter(|token| token.bytes().all(|byte| byte.is_ascii_graphic()))
        .ok_or_else(|| {
            format!(
                "{TOKEN_VARIABLE} is not an organization token; check it for spaces and line breaks"
            )
        })?;
    let path = cache_path(token)?;
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let (rules, from_cache) = rules(&path, cache, now, || fetch(token))?;
    if from_cache {
        warnings.push(Warning::CachedOrganizationRules);
    }
    Ok(config.under_organization(&rules))
}

/// The rules, and whether they are a cached copy.
fn rules(
    path: &Path,
    cache: Cache,
    now: i64,
    fetch: impl FnOnce() -> Fetch,
) -> Result<(OrganizationRules, bool), String> {
    match fetch() {
        Fetch::Rules(body) => {
            let rules = parse(&body)?;
            if cache == Cache::Update {
                store(
                    path,
                    &Cached {
                        fetched_at: now,
                        body,
                    },
                );
            }
            Ok((rules, false))
        }
        Fetch::Refused => {
            if cache == Cache::Update {
                // A removed token must not live on through its cached rules.
                let _ = std::fs::remove_file(path);
            }
            Err(format!(
                "your organization's token was refused; it may have been removed. Ask an organization admin for a new one, then set {TOKEN_VARIABLE}"
            ))
        }
        Fetch::Unavailable => match cached(path, now) {
            Some(cached) => Ok((parse(&cached.body)?, true)),
            None => Err(format!(
                "could not get your organization's rules from {ORIGIN}, and there is no copy from the last 7 days. Check the connection and try again"
            )),
        },
    }
}

fn parse(body: &str) -> Result<OrganizationRules, String> {
    let unsupported = |_| {
        "this version of Tapid does not understand your organization's rules; run tapid upgrade"
            .to_owned()
    };
    let response: Response = serde_json::from_str(body).map_err(|e| unsupported(e.to_string()))?;
    response
        .rules
        .validate()
        .map_err(|e| unsupported(e.to_owned()))?;
    Ok(response.rules)
}

fn fetch(token: &str) -> Fetch {
    let transport = HttpsTransport::new_authenticated(
        [ORIGIN],
        [(ORIGIN, token.to_owned())],
        Duration::from_secs(10),
        MAX_RESPONSE_BYTES,
    );
    // An unusable token and an unreachable portal both leave us without rules.
    let Ok(response) = transport.and_then(|t| t.get_with_accept(RULES_URL, "application/json"))
    else {
        return Fetch::Unavailable;
    };
    match response.status {
        // A network sign-in page also answers 200; it is not the portal.
        200 => match String::from_utf8(response.body) {
            Ok(body) if serde_json::from_str::<serde::de::IgnoredAny>(&body).is_ok() => {
                Fetch::Rules(body)
            }
            _ => Fetch::Unavailable,
        },
        401 => Fetch::Refused,
        _ => Fetch::Unavailable,
    }
}

/// One file per token, named by its hash so the token itself is never written.
fn cache_path(token: &str) -> Result<PathBuf, String> {
    let store = super::install::default_store_root()?;
    let root = store.parent().ok_or("cannot locate Tapid's cache")?;
    let name = crate::filesystem::atomic::digest_bytes(token.as_bytes());
    Ok(root.join("organization").join(format!("{name}.json")))
}

fn cached(path: &Path, now: i64) -> Option<Cached> {
    let bytes = crate::filesystem::read::read_bounded_file(path, 2 * MAX_RESPONSE_BYTES).ok()?;
    let cached: Cached = serde_json::from_slice(&bytes).ok()?;
    // A copy from the future has no known age.
    (0..=MAX_CACHE_SECONDS)
        .contains(&(now - cached.fetched_at))
        .then_some(cached)
}

/// Best effort: without a cache the next install simply needs the portal.
fn store(path: &Path, cached: &Cached) {
    let Some(directory) = path.parent() else {
        return;
    };
    let temporary = directory.join(format!(".{}", crate::filesystem::atomic::unique_nonce()));
    let written = std::fs::create_dir_all(directory)
        .and_then(|()| std::fs::write(&temporary, serde_json::to_vec(cached)?))
        .and_then(|()| std::fs::rename(&temporary, path));
    if written.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BODY: &str = r#"{"revision":3,"rules":{"version":1,"release-age":{"mode":"enforce","overrules-repositories":true,"repository-exceptions":false,"cooldown-seconds":259200,"unknown-publication-time":"report","exceptions":[]}}}"#;
    const DAY: i64 = 86_400;

    fn project() -> (tapid_test_support::TempProject, PathBuf) {
        let project = tapid_test_support::TempProject::new("organization-rules").unwrap();
        let path = project.path().join("cache/organization/x.json");
        (project, path)
    }

    #[test]
    fn a_cached_copy_covers_an_outage_for_a_week() {
        let (_project, path) = project();
        assert!(rules(&path, Cache::Update, 0, || Fetch::Unavailable).is_err());
        let fetched = rules(&path, Cache::Update, 0, || Fetch::Rules(BODY.into())).unwrap();
        let week = rules(&path, Cache::Update, 7 * DAY, || Fetch::Unavailable).unwrap();
        assert_eq!(week, (fetched.0, true));
        assert!(rules(&path, Cache::Update, 7 * DAY + 1, || Fetch::Unavailable).is_err());
        assert!(rules(&path, Cache::Update, -1, || Fetch::Unavailable).is_err());
    }

    #[test]
    fn a_refused_token_fails_and_drops_the_cached_copy() {
        let (_project, path) = project();
        rules(&path, Cache::Update, 0, || Fetch::Rules(BODY.into())).unwrap();
        assert!(rules(&path, Cache::Update, 1, || Fetch::Refused).is_err());
        assert!(rules(&path, Cache::Update, 1, || Fetch::Unavailable).is_err());
    }

    #[test]
    fn a_preview_leaves_the_cache_alone() {
        let (_project, path) = project();
        rules(&path, Cache::ReadOnly, 0, || Fetch::Rules(BODY.into())).unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn rules_from_a_newer_portal_stop_the_install() {
        let (_project, path) = project();
        for body in [
            r#"{"rules":{"version":2}}"#,
            r#"{"rules":{"version":1,"later-rule":{}}}"#,
        ] {
            let error = rules(&path, Cache::Update, 0, || Fetch::Rules(body.into())).unwrap_err();
            assert!(error.contains("tapid upgrade"), "{error}");
            assert!(!path.exists());
        }
    }

    #[test]
    fn rules_reach_the_policy_that_resolution_uses() {
        let config = RegistryConfig::from_toml("[policy.release-age]\nmode='off'\n").unwrap();
        assert!(config.release_age().is_none());
        let config = config.under_organization(&parse(BODY).unwrap());
        assert_eq!(config.release_age().unwrap().cooldown_seconds(), 259_200);
        assert_eq!(
            config.release_age_report().unwrap().cooldown_seconds,
            259_200
        );
    }

    #[test]
    fn a_project_can_require_the_rules() {
        let required = RegistryConfig::from_toml("[policy]\norganization='required'\n").unwrap();
        assert!(required.organization_required());
        assert!(
            !RegistryConfig::from_toml("")
                .unwrap()
                .organization_required()
        );
        assert!(RegistryConfig::from_toml("[policy]\norganization='optional'\n").is_err());
    }
}
