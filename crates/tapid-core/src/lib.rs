mod platform;
pub use platform::PackagePlatform;
mod artifact_url;
pub use artifact_url::ArtifactUrl;

use std::{fmt, str::FromStr};

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct PackageName(String);

impl PackageName {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for PackageName {
    type Err = DomainError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.is_empty()
            || value.len() > 214
            || value.starts_with('.')
            || value.starts_with('_')
            || value.ends_with('.')
            || value.ends_with('_')
            || value.chars().any(char::is_whitespace)
        {
            return Err(DomainError::InvalidPackageName(value.to_owned()));
        }

        if value.starts_with('@') {
            let mut parts = value.split('/');
            let scope = parts.next().unwrap_or_default();
            let name = parts.next().unwrap_or_default();
            if parts.next().is_some()
                || scope.len() < 2
                || name.is_empty()
                || scope[1..].chars().any(|c| !is_name_character(c))
                || name.chars().any(|c| !is_name_character(c))
            {
                return Err(DomainError::InvalidPackageName(value.to_owned()));
            }
        } else if value.chars().any(|c| !is_name_character(c)) {
            return Err(DomainError::InvalidPackageName(value.to_owned()));
        }

        Ok(Self(value.to_owned()))
    }
}

impl fmt::Display for PackageName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// A canonical SemVer package identity without build metadata.
///
/// Prerelease identifiers are preserved because npm packages may depend on an
/// exact prerelease. Build metadata is rejected because it does not participate
/// in SemVer precedence and would make registry identities ambiguous.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct PackageVersion(semver::Version);

impl PackageVersion {
    /// Constructs a stable package version with no prerelease identifier.
    pub fn stable(major: u64, minor: u64, patch: u64) -> Self {
        Self(semver::Version::new(major, minor, patch))
    }

    /// Returns the SemVer major component.
    pub fn major(&self) -> u64 {
        self.0.major
    }

    /// Returns the SemVer minor component.
    pub fn minor(&self) -> u64 {
        self.0.minor
    }

    /// Returns the SemVer patch component.
    pub fn patch(&self) -> u64 {
        self.0.patch
    }

    /// Returns the canonical prerelease identifier sequence when present.
    pub fn prerelease(&self) -> Option<&str> {
        (!self.0.pre.is_empty()).then(|| self.0.pre.as_str())
    }
}

impl FromStr for PackageVersion {
    type Err = DomainError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let version = semver::Version::parse(value)
            .map_err(|_| DomainError::InvalidPackageVersion(value.to_owned()))?;
        if !version.build.is_empty() {
            return Err(DomainError::InvalidPackageVersion(value.to_owned()));
        }
        Ok(Self(version))
    }
}

impl fmt::Display for PackageVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct ArtifactDigest(String);

impl ArtifactDigest {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for ArtifactDigest {
    type Err = DomainError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let Some(hex) = value.strip_prefix("sha256-") else {
            return Err(DomainError::InvalidArtifactDigest(value.to_owned()));
        };
        if hex.len() != 64 || hex.chars().any(|c| !c.is_ascii_hexdigit()) {
            return Err(DomainError::InvalidArtifactDigest(value.to_owned()));
        }
        Ok(Self(value.to_ascii_lowercase()))
    }
}

impl fmt::Display for ArtifactDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// A canonical, credential-free HTTPS registry address for newly resolved identities.
/// It is an origin, followed by a path when one host serves several registries, as
/// GitLab does. Parsing normalizes host spelling, the default port and slash-only root
/// paths, and drops one slash after a path.
/// Persisted graph readers must reject spelling changes instead of silently
/// rekeying distinct legacy identities.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct RegistryOrigin(String);

impl RegistryOrigin {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The scheme, host, and port alone, which bound requests and credentials.
    pub fn host_origin(&self) -> &str {
        let authority = "https://".len();
        match self.0[authority..].find('/') {
            Some(path) => &self.0[..authority + path],
            None => &self.0,
        }
    }

    /// The path below the host, without a slash at either end.
    pub fn path(&self) -> Option<&str> {
        self.0[self.host_origin().len()..].strip_prefix('/')
    }
}

/// A path is part of the identity, so every registry has only one accepted spelling.
fn registry_path<'a>(value: &'a str, parsed: &url::Url) -> Option<&'a str> {
    let written = value.splitn(4, '/').nth(3).unwrap_or_default();
    // `https:host/a` has a path that is not where `written` looks for it.
    if written.bytes().all(|byte| byte == b'/') && parsed.path().bytes().all(|byte| byte == b'/') {
        return Some("");
    }
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || b"-._~%/".contains(&byte);
    let path = written.strip_suffix('/').unwrap_or(written);
    (parsed.path().strip_prefix('/') == Some(written)
        && path.bytes().all(plain)
        && !path.split('/').any(str::is_empty)
        && !artifact_url::path_has_noncanonical_percent_encoding(path))
    .then_some(path)
}

impl FromStr for RegistryOrigin {
    type Err = DomainError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let parsed = url::Url::parse(value)
            .map_err(|_| DomainError::InvalidRegistryOrigin(value.to_owned()))?;
        if parsed.scheme() != "https"
            || !parsed.username().is_empty()
            || value.contains("@")
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
            || parsed.host_str().is_none()
        {
            return Err(DomainError::InvalidRegistryOrigin(value.to_owned()));
        }
        let path = registry_path(value, &parsed)
            .ok_or_else(|| DomainError::InvalidRegistryOrigin(value.to_owned()))?;
        let host = parsed.host_str().unwrap_or_default().to_ascii_lowercase();
        let host = if host.contains(":") && !host.starts_with('[') {
            format!("[{host}]")
        } else {
            host
        };
        let authority = match parsed.port().filter(|port| *port != 443) {
            Some(port) => format!("{host}:{port}"),
            None => host,
        };
        if path.is_empty() {
            return Ok(Self(format!("https://{authority}")));
        }
        Ok(Self(format!("https://{authority}/{path}")))
    }
}

impl fmt::Display for RegistryOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct PackageInstanceId {
    pub registry: PackageSource,
    pub name: PackageName,
    pub version: PackageVersion,
}

impl fmt::Display for PackageInstanceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}@{}", self.registry, self.name, self.version)
    }
}

impl PackageInstanceId {
    pub fn from_source(
        registry: PackageSource,
        name: PackageName,
        version: PackageVersion,
    ) -> Self {
        Self {
            registry,
            name,
            version,
        }
    }
    pub fn new(registry: RegistryOrigin, name: PackageName, version: PackageVersion) -> Self {
        Self {
            registry: registry.into(),
            name,
            version,
        }
    }
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct PackageIntegrity(String);

impl PackageIntegrity {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for PackageIntegrity {
    type Err = DomainError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let Some(encoded) = value.strip_prefix("sha512-") else {
            return Err(DomainError::InvalidPackageIntegrity(value.to_owned()));
        };
        let decoded = if encoded.len() == 86 && !encoded.contains('=') {
            STANDARD_NO_PAD.decode(encoded)
        } else if encoded.len() == 88 && encoded.ends_with("==") {
            STANDARD.decode(encoded)
        } else {
            return Err(DomainError::InvalidPackageIntegrity(value.to_owned()));
        };
        let Ok(digest) = decoded else {
            return Err(DomainError::InvalidPackageIntegrity(value.to_owned()));
        };
        if digest.len() != 64 {
            return Err(DomainError::InvalidPackageIntegrity(value.to_owned()));
        }
        Ok(Self(format!("sha512-{}", STANDARD.encode(digest))))
    }
}

impl fmt::Display for PackageIntegrity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[derive(Clone, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct PeerContext(std::collections::BTreeMap<PackageName, PackageVersion>);

impl PeerContext {
    pub fn with(mut self, name: PackageName, version: PackageVersion) -> Self {
        self.0.insert(name, version);
        self
    }
    pub fn entries(&self) -> &std::collections::BTreeMap<PackageName, PackageVersion> {
        &self.0
    }
}

impl fmt::Display for PeerContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut first = true;
        for (name, version) in &self.0 {
            if !first {
                f.write_str(",")?;
            }
            first = false;
            write!(f, "{name}@{version}")?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct PlatformContext {
    pub os: Option<String>,
    pub cpu: Option<String>,
    pub libc: Option<String>,
}

impl PlatformContext {
    pub fn new(
        os: Option<&str>,
        cpu: Option<&str>,
        libc: Option<&str>,
    ) -> Result<Self, DomainError> {
        let context = Self {
            os: os.map(str::to_owned),
            cpu: cpu.map(str::to_owned),
            libc: libc.map(str::to_owned),
        };
        if [&context.os, &context.cpu, &context.libc]
            .into_iter()
            .flatten()
            .any(|v| {
                v.is_empty()
                    || v.chars().any(char::is_whitespace)
                    || v.chars().any(char::is_control)
                    || v == "-"
                    || v.contains('|')
            })
        {
            return Err(DomainError::InvalidPlatformContext);
        }
        Ok(context)
    }
}

impl fmt::Display for PlatformContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.os.is_none() && self.cpu.is_none() && self.libc.is_none() {
            return Ok(());
        }
        let values = [&self.os, &self.cpu, &self.libc];
        for (index, value) in values.into_iter().enumerate() {
            if index > 0 {
                f.write_str("-")?;
            }
            if let Some(value) = value {
                f.write_str(value)?;
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DomainError {
    InvalidPackageName(String),
    InvalidPackageVersion(String),
    InvalidArtifactDigest(String),
    InvalidRegistryOrigin(String),
    InvalidPackageIntegrity(String),
    InvalidPlatformContext,
    InvalidPackageSource,
    InvalidArtifactUrl,
}

impl fmt::Display for DomainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPackageName(value) => write!(f, "invalid package name: {value}"),
            Self::InvalidPackageVersion(value) => write!(f, "invalid package version: {value}"),
            Self::InvalidArtifactDigest(value) => write!(f, "invalid artifact digest: {value}"),
            Self::InvalidRegistryOrigin(value) => write!(f, "invalid registry origin: {value}"),
            Self::InvalidPackageIntegrity(value) => write!(f, "invalid package integrity: {value}"),
            Self::InvalidArtifactUrl => f.write_str("invalid artifact URL"),
            Self::InvalidPackageSource => f.write_str("invalid copied package source"),
            Self::InvalidPlatformContext => f.write_str("invalid platform context"),
        }
    }
}

impl std::error::Error for DomainError {}

fn is_name_character(character: char) -> bool {
    character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn artifact_urls_preserve_canonical_bytes_and_reject_ambiguous_references() {
        for value in [
            "https://registry.example/@scope/pkg.tgz",
            "https://registry.example/@scope%2Fpkg.tgz",
        ] {
            assert_eq!(value.parse::<ArtifactUrl>().unwrap().as_str(), value);
        }
        for value in [
            "http://registry.example/a",
            "https://USER:secret@registry.example/a",
            "https://@registry.example/a",
            "https://REGISTRY.example/a",
            "https://registry.example:443/a",
            "https://registry.example/%61",
            "https://registry.example/%2f",
            "https://registry.example/%00",
            "https://registry.example/a?token=secret",
            "https://registry.example/a#fragment",
            "https://registry.example/a\\b",
            "https://registry.example/é",
        ] {
            assert!(value.parse::<ArtifactUrl>().is_err(), "accepted {value}");
        }
    }

    #[test]
    fn accepts_scoped_and_unscoped_package_names() {
        assert!("tapid".parse::<PackageName>().is_ok());
        assert!("@tapid/core".parse::<PackageName>().is_ok());
    }

    #[test]
    fn rejects_unsafe_package_names() {
        for value in [
            "",
            "../tapid",
            "@tapid",
            "@tapid/core/extra",
            "tap id",
            "tapid/core",
        ] {
            assert!(value.parse::<PackageName>().is_err(), "accepted {value}");
        }
    }

    #[test]
    fn parses_canonical_versions() {
        let version = "1.2.3".parse::<PackageVersion>().unwrap();
        assert_eq!(version.to_string(), "1.2.3");
        assert!("01.2.3".parse::<PackageVersion>().is_err());
    }

    #[test]
    fn parses_canonical_prerelease_versions_without_build_metadata() {
        let version = "5.20260811.1-alpha".parse::<PackageVersion>().unwrap();
        assert_eq!(version.to_string(), "5.20260811.1-alpha");
        assert_eq!(version.prerelease(), Some("alpha"));
        assert!("1.2.3+build.1".parse::<PackageVersion>().is_err());
        assert!("1.2.3-01".parse::<PackageVersion>().is_err());
    }

    #[test]
    fn accepts_only_sha256_digests() {
        let digest = format!("sha256-{}", "A".repeat(64))
            .parse::<ArtifactDigest>()
            .unwrap();
        assert_eq!(digest.to_string(), format!("sha256-{}", "a".repeat(64)));
        assert!("sha512-deadbeef".parse::<ArtifactDigest>().is_err());
    }

    #[test]
    fn registry_origin_is_typed_and_canonical_without_secrets() {
        let origin = "https://REGISTRY.example.test:443/"
            .parse::<RegistryOrigin>()
            .unwrap();
        assert_eq!(origin.as_str(), "https://registry.example.test");
        assert_eq!(
            "https://registry.example.test///"
                .parse::<RegistryOrigin>()
                .unwrap()
                .as_str(),
            "https://registry.example.test"
        );
        assert_eq!(
            "https://REGISTRY.example.test"
                .parse::<RegistryOrigin>()
                .unwrap(),
            origin
        );
        assert_eq!(
            "https://registry.example.test:8443"
                .parse::<RegistryOrigin>()
                .unwrap()
                .as_str(),
            "https://registry.example.test:8443"
        );
        assert_eq!(
            "https://[2001:DB8::1]:443/"
                .parse::<RegistryOrigin>()
                .unwrap()
                .as_str(),
            "https://[2001:db8::1]"
        );
        assert_eq!(
            "https://[2001:db8::1]:8443"
                .parse::<RegistryOrigin>()
                .unwrap()
                .as_str(),
            "https://[2001:db8::1]:8443"
        );
        assert!(
            "http://registry.example.test"
                .parse::<RegistryOrigin>()
                .is_err()
        );
        assert!(
            "https://user:pass@registry.example.test"
                .parse::<RegistryOrigin>()
                .is_err()
        );
        assert!(
            "https://@registry.example.test"
                .parse::<RegistryOrigin>()
                .is_err()
        );
        assert!(
            "https://registry.example.test?query"
                .parse::<RegistryOrigin>()
                .is_err()
        );
        assert!(
            "https://registry.example.test#fragment"
                .parse::<RegistryOrigin>()
                .is_err()
        );
        assert!(
            "https://registry.example.test/path|ambiguous"
                .parse::<RegistryOrigin>()
                .is_err()
        );
    }

    #[test]
    fn a_registry_path_is_part_of_the_identity_and_has_one_spelling() {
        let registry: RegistryOrigin = "https://GitLab.example:443/api/v4/group%2Fapp/npm/"
            .parse()
            .unwrap();
        assert_eq!(
            registry.as_str(),
            "https://gitlab.example/api/v4/group%2Fapp/npm"
        );
        assert_eq!(registry.host_origin(), "https://gitlab.example");
        assert_eq!(registry.path(), Some("api/v4/group%2Fapp/npm"));
        assert_eq!(registry.as_str().parse(), Ok(registry.clone()));
        let other: RegistryOrigin = "https://gitlab.example:8443/api".parse().unwrap();
        assert_eq!(other.host_origin(), "https://gitlab.example:8443");
        let plain: RegistryOrigin = "https://gitlab.example/".parse().unwrap();
        assert_eq!((plain.host_origin(), plain.path()), (plain.as_str(), None));
        assert_ne!(plain, registry);

        for path in [
            "a//b",
            "/a",
            "a//",
            "a/../b",
            "a/./b",
            "..",
            "a/%2e%2e/b",
            "a%2fb",
            "a%61",
            "a%",
            "a b",
            "a\\b",
            "a|b",
            "a:b",
            "a@b",
            "é",
            "a;b",
            "a?b",
            "a#b",
        ] {
            let value = format!("https://gitlab.example/{path}");
            assert!(value.parse::<RegistryOrigin>().is_err(), "{value}");
        }
        for value in ["https:gitlab.example/a", "https:/gitlab.example/a"] {
            assert!(value.parse::<RegistryOrigin>().is_err(), "{value}");
        }
    }

    #[test]
    fn integrity_round_trips_canonical_padded_sha512() {
        let value = "sha512-vjezHzaHfTgpmqTTye2FWJ751nFdp6l4EtqfRsd2sylZY73USlHKS75q67jhw5cb7uMi0xRAdd1MiTHAfaR9TA==".to_owned();
        let integrity = value.parse::<PackageIntegrity>().unwrap();
        assert_eq!(integrity.to_string(), value);
    }

    #[test]
    fn package_integrity_requires_canonical_base64_for_exactly_64_bytes() {
        let unpadded = format!("sha512-{}", "A".repeat(86));
        let padded = format!("{unpadded}==");
        assert_eq!(
            unpadded.parse::<PackageIntegrity>().unwrap().to_string(),
            padded
        );
        assert!(padded.parse::<PackageIntegrity>().is_ok());

        for invalid in [
            format!("sha512-{}", "A".repeat(88)),
            format!("sha512-{}=", "A".repeat(86)),
            format!("sha512-{}===", "A".repeat(85)),
        ] {
            assert!(
                invalid.parse::<PackageIntegrity>().is_err(),
                "accepted {invalid}"
            );
        }
    }

    #[test]
    fn package_instance_identity_includes_registry() {
        let name: PackageName = "tapid".parse().unwrap();
        let version: PackageVersion = "1.0.0".parse().unwrap();
        let first = PackageInstanceId::new(
            "https://one.example".parse().unwrap(),
            name.clone(),
            version.clone(),
        );
        let second = PackageInstanceId::new("https://two.example".parse().unwrap(), name, version);
        assert_ne!(first, second);
    }

    #[test]
    fn contexts_have_deterministic_empty_and_nonempty_forms() {
        let peer = PeerContext::default().with("react".parse().unwrap(), "18.2.0".parse().unwrap());
        assert_eq!(peer.to_string(), "react@18.2.0");
        let platform = PlatformContext::new(Some("linux"), Some("x86_64"), Some("gnu")).unwrap();
        assert_eq!(platform.to_string(), "linux-x86_64-gnu");
        assert!(PlatformContext::new(Some("linux-x"), None, None).is_ok());
        assert!(PlatformContext::new(Some("-"), None, None).is_err());
        assert!(PlatformContext::new(Some("linux|custom"), None, None).is_err());
        assert!(PlatformContext::new(Some("linux\u{0000}"), None, None).is_err());
        assert!(PlatformContext::new(Some("linux\u{0007}"), None, None).is_err());
        assert_eq!(
            PlatformContext::new(None, Some("x86_64"), None)
                .unwrap()
                .to_string(),
            "-x86_64-"
        );
        assert_eq!(
            PlatformContext::new(Some("linux"), None, Some("gnu"))
                .unwrap()
                .to_string(),
            "linux--gnu"
        );
    }
}

#[cfg(test)]
mod copied_source_tests {
    use super::*;

    #[test]
    fn copied_sources_preserve_immutable_identity_and_reject_secret_urls() {
        let digest: ArtifactDigest = format!("sha256-{}", "a".repeat(64)).parse().unwrap();
        let file = PackageSource::file("vendor/pkg.tgz", digest.clone()).unwrap();
        assert_eq!(file.to_string().parse::<PackageSource>().unwrap(), file);
        let git = PackageSource::git(
            "https://example.test/repo.git",
            &"b".repeat(40),
            digest.clone(),
        )
        .unwrap();
        assert_eq!(git.to_string().parse::<PackageSource>().unwrap(), git);
        assert_ne!(file, git);
        for path in [
            "../pkg.tgz",
            "/pkg.tgz",
            "vendor/../pkg.tgz",
            "vendor\\pkg.tgz",
        ] {
            assert!(PackageSource::file(path, digest.clone()).is_err());
        }
        for url in [
            "https://user:secret@example.test/repo",
            "ssh://example.test/repo",
            "https://example.test/repo?token=secret",
        ] {
            let error = PackageSource::git(url, &"b".repeat(40), digest.clone()).unwrap_err();
            assert!(!error.to_string().contains("secret"));
        }
        assert!(PackageSource::git("https://example.test/repo", "main", digest).is_err());
    }
}

mod source;
pub use source::{GitRepository, PackageSource};
