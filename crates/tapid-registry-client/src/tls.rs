//! Additional TLS trust roots for networks that intercept HTTPS with a private CA.
//!
//! Tapid always verifies certificates against the bundled public roots. A PEM bundle named by
//! the environment is added to those roots; there is no way to disable verification.

use crate::TransportError;
use std::ffi::OsString;

/// Environment variables naming a PEM bundle of extra trusted CA certificates, in precedence
/// order. The first variable that is set to a non-empty value is used.
pub const CA_BUNDLE_VARIABLES: [&str; 3] =
    ["TAPID_CA_BUNDLE", "SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS"];

/// Loads the extra CA certificates named by the process environment.
///
/// A configured but unreadable, malformed, or empty bundle is an error; it is never ignored.
pub fn extra_root_certificates() -> Result<Vec<reqwest::Certificate>, TransportError> {
    extra_root_certificates_from(|name| std::env::var_os(name))
}

/// Adds the environment's extra CA certificates to a client builder.
pub fn with_extra_roots(
    mut builder: reqwest::blocking::ClientBuilder,
) -> Result<reqwest::blocking::ClientBuilder, TransportError> {
    for certificate in extra_root_certificates()? {
        builder = builder.add_root_certificate(certificate);
    }
    Ok(builder)
}

pub(crate) fn extra_root_certificates_from(
    lookup: impl Fn(&str) -> Option<OsString>,
) -> Result<Vec<reqwest::Certificate>, TransportError> {
    let Some((name, path)) = CA_BUNDLE_VARIABLES.iter().find_map(|name| {
        lookup(name)
            .filter(|value| !value.is_empty())
            .map(|value| (*name, value))
    }) else {
        return Ok(Vec::new());
    };
    let fail = |reason: &str| {
        TransportError::Http(format!(
            "TLS configuration error: {name} points to a CA bundle that {reason}; \
             fix or unset {name} (it must be a PEM file of trusted CA certificates)"
        ))
    };
    let pem = std::fs::read(&path).map_err(|_| fail("cannot be read"))?;
    let certificates =
        reqwest::Certificate::from_pem_bundle(&pem).map_err(|_| fail("is not valid PEM"))?;
    if certificates.is_empty() {
        return Err(fail("contains no certificates"));
    }
    Ok(certificates)
}

/// Collects a reqwest error and its causes into one line.
pub(crate) fn error_chain(error: &reqwest::Error) -> String {
    let causes = cause_chain(error);
    if causes.is_empty() {
        error.to_string()
    } else {
        format!("{error}: {causes}")
    }
}

/// The underlying causes only. The top-level text embeds the request URL, which must not be
/// searched when classifying a failure.
pub(crate) fn cause_chain(error: &reqwest::Error) -> String {
    let mut causes = Vec::new();
    let mut source = std::error::Error::source(error);
    while let Some(cause) = source {
        causes.push(cause.to_string());
        source = cause.source();
    }
    causes.join(": ")
}

/// Whether an error chain describes a certificate-trust failure rather than a network one.
pub(crate) fn is_certificate_failure(chain: &str) -> bool {
    let lower = chain.to_ascii_lowercase();
    ["certificate", "unknownissuer", "invalid peer"]
        .iter()
        .any(|marker| lower.contains(marker))
}

/// Actionable guidance appended to certificate-trust failures.
pub(crate) const CERTIFICATE_HINT: &str = "TLS certificate verification failed. If this network \
    intercepts HTTPS with its own CA (corporate or CI proxy), set TAPID_CA_BUNDLE, SSL_CERT_FILE, \
    or NODE_EXTRA_CA_CERTS to a PEM file containing that CA. Certificate verification cannot be \
    disabled. Run `tapid capabilities` to see the active network settings";

#[cfg(test)]
mod tests {
    use super::*;

    fn lookup<'a>(pairs: &'a [(&'a str, String)]) -> impl Fn(&str) -> Option<OsString> + 'a {
        move |name| {
            pairs
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| OsString::from(value))
        }
    }

    fn pem_fixture() -> String {
        let der = include_bytes!("../tests/fixtures/local-test-ca.der");
        let table = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut body = String::new();
        for chunk in der.chunks(3) {
            let n = chunk
                .iter()
                .enumerate()
                .fold(0u32, |a, (i, b)| a | (u32::from(*b) << (16 - 8 * i)));
            for i in 0..4 {
                if i <= chunk.len() {
                    body.push(table[((n >> (18 - 6 * i)) & 63) as usize] as char);
                } else {
                    body.push('=');
                }
            }
        }
        let lines = body
            .as_bytes()
            .chunks(64)
            .map(|line| std::str::from_utf8(line).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        format!("-----BEGIN CERTIFICATE-----\n{lines}\n-----END CERTIFICATE-----\n")
    }

    fn write(name: &str, contents: &str) -> String {
        let dir = tapid_test_support::TempProject::new(name).unwrap();
        let path = dir.path().join("ca.pem");
        std::fs::write(&path, contents).unwrap();
        std::mem::forget(dir);
        path.to_string_lossy().into_owned()
    }

    #[test]
    fn unset_or_empty_variables_add_no_roots() {
        assert!(
            extra_root_certificates_from(lookup(&[]))
                .unwrap()
                .is_empty()
        );
        let empty = [("TAPID_CA_BUNDLE", String::new())];
        assert!(
            extra_root_certificates_from(lookup(&empty))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn valid_bundle_loads_from_each_variable() {
        let path = write("tls-valid", &pem_fixture());
        for name in CA_BUNDLE_VARIABLES {
            let pairs = [(name, path.clone())];
            assert_eq!(
                extra_root_certificates_from(lookup(&pairs)).unwrap().len(),
                1,
                "{name}"
            );
        }
    }

    #[test]
    fn tapid_variable_takes_precedence_and_bad_bundle_fails_closed() {
        let good = write("tls-good", &pem_fixture());
        let pairs = [
            ("SSL_CERT_FILE", good),
            ("TAPID_CA_BUNDLE", "/nonexistent/ca.pem".into()),
        ];
        let error = extra_root_certificates_from(lookup(&pairs)).unwrap_err();
        assert!(error.to_string().contains("TAPID_CA_BUNDLE"), "{error}");
    }

    #[test]
    fn malformed_and_empty_bundles_are_rejected() {
        for contents in ["not a certificate", ""] {
            let path = write("tls-bad", contents);
            let pairs = [("SSL_CERT_FILE", path)];
            let error = extra_root_certificates_from(lookup(&pairs)).unwrap_err();
            assert!(error.to_string().contains("SSL_CERT_FILE"), "{error}");
        }
    }

    #[test]
    fn certificate_failures_are_distinguished_from_network_failures() {
        assert!(is_certificate_failure(
            "error sending request: invalid peer certificate: UnknownIssuer"
        ));
        assert!(!is_certificate_failure(
            "tcp connect error: Connection refused"
        ));
    }
}
