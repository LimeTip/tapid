//! Read-only report of what this machine supports, for agents choosing how to run Tapid.
//! It reads environment variable names and a few kernel files; it writes nothing, contacts no
//! network, and launches no process. Containment results are prerequisites, not enforcement.
use clap::Args as ClapArgs;
use serde_json::{Value, json};
use std::{io::IsTerminal, process::ExitCode};
use tapid_runner::{AssuranceLevel, HostFactValue, HostSupport};

#[derive(Debug, ClapArgs)]
pub(crate) struct Args {}

// Proxy variables the registry HTTP client reads. Only names are reported: values can carry
// credentials.
const PROXY_VARIABLES: &[&str] = &[
    "ALL_PROXY",
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "NO_PROXY",
    "all_proxy",
    "http_proxy",
    "https_proxy",
    "no_proxy",
];

const STORE_REMEDIATION: &str = "Pass --store-dir PATH, or set HOME (XDG_CACHE_HOME on Linux, LOCALAPPDATA on Windows) to an absolute path.";

pub(crate) fn run(_args: Args, json: bool) -> ExitCode {
    let data = report();
    if json {
        return crate::output::json::information("capabilities", data);
    }
    print!("{}", render(&data));
    ExitCode::SUCCESS
}

fn report() -> Value {
    let host = tapid_runner::inspect_host_containment();
    json!({
        "tapid": {"version": env!("CARGO_PKG_VERSION")},
        "platform": platform(),
        "process": process(&host),
        "store": store(),
        "network": network(),
        "containment": containment(&host),
        "dependency_lifecycle_scripts": dependency_lifecycle_scripts(&host),
    })
}

fn platform() -> Value {
    let libc = crate::online::current_libc();
    json!({
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "libc": libc,
        "target": format!(
            "{}/{}/{}",
            std::env::consts::OS,
            std::env::consts::ARCH,
            libc.unwrap_or("unspecified")
        ),
    })
}

fn process(host: &tapid_runner::HostContainmentReport) -> Value {
    let effective_root = host.facts().iter().find_map(|(name, value)| match value {
        HostFactValue::Bool(value) if *name == "effective_root" => Some(*value),
        _ => None,
    });
    json!({
        "effective_root": effective_root,
        "stdin_terminal": std::io::stdin().is_terminal(),
        "stdout_terminal": std::io::stdout().is_terminal(),
    })
}

fn store() -> Value {
    match crate::application::install::default_store_root() {
        Ok(path) => {
            let (display, truncated) = crate::output::json::text(path.display());
            json!({
                "status": "resolved",
                "path": display,
                "path_truncated": truncated,
                "exists": path.is_dir(),
                "remediation": Value::Null,
            })
        }
        Err(_) => json!({
            "status": "unresolved",
            "path": Value::Null,
            "path_truncated": false,
            "exists": false,
            "remediation": STORE_REMEDIATION,
        }),
    }
}

fn network() -> Value {
    // Match the names as set: Windows looks variables up case-insensitively, so probing each
    // spelling with var_os would report one variable under every spelling.
    let set = std::env::vars_os()
        .filter(|(_, value)| !value.is_empty())
        .filter_map(|(name, _)| name.into_string().ok())
        .collect::<Vec<_>>();
    let proxy_variables = PROXY_VARIABLES
        .iter()
        .filter(|name| set.iter().any(|set_name| set_name == *name))
        .collect::<Vec<_>>();
    // First non-empty variable wins, matching the transport. Only the name is reported.
    let ca_bundle_variable = tapid_registry_client::CA_BUNDLE_VARIABLES
        .iter()
        .find(|name| std::env::var_os(name).is_some_and(|value| !value.is_empty()));
    json!({
        "proxy_variables": proxy_variables,
        "registry_http_uses_proxy_variables": true,
        "tls_trust": if ca_bundle_variable.is_some() { "bundled_public_roots_plus_ca_bundle" } else { "bundled_public_roots" },
        "custom_ca_certificates": "supported",
        "ca_bundle_variables": tapid_registry_client::CA_BUNDLE_VARIABLES,
        "ca_bundle_variable_in_use": ca_bundle_variable,
        "tls_verification_can_be_disabled": false,
    })
}

fn level_name(level: AssuranceLevel) -> &'static str {
    match level {
        AssuranceLevel::Restricted => "restricted",
        AssuranceLevel::ManagedTree => "managed-tree",
        _ => "unknown",
    }
}

fn support_value(support: HostSupport) -> (&'static str, Value, Value) {
    match support {
        HostSupport::PrerequisitesPresent => ("prerequisites_present", Value::Null, Value::Null),
        HostSupport::Unavailable(reason) => (
            "unavailable",
            json!(reason.code()),
            json!(reason.remediation()),
        ),
        _ => ("unchecked", Value::Null, Value::Null),
    }
}

fn containment(report: &tapid_runner::HostContainmentReport) -> Value {
    let levels = report
        .levels()
        .iter()
        .map(|(level, support)| {
            let (status, reason, remediation) = support_value(*support);
            json!({
                "level": level_name(*level),
                "status": status,
                "reason": reason,
                "remediation": remediation,
            })
        })
        .collect::<Vec<_>>();
    let facts = report
        .facts()
        .iter()
        .map(|(name, value)| {
            let value = match value {
                HostFactValue::Bool(value) => json!(value),
                HostFactValue::Integer(value) => json!(value),
                HostFactValue::Text(value) => json!(value),
                _ => Value::Null,
            };
            ((*name).to_owned(), value)
        })
        .collect::<serde_json::Map<_, _>>();
    json!({
        "basis": "read_only_prerequisite_probe",
        "enforcement_established": false,
        "backend": report.backend(),
        "levels": levels,
        "facts": facts,
    })
}

// Approved dependency lifecycle hooks run only under Linux ManagedTree.
fn dependency_lifecycle_scripts(host: &tapid_runner::HostContainmentReport) -> Value {
    let managed = host
        .levels()
        .iter()
        .find(|(level, _)| *level == AssuranceLevel::ManagedTree)
        .map(|(_, support)| *support)
        .unwrap_or(HostSupport::Unchecked);
    let support = if cfg!(target_os = "linux") {
        managed
    } else {
        HostSupport::Unavailable(tapid_runner::ContainmentUnavailableReason::PlatformUnsupported)
    };
    let (status, reason, remediation) = support_value(support);
    json!({
        "requires": "managed-tree",
        "default": "denied",
        "status": status,
        "reason": reason,
        "remediation": remediation,
    })
}

fn render(data: &Value) -> String {
    let text = |value: &Value| value.as_str().unwrap_or("unknown").to_owned();
    let mut output = format!("Tapid {}\n", text(&data["tapid"]["version"]));
    output.push_str(&format!(
        "Platform: {}\n",
        text(&data["platform"]["target"])
    ));
    let root = match data["process"]["effective_root"].as_bool() {
        Some(true) => "yes",
        Some(false) => "no",
        None => "unknown",
    };
    output.push_str(&format!("Running as root: {root}\n"));
    let store = &data["store"];
    if store["status"] == "resolved" {
        let state = if store["exists"] == true {
            "exists"
        } else {
            "not created yet"
        };
        output.push_str(&format!("Store: {} ({state})\n", text(&store["path"])));
    } else {
        output.push_str(&format!(
            "Store: cannot be located. {}\n",
            text(&store["remediation"])
        ));
    }
    let proxies = data["network"]["proxy_variables"]
        .as_array()
        .map(|names| {
            names
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        })
        .filter(|names| !names.is_empty())
        .unwrap_or_else(|| "none set".to_owned());
    let variables = data["network"]["ca_bundle_variables"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>()
        .join(", ");
    let trust = match data["network"]["ca_bundle_variable_in_use"].as_str() {
        Some(name) => format!(
            "TLS trusts bundled public roots plus the CA bundle from {name}; verification cannot be disabled"
        ),
        None => format!(
            "TLS trusts bundled public roots; to add a private CA, set one of {variables} to a PEM file (verification cannot be disabled)"
        ),
    };
    output.push_str(&format!("Network: proxy variables {proxies}; {trust}\n"));
    for level in data["containment"]["levels"]
        .as_array()
        .into_iter()
        .flatten()
    {
        let status = match level["status"].as_str() {
            Some("prerequisites_present") => {
                "prerequisites present (checked again at launch)".to_owned()
            }
            Some("unavailable") => format!(
                "unavailable, {}. {}",
                text(&level["reason"]),
                text(&level["remediation"])
            ),
            _ => "not checked on this platform".to_owned(),
        };
        output.push_str(&format!(
            "Containment ({}): {status}\n",
            text(&level["level"])
        ));
    }
    let scripts = &data["dependency_lifecycle_scripts"];
    let scripts_status = match scripts["status"].as_str() {
        Some("prerequisites_present") => "approved hooks can run here",
        Some("unavailable") => "approved hooks cannot run here",
        _ => "not checked",
    };
    output.push_str(&format!(
        "Dependency lifecycle scripts: denied by default; {scripts_status}\n"
    ));
    output
}
