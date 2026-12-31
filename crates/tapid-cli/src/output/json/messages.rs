//! Fixed, human-readable summaries for stable error codes.
//!
//! A message never interpolates project, registry, or package data, so an agent can read
//! it without treating untrusted text as instructions. Variable detail belongs in the
//! typed `context`. Free-form error text never reaches JSON.

pub(super) const FALLBACK: &str =
    "The operation failed. The code is the stable identifier; see docs/json-results.md.";

pub(super) fn for_code(code: &str) -> &'static str {
    match code {
        "ARGUMENT_INVALID" => "The command line is invalid. Nothing ran.",
        "JSON_UNSUPPORTED_COMMAND" => "This command has no JSON result. Run it without --json.",
        "INVALID_REQUEST" => "The request is invalid. Correct the inputs and retry.",
        "PROJECT_UNAVAILABLE" => "The project directory cannot be read.",
        "PROJECT_CHANGED" => {
            "The project changed while the operation ran. Retry on a quiet project."
        }
        "PROJECT_BUSY" => "Another operation holds the project lock. Retry later.",
        "MANIFEST_INVALID" => "package.json is missing or invalid.",
        "MANIFEST_INVALID_OR_MISSING" => "package.json is missing or invalid.",
        "MANIFEST_ALREADY_EXISTS" => "package.json already exists. Nothing was changed.",
        "MANIFEST_WRITE_FAILED" => "package.json could not be written.",
        "MANIFEST_COMPATIBILITY_BLOCKER" => "The manifest uses a feature Tapid does not support.",
        "LOCKFILE_INVALID" => "tapid.lock is invalid.",
        "LOCKFILE_MISSING" => "tapid.lock is missing. Run an install that writes it first.",
        "LOCKFILE_UNREADABLE" => "tapid.lock cannot be read.",
        "LOCK_MANIFEST_MISMATCH" => {
            "tapid.lock does not match package.json. Run install to update it."
        }
        "LOCK_WORKSPACE_MISMATCH" => "tapid.lock does not match the workspace layout.",
        "NPM_LOCKFILE_INVALID" => "An npm lockfile is invalid. It was not checked.",
        "NPM_LOCKFILE_MISSING" => "No npm lockfile was found. Nothing was checked.",
        "NPM_LOCKFILE_UNREADABLE" => "An npm lockfile cannot be read. It was not checked.",
        "NPM_LOCKFILE_UNSUPPORTED" => {
            "An npm lockfile uses an unsupported lockfileVersion. It was not checked."
        }
        "REGISTRY_CONFIGURATION_INVALID" => "The registry configuration is invalid.",
        "REGISTRY_AUTH_MISSING" => "A registry requires credentials that are not configured.",
        "REGISTRY_METADATA_INVALID" => "A registry returned metadata that failed validation.",
        "REGISTRY_METADATA_UNAVAILABLE" => "Registry metadata could not be obtained.",
        "REGISTRY_TRANSPORT_FAILED" => "The registry request failed.",
        "RESOLUTION_FAILED" => "Dependencies cannot be resolved to a consistent graph.",
        "PEER_DEPENDENCY_UNSATISFIED" => "A peer dependency has no compatible provider.",
        "INTEGRITY_MISMATCH" => {
            "Downloaded or stored bytes do not match the recorded integrity. Nothing was activated."
        }
        "ARCHIVE_INVALID" => "A package archive failed validation.",
        "STORE_FAILED" => "The package store operation failed.",
        "STORE_CONTENT_UNAVAILABLE" => "Required package content is not in the store.",
        "STORE_BUSY" => "Another operation holds the package store. Retry later.",
        "MATERIALIZATION_FAILED" => "Installed package files could not be written.",
        "TRANSACTION_FAILED" => {
            "The install transaction failed. Check changes.state for what was kept."
        }
        "RECOVERY_FAILED" => "Recovery of an interrupted transaction failed.",
        "RECOVERY_REQUIRED" => "An interrupted transaction must be recovered first.",
        "INVALID_DATA" => "Data failed validation.",
        "INSPECTION_TRUNCATED" => "The result was shortened. Treat it as incomplete.",
        "WORKSPACE_INVALID" => "The workspace configuration is invalid.",
        "WORKSPACE_SELECTION_INVALID" => "The selected workspace member is invalid.",
        "WORKSPACE_DISCOVERY_LIMIT" => "Workspace discovery reached a safety limit.",
        "WORKSPACE_COMPATIBILITY_BLOCKER" => "The workspace uses a feature Tapid does not support.",
        "CACHE_BUSY" => "The cache is in use. Retry later.",
        "CACHE_PATH_INVALID" => "The cache location is invalid.",
        "CACHE_MAINTENANCE_FAILED" => "Cache maintenance failed.",
        "LOCK_GRAPH_ANALYSIS_LIMIT" => "Lock graph analysis reached a safety limit.",
        "LOCK_GRAPH_INPUT_LIMIT" => "The lock graph input is too large.",
        "LOCK_GRAPH_INVALID_CURSOR" => "The pagination cursor is invalid.",
        "LOCK_GRAPH_INVALID_SCOPE" => "The requested lock graph scope is invalid.",
        "LOCK_GRAPH_INVALID_SNAPSHOT" => "The lock graph snapshot is invalid.",
        "LOCK_GRAPH_IO" => "A lock graph file could not be read.",
        "LOCK_GRAPH_OUTPUT_LIMIT" => "The lock graph result exceeds the output limit.",
        "LOCK_GRAPH_UNSUPPORTED_COMPARISON" => "These lock graphs cannot be compared.",
        "LOCK_GRAPH_UNSUPPORTED_FORMAT" => "This lock format is not supported by the command.",
        "AUDIT_ADVISORY_DB_INVALID" => {
            "The advisory database is missing or invalid. Coverage was not established."
        }
        "AUDIT_ADVISORY_RESPONSE_INVALID" => {
            "The advisory service returned an invalid response. Coverage was not established."
        }
        "AUDIT_ADVISORY_UNAVAILABLE" => {
            "The advisory service is unavailable. Coverage was not established."
        }
        "AUDIT_CLOCK_INVALID" => {
            "The system clock is invalid, so advisory freshness cannot be judged."
        }
        "AUDIT_CONSENT_INVALID" => "The inventory consent document is invalid.",
        "AUDIT_LOCK_INVALID" => "tapid.lock is invalid. Nothing was audited.",
        "AUDIT_LOCK_MISMATCH" => "tapid.lock does not match package.json. Nothing was audited.",
        "AUDIT_LOCK_UNREADABLE" => "tapid.lock is missing or unreadable. Nothing was audited.",
        "AUDIT_MANIFEST_INVALID" => "package.json is invalid. Nothing was audited.",
        "AUDIT_MANIFEST_UNREADABLE" => {
            "package.json is missing or unreadable. Nothing was audited."
        }
        "AUDIT_PROJECT_UNREADABLE" => "The project directory cannot be read. Nothing was audited.",
        "AUDIT_PROVIDER_CONFIG_INVALID" => "The security provider configuration is invalid.",
        "AUDIT_PROVIDER_INPUT_IN_PROJECT" => {
            "A provider input lies inside the audited project, which is not allowed."
        }
        "AUDIT_PROVIDER_INPUT_UNREADABLE" => "A provider input file cannot be read.",
        "AUDIT_PROVIDER_UNAVAILABLE" => {
            "The security provider is unavailable. Coverage was not established."
        }
        "AUDIT_REPLAY_PLATFORM_UNSUPPORTED" => {
            "Replay protection is not supported on this platform."
        }
        "AUDIT_REPLAY_STATE_INVALID" => "The replay state is invalid.",
        "AUDIT_TRUST_INVALID" => "The provider trust document is invalid.",
        _ => FALLBACK,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_operational_error_kind_has_a_specific_message() {
        for kind in crate::application::outcome::ErrorKind::ALL {
            assert_ne!(for_code(kind.code()), FALLBACK, "{}", kind.code());
        }
    }

    #[test]
    fn messages_are_single_line_and_bounded() {
        for code in ["ARGUMENT_INVALID", "AUDIT_LOCK_UNREADABLE", "UNKNOWN_CODE"] {
            let message = for_code(code);
            assert!(!message.contains('\n') && message.len() <= 120, "{code}");
        }
    }
}
