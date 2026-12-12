//! Read-only containment prerequisite probe for the current host.
//!
//! The probe launches no process, creates no file, cgroup, or namespace, and grants no
//! authority. A positive result means the prerequisites this probe can observe are present.
//! It is not launch evidence: `execute` repeats its own checks and may still refuse, and only
//! an [`crate::EnforcementReceipt`] states what was enforced.

use crate::AssuranceLevel;

/// Stable reason why sandboxed execution is unavailable at a requested assurance level.
///
/// Codes are part of the CLI's machine contract. Add variants rather than renaming codes.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum ContainmentUnavailableReason {
    /// No execution backend exists for this operating system or architecture.
    PlatformUnsupported,
    /// The backend exists but does not implement the requested assurance level here.
    AssuranceLevelUnsupported,
    /// The kernel does not expose Landlock.
    LandlockUnavailable,
    /// Landlock is present but older than the ABI the backend requires.
    LandlockAbiTooOld,
    /// The required seccomp architecture or filter is unavailable.
    SeccompUnavailable,
    /// Tapid runs with set-user-ID or set-group-ID credentials.
    SetIdCredentials,
    /// The util-linux `unshare` command needed for private namespaces is missing.
    NamespaceToolMissing,
    /// Unprivileged user namespaces are disabled on this host.
    UserNamespacesUnavailable,
    /// The process is not in a cgroup v2 hierarchy.
    CgroupV2Unavailable,
    /// No writable delegated cgroup v2 parent with the required controllers exists.
    CgroupDelegationUnavailable,
    /// The requested resource limits need a stronger assurance level on this platform.
    ResourceLimitsUnsupported,
    /// The assurance level needs limits that the profile does not configure.
    RequiredLimitsMissing,
    /// The backend refused for a reason without a more specific code.
    Unclassified,
}

impl ContainmentUnavailableReason {
    /// Stable machine-readable code.
    pub fn code(self) -> &'static str {
        match self {
            Self::PlatformUnsupported => "PLATFORM_UNSUPPORTED",
            Self::AssuranceLevelUnsupported => "ASSURANCE_LEVEL_UNSUPPORTED",
            Self::LandlockUnavailable => "LANDLOCK_UNAVAILABLE",
            Self::LandlockAbiTooOld => "LANDLOCK_ABI_TOO_OLD",
            Self::SeccompUnavailable => "SECCOMP_UNAVAILABLE",
            Self::SetIdCredentials => "SET_ID_CREDENTIALS",
            Self::NamespaceToolMissing => "NAMESPACE_TOOL_MISSING",
            Self::UserNamespacesUnavailable => "USER_NAMESPACES_UNAVAILABLE",
            Self::CgroupV2Unavailable => "CGROUP_V2_UNAVAILABLE",
            Self::CgroupDelegationUnavailable => "CGROUP_DELEGATION_UNAVAILABLE",
            Self::ResourceLimitsUnsupported => "RESOURCE_LIMITS_UNSUPPORTED",
            Self::RequiredLimitsMissing => "REQUIRED_LIMITS_MISSING",
            Self::Unclassified => "CONTAINMENT_UNAVAILABLE",
        }
    }

    /// One next step a person or agent can take. Never weakens containment.
    pub fn remediation(self) -> &'static str {
        match self {
            Self::PlatformUnsupported => {
                "Run on Linux x86_64 or aarch64, macOS, or Windows, or avoid commands that execute package code."
            }
            Self::AssuranceLevelUnsupported => {
                "Use assurance = \"restricted\" in the run profile, or run on a host that supports this level."
            }
            Self::LandlockUnavailable => {
                "Use a Linux kernel with Landlock enabled (5.13 or newer with landlock in the lsm= list)."
            }
            Self::LandlockAbiTooOld => {
                "Use a Linux kernel with Landlock ABI 3 or newer (about Linux 6.2)."
            }
            Self::SeccompUnavailable => {
                "Run on x86_64 or aarch64 with seccomp enabled; some outer sandboxes such as gVisor do not provide it."
            }
            Self::SetIdCredentials => "Run Tapid without set-user-ID or set-group-ID credentials.",
            Self::NamespaceToolMissing => {
                "Install util-linux so /usr/bin/unshare or /bin/unshare exists."
            }
            Self::UserNamespacesUnavailable => {
                "Enable unprivileged user namespaces (user.max_user_namespaces greater than 0), or run as root in a container that allows namespaces."
            }
            Self::CgroupV2Unavailable => {
                "Run on a host or container with the unified cgroup v2 hierarchy mounted at /sys/fs/cgroup."
            }
            Self::CgroupDelegationUnavailable => {
                "Run inside a delegated cgroup v2 subtree with the memory and pids controllers enabled, for example systemd-run --user --scope -p Delegate=yes."
            }
            Self::ResourceLimitsUnsupported => {
                "Remove timeout, output, process, and memory limits from the profile, or use assurance = \"managed-tree\" on a host that supports it."
            }
            Self::RequiredLimitsMissing => {
                "Configure timeout-seconds, max-output-bytes (16 MiB or less), max-processes, and max-memory-bytes in the profile."
            }
            Self::Unclassified => {
                "Run tapid --json capabilities to see which prerequisites this host lacks."
            }
        }
    }
}

/// Probe result for one assurance level.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum HostSupport {
    /// Every prerequisite this probe can observe is present. Launch may still refuse.
    PrerequisitesPresent,
    /// A prerequisite is missing, so execution at this level will refuse before spawn.
    Unavailable(ContainmentUnavailableReason),
    /// This platform has no read-only probe for the level.
    Unchecked,
}

/// One observed host fact. Values never contain paths, environment values, or credentials.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum HostFactValue {
    Bool(bool),
    Integer(i64),
    Text(&'static str),
    Unknown,
}

/// Read-only containment prerequisite report for the current host.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HostContainmentReport {
    backend: &'static str,
    levels: Vec<(AssuranceLevel, HostSupport)>,
    facts: Vec<(&'static str, HostFactValue)>,
}

impl HostContainmentReport {
    pub(crate) fn new(
        backend: &'static str,
        levels: Vec<(AssuranceLevel, HostSupport)>,
        facts: Vec<(&'static str, HostFactValue)>,
    ) -> Self {
        Self {
            backend,
            levels,
            facts,
        }
    }

    /// Short backend family name, such as `linux-landlock-seccomp`.
    pub fn backend(&self) -> &'static str {
        self.backend
    }

    /// Support per assurance level, strongest last.
    pub fn levels(&self) -> &[(AssuranceLevel, HostSupport)] {
        &self.levels
    }

    /// Observed prerequisite facts, in a stable order.
    pub fn facts(&self) -> &[(&'static str, HostFactValue)] {
        &self.facts
    }
}

/// Inspect containment prerequisites on this host without changing anything.
pub fn inspect_host_containment() -> HostContainmentReport {
    crate::execution::host_containment()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reason_codes_are_unique_and_remediation_is_nonempty() {
        let all = [
            ContainmentUnavailableReason::PlatformUnsupported,
            ContainmentUnavailableReason::AssuranceLevelUnsupported,
            ContainmentUnavailableReason::LandlockUnavailable,
            ContainmentUnavailableReason::LandlockAbiTooOld,
            ContainmentUnavailableReason::SeccompUnavailable,
            ContainmentUnavailableReason::SetIdCredentials,
            ContainmentUnavailableReason::NamespaceToolMissing,
            ContainmentUnavailableReason::UserNamespacesUnavailable,
            ContainmentUnavailableReason::CgroupV2Unavailable,
            ContainmentUnavailableReason::CgroupDelegationUnavailable,
            ContainmentUnavailableReason::ResourceLimitsUnsupported,
            ContainmentUnavailableReason::RequiredLimitsMissing,
            ContainmentUnavailableReason::Unclassified,
        ];
        let codes = all
            .iter()
            .map(|reason| reason.code())
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(codes.len(), all.len());
        for reason in all {
            assert!(
                reason
                    .code()
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
            );
            assert!(!reason.remediation().is_empty());
        }
    }

    #[test]
    fn report_covers_both_assurance_levels_in_order() {
        let report = inspect_host_containment();
        let levels = report
            .levels()
            .iter()
            .map(|(level, _)| *level)
            .collect::<Vec<_>>();
        assert_eq!(
            levels,
            [AssuranceLevel::Restricted, AssuranceLevel::ManagedTree]
        );
        assert!(!report.backend().is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn managed_tree_is_never_more_available_than_restricted() {
        let report = inspect_host_containment();
        let restricted = report.levels()[0].1;
        let managed = report.levels()[1].1;
        if restricted != HostSupport::PrerequisitesPresent {
            assert_ne!(managed, HostSupport::PrerequisitesPresent);
        }
    }
}
