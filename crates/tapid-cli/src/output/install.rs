//! Human install output uses the application's progress and settled outcome.
use crate::application::{
    install::{InstallReport, Progress},
    outcome::{ChangeState, ErrorKind, OperationFailure, RetryAdvice, Warning},
};
use std::{
    io::IsTerminal,
    time::{Duration, Instant},
};

const ORGANIZATION_EXCEPTIONS: &str = "your organization's rules decide this. To allow one version, ask an organization admin to add an exception.";

pub(crate) struct Reporter {
    started: Instant,
    last: Option<(u8, Duration, String)>,
    json: bool,
    terminal: bool,
    reported_warnings: Vec<Warning>,
}

impl Reporter {
    pub(crate) fn new(json: bool) -> Self {
        Self {
            started: Instant::now(),
            last: None,
            json,
            terminal: std::io::stderr().is_terminal(),
            reported_warnings: Vec::new(),
        }
    }

    pub(crate) fn warnings_before_execution(&mut self, warnings: Vec<Warning>) {
        if !self.json {
            super::report_warnings(&warnings);
            self.reported_warnings.extend(warnings);
        }
    }

    fn remaining_warnings(&self, warnings: &[Warning]) -> Vec<Warning> {
        warnings
            .iter()
            .filter(|warning| !self.reported_warnings.contains(warning))
            .cloned()
            .collect()
    }

    pub(crate) fn progress(&mut self, event: Progress) {
        if !self.terminal {
            return;
        }
        if let Some(line) = self.progress_line(event, self.started.elapsed()) {
            eprintln!("{line}");
        }
    }

    fn progress_line(&mut self, event: Progress, elapsed: Duration) -> Option<String> {
        if self.json {
            return None;
        }
        let (phase, complete, line) = match event {
            Progress::Metadata(count) => (0, false, format!("Resolving: {count} package(s)")),
            Progress::Artifact(done, total) => {
                (1, done == total, format!("Verifying: {done}/{total}"))
            }
            Progress::Replay(done, total) => {
                (2, done == total, format!("Reading store: {done}/{total}"))
            }
            Progress::Materialization(done, total) => {
                (3, done == total, format!("Linking: {done}/{total}"))
            }
        };
        if let Some((previous_phase, previous_time, previous_line)) = &self.last
            && (previous_line == &line
                || (*previous_phase == phase
                    && !complete
                    && elapsed.saturating_sub(*previous_time) < Duration::from_secs(1)))
        {
            return None;
        }
        self.last = Some((phase, elapsed, line.clone()));
        Some(line)
    }

    pub(crate) fn summary(&self, report: &InstallReport) {
        super::report_warnings(&self.remaining_warnings(&report.outcome.warnings));
        if report.replayed {
            println!(
                "Replayed lockfile: {} package(s) in {:.2}s",
                report.package_count,
                self.started.elapsed().as_secs_f64()
            );
        } else {
            println!(
                "Installed {} package(s) in {:.2}s",
                report.package_count,
                self.started.elapsed().as_secs_f64()
            );
        }
        for line in Self::lifecycle_lines(&report.outcome) {
            println!("{line}");
        }
        for line in Self::policy_lines(report) {
            println!("{line}");
        }
        if let Some(changes) = &report.package_changes {
            println!(
                "Lock selections: {} added, {} changed, {} reused, {} removed",
                changes.added, changes.changed, changes.reused, changes.removed
            );
        }
        let mut files = report
            .outcome
            .changed_files
            .iter()
            .map(|path| {
                let relative = path
                    .strip_prefix(&report.outcome.project_dir)
                    .unwrap_or(path);
                crate::application::outcome::sanitize(&relative.display().to_string())
                    .chars()
                    .filter(|character| !character.is_control())
                    .collect::<String>()
            })
            .collect::<Vec<_>>();
        files.sort();
        files.dedup();
        if files.is_empty() {
            println!("Project files unchanged.");
        } else {
            println!("Changed: {}", files.join(", "));
        }
    }

    /// What the default-on policy rules did, for every command that resolves versions.
    pub(crate) fn policy_lines(report: &InstallReport) -> Vec<String> {
        let mut lines = Self::release_age_lines(report.release_age.as_ref());
        lines.extend(Self::provenance_lines(report.provenance.as_deref()));
        lines.extend(Self::malware_lines(report.malware.as_deref()));
        lines
    }

    /// Names versions refused or warned about as malware, and an install that did
    /// not ask because it was offline.
    pub(crate) fn malware_lines(
        report: Option<&tapid_policy::malware::MalwareReport>,
    ) -> Vec<String> {
        let Some(report) = report else {
            return Vec::new();
        };
        let list = |findings: &[tapid_policy::malware::Finding]| {
            findings
                .iter()
                .take(5)
                .map(|f| {
                    crate::application::outcome::sanitize(&crate::application::malware::describe(f))
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        let mut lines = Vec::new();
        if report.held_back > 0 {
            lines.push(format!(
                "Malware: left out {} version(s) reported as malware on osv.dev and used another version: {}",
                report.held_back,
                list(&report.rejected)
            ));
        }
        if !report.warned.is_empty() {
            lines.push(format!(
                "Malware: kept {} version(s) reported as malware on osv.dev, because [policy.malware] only warns: {}",
                report.warned.len(),
                list(&report.warned)
            ));
        }
        let locked = report
            .rejected
            .iter()
            .filter(|f| f.locked)
            .cloned()
            .collect::<Vec<_>>();
        if !locked.is_empty() {
            lines.push(format!(
                "Malware: tapid.lock had selected {}. If it was installed before, treat the computer and its credentials as exposed.",
                list(&locked)
            ));
        }
        for bypass in report.bypasses.iter().take(5) {
            lines.push(crate::application::outcome::sanitize(&format!(
                "Malware: {}@{} is reported as malware but allowed by an exception in tapid.toml: {}",
                bypass.package, bypass.version, bypass.reason
            )));
        }
        if report.unchecked_reason == Some(crate::application::malware::OFFLINE) {
            lines.push(format!(
                "Malware: {} version(s) were not checked, because an offline install asks nothing.",
                report.unchecked_count
            ));
        }
        lines
    }

    /// Names what the release-age rule did that a person would otherwise miss:
    /// versions it held back, versions it could not check, and a closed fast path.
    fn release_age_lines(
        report: Option<&tapid_policy::release_age::ReleaseAgeReport>,
    ) -> Vec<String> {
        let Some(report) = report else {
            return Vec::new();
        };
        let list = |findings: &[tapid_policy::release_age::Finding]| {
            findings
                .iter()
                .take(5)
                .map(|f| {
                    crate::application::outcome::sanitize(&format!("{}@{}", f.package, f.version))
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        let mut lines = Vec::new();
        if report.held_back > 0 {
            lines.push(format!(
                "Release age: held back {} version(s) newer than {}h: {}",
                report.held_back,
                report.cooldown_seconds / 3600,
                list(&report.rejected)
            ));
            if let Some(reason) = &report.fast_path_unavailable {
                lines.push(format!(
                    "Release age: an urgent security fix waits out the cooldown too ({reason})."
                ));
            }
            if report.project_exceptions_ignored {
                lines.push(format!("Release age: {ORGANIZATION_EXCEPTIONS}"));
            } else if let Some(first) = report.rejected.first() {
                let package = crate::application::outcome::sanitize(&first.package);
                let version = crate::application::outcome::sanitize(&first.version);
                lines.push(format!(
                    "Release age: to allow one version after checking the release, add to tapid.toml and review it (add the first two lines only if tapid.toml has no [policy.release-age] table yet):\n  [policy.release-age]\n  mode = \"enforce\"\n  [[policy.release-age.exceptions]]\n  package = \"{package}\"\n  version = \"{version}\"\n  reason = \"<why>\"\n  expires = \"<RFC 3339 time>\""
                ));
            }
        }
        for fix in report.released_fixes.iter().take(5) {
            let sanitize = crate::application::outcome::sanitize;
            lines.push(format!(
                "Release age: {}@{} may be used before its cooldown ends, because it fixes {} in {}.",
                sanitize(&fix.package),
                sanitize(&fix.version),
                fix.advisories
                    .iter()
                    .take(3)
                    .map(|id| sanitize(id))
                    .collect::<Vec<_>>()
                    .join(", "),
                sanitize(&fix.affected_version),
            ));
        }
        if report.released_fixes.len() > 5 {
            lines.push(format!(
                "Release age: {} more security fixes may be used early; --json lists them.",
                report.released_fixes.len() - 5
            ));
        }
        for hint in report.hints.iter().take(5) {
            lines.push(format!(
                "Release age: OSV (unsigned) says {}@{} fixes {} in your {}@{}. It is still held back; allow it with an exception if you accept that.",
                crate::application::outcome::sanitize(&hint.package),
                crate::application::outcome::sanitize(&hint.held_back_version),
                hint.advisories
                    .iter()
                    .take(3)
                    .map(|id| crate::application::outcome::sanitize(id))
                    .collect::<Vec<_>>()
                    .join(", "),
                crate::application::outcome::sanitize(&hint.package),
                crate::application::outcome::sanitize(&hint.locked_version),
            ));
        }
        if let Some(code) = &report.hints_unavailable {
            lines.push(format!(
                "Release age: advisory hints were requested but unavailable ({code}); nothing was changed."
            ));
        }
        if report.times_unavailable_count > 0 {
            lines.push(format!(
                "Release age: publication times could not be fetched for {} version(s), so they were not checked and are {}: {}",
                report.times_unavailable_count,
                if report.mode == tapid_policy::RuleMode::Enforce {
                    "held back"
                } else {
                    "kept with a warning"
                },
                list(
                    &report
                        .rejected
                        .iter()
                        .chain(&report.warned)
                        .filter(|f| f.code == tapid_policy::release_age::REASON_TIMES_UNAVAILABLE)
                        .cloned()
                        .collect::<Vec<_>>()
                )
            ));
        }
        if report.unchecked_count > 0 {
            lines.push(format!(
                "Release age: {} version(s) have no publication time and were not checked: {}",
                report.unchecked_count,
                list(&report.unchecked)
            ));
        }
        lines
    }

    /// Names versions the provenance rule held back, warned about or could not order.
    fn provenance_lines(
        report: Option<&tapid_policy::provenance::ProvenanceReport>,
    ) -> Vec<String> {
        let Some(report) = report else {
            return Vec::new();
        };
        use tapid_policy::provenance::{
            Finding, REASON_DOWNGRADE, REASON_SOURCE_CHANGED, REASON_SOURCE_UNCHECKED,
        };
        let sanitize = crate::application::outcome::sanitize;
        let list = |findings: &[Finding]| {
            findings
                .iter()
                .filter(|finding| finding.code == REASON_DOWNGRADE)
                .take(5)
                .map(|f| {
                    let name = crate::application::outcome::sanitize(&format!(
                        "{}@{}",
                        f.package, f.version
                    ));
                    match &f.attested_before {
                        Some(before) => format!(
                            "{name} (had provenance at {})",
                            crate::application::outcome::sanitize(before)
                        ),
                        None => name,
                    }
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        // Listed one by one: each needs both repositories to be judged.
        let sources = |findings: &[Finding], action: &str| {
            findings
                .iter()
                .filter(|finding| finding.code == REASON_SOURCE_CHANGED)
                .map(|finding| {
                    let text = |value: &Option<String>| sanitize(value.as_deref().unwrap_or("unknown"));
                    format!(
                        "Provenance: {action} {}, built from {} while {} was built from {} (PROVENANCE_SOURCE_CHANGED). This can mean a stolen publishing account",
                        sanitize(&format!("{}@{}", finding.package, finding.version)),
                        text(&finding.source),
                        text(&finding.attested_before),
                        text(&finding.source_before),
                    )
                })
                .collect::<Vec<_>>()
        };
        let count = |findings: &[Finding], code: &str| {
            u64::try_from(
                findings
                    .iter()
                    .filter(|finding| finding.code == code)
                    .count(),
            )
            .unwrap_or(u64::MAX)
        };
        let mut lines = Vec::new();
        if report.held_back > 0 {
            let mut changed = sources(&report.rejected, "held back");
            let unlisted = report.source_held_back.saturating_sub(changed.len() as u64);
            if unlisted > 0 {
                changed.push(format!(
                    "Provenance: held back {unlisted} more version(s) built from another repository (PROVENANCE_SOURCE_CHANGED)"
                ));
            }
            let downgraded = report.held_back.saturating_sub(report.source_held_back);
            if downgraded > 0 {
                lines.push(format!(
                    "Provenance: held back {downgraded} version(s) with no provenance after an earlier version had it (PROVENANCE_DOWNGRADE): {}",
                    list(&report.rejected)
                ));
            }
            lines.extend(changed);
            if report.project_exceptions_ignored {
                lines.push(format!("Provenance: {ORGANIZATION_EXCEPTIONS}"));
            } else if let Some(first) = report.rejected.first() {
                let package = crate::application::outcome::sanitize(&first.package);
                let version = crate::application::outcome::sanitize(&first.version);
                lines.push(format!(
                    "Provenance: to allow one version after checking the release, add to tapid.toml and review it (add the first two lines only if tapid.toml has no [policy.provenance] table yet):\n  [policy.provenance]\n  mode = \"enforce\"\n  [[policy.provenance.exceptions]]\n  package = \"{package}\"\n  version = \"{version}\"\n  reason = \"<why>\"\n  expires = \"<RFC 3339 time>\""
                ));
            }
        }
        if report.held_back > 0
            && let Some(consequence) = report.consequence
        {
            lines.push(format!("Provenance: {consequence}"));
        }
        if report.aged_count > 0 {
            lines.push(format!(
                "Provenance: {} version(s) lost provenance more than {} ago and were allowed: {}",
                report.aged_count,
                match report.window {
                    tapid_policy::provenance::Window::Seconds(seconds) =>
                        format!("{} day(s)", seconds / 86_400),
                    tapid_policy::provenance::Window::Always => "the window".to_owned(),
                },
                list(&report.aged)
            ));
        }
        let warned = count(&report.warned, REASON_DOWNGRADE);
        if warned > 0 {
            lines.push(format!(
                "Provenance: {warned} version(s) lost provenance (warn mode, allowed by policy): {}",
                list(&report.warned)
            ));
        }
        lines.extend(sources(&report.warned, "allowed by policy (warn mode):"));
        let uncompared_count = report.source_unchecked_count;
        let unordered = report.unchecked_count.saturating_sub(uncompared_count);
        if unordered > 0 {
            lines.push(format!(
                "Provenance: {unordered} version(s) could not be ordered without a publication time and were not checked: {}",
                list(&report.unchecked)
            ));
        }
        if let Some(first) = report
            .unchecked
            .iter()
            .find(|finding| finding.code == REASON_SOURCE_UNCHECKED)
        {
            lines.push(format!(
                "Provenance: could not compare the source repository of {uncompared_count} version(s) with earlier ones, for example {}: {}",
                sanitize(&format!("{}@{}", first.package, first.version)),
                sanitize(first.detail.as_deref().unwrap_or("unknown reason"))
            ));
        }
        lines
    }

    fn lifecycle_lines(outcome: &crate::application::outcome::OperationOutcome) -> Vec<String> {
        let mut lines = Vec::new();
        if let Some(report) = &outcome.lifecycle {
            lines.push(format!("Dependency lifecycle: {} hook(s) executed, {} authenticated output(s) reused, {} hook(s) skipped.", report.executed, report.reused, report.skipped));
            for package in &report.packages {
                for hook in &package.hooks {
                    if matches!(hook.disposition, "executed" | "reused") {
                        let (identity, _) = super::json::text(&package.identity);
                        let (name, _) = super::json::text(&hook.hook);
                        lines.push(format!(
                            "Dependency hook {name} for {identity}: {}.",
                            hook.disposition
                        ));
                    }
                }
            }
            if report.omitted_packages > 0 || outcome.omitted_warnings > 0 {
                lines.push(format!("Lifecycle details incomplete: {} package(s) and {} warning occurrence(s) omitted.", report.omitted_packages, outcome.omitted_warnings));
            }
            lines.push(format!("Hook discovery: {} ({} package(s) inspected). Application readiness is not established.", report.coverage, report.inspected_packages));
        }
        lines
    }

    pub(crate) fn failure(&self, mut failure: OperationFailure) {
        let phase = match failure.error.kind {
            ErrorKind::SecurityEvidenceUnavailable | ErrorKind::KnownMalware => {
                "security policy evaluation"
            }
            ErrorKind::InvalidRequest
            | ErrorKind::Project
            | ErrorKind::ProjectChanged
            | ErrorKind::Manifest
            | ErrorKind::ProjectBusy => "project validation",
            ErrorKind::Lockfile | ErrorKind::LockfileMissing | ErrorKind::LockManifestMismatch => {
                "lockfile validation"
            }
            ErrorKind::RegistryConfiguration
            | ErrorKind::RegistryCredentialMissing
            | ErrorKind::RegistryMetadata
            | ErrorKind::RegistryMetadataUnavailable
            | ErrorKind::RegistryTransport => "registry access",
            ErrorKind::Resolution | ErrorKind::PeerDependency => "dependency resolution",
            ErrorKind::Integrity | ErrorKind::Archive => "artifact verification",
            ErrorKind::Store | ErrorKind::StoreUnavailable | ErrorKind::StoreBusy => "store access",
            ErrorKind::Materialization => "linking packages",
            ErrorKind::Transaction => "publishing project changes",
            ErrorKind::Recovery => "transaction recovery",
            ErrorKind::InvalidData => "install validation",
        };
        eprintln!("Install failed during {phase}.");
        for line in Self::lifecycle_lines(&failure.outcome) {
            eprintln!("{line}");
        }
        failure.outcome.warnings = self.remaining_warnings(&failure.outcome.warnings);
        super::report_failure(&failure);
        match failure.outcome.state {
            ChangeState::Unchanged => eprintln!("Project files unchanged."),
            ChangeState::RolledBack => eprintln!("Project changes rolled back."),
            _ => {}
        }
        // Never suggest repeating a committed operation or bypassing recovery.
        if failure.retry != RetryAdvice::AfterCorrection {
            return;
        }
        let hint = match failure.error.kind {
            ErrorKind::LockfileMissing => "Run 'tapid install' online to create tapid.lock.",
            ErrorKind::LockManifestMismatch => {
                "Run 'tapid install' online to update tapid.lock for the current manifest."
            }
            ErrorKind::StoreUnavailable => {
                "Run 'tapid install --frozen' online with the same store directory to fetch missing locked packages."
            }
            ErrorKind::RegistryCredentialMissing => {
                "Check the credentials configured for this package's registry."
            }
            ErrorKind::RegistryTransport => {
                "Check the registry address and network connection before retrying."
            }
            ErrorKind::Integrity => {
                "Check the package source and registry integrity metadata before retrying."
            }
            _ => return,
        };
        eprintln!("{hint}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_held_back_version_prints_the_exact_exception_to_add() {
        use tapid_policy::release_age::{Candidate, ReleaseAgePolicy, Tally};
        let policy = ReleaseAgePolicy::built_in();
        let candidate = Candidate {
            package: "left-pad",
            version: "1.3.1",
            published_at: Some(1_000),
            lowest_fixed_versions: &[],
            reviewed_fixes: &[],
            times_unavailable: false,
        };
        let verdict = policy.evaluate(&candidate, 1_060);
        let mut tally = Tally::default();
        tally.record(&candidate, &verdict);
        let mut report = policy.report(&tally);
        report.fast_path_unavailable = Some("RELEASE_AGE_FAST_PATH_NO_PROVIDER".into());
        let text = Reporter::release_age_lines(Some(&report)).join("\n");
        assert!(text.contains("held back 1 version(s)"), "{text}");
        assert!(text.contains("urgent security fix waits"), "{text}");
        assert!(text.contains("package = \"left-pad\""), "{text}");
        assert!(text.contains("version = \"1.3.1\""), "{text}");
        assert_printed_policy_is_complete(&text, "  [policy.release-age]");

        // add, update and remove have no fast path to report, and still need the exception.
        report.fast_path_unavailable = None;
        let text = Reporter::release_age_lines(Some(&report)).join("\n");
        assert_printed_policy_is_complete(&text, "  [policy.release-age]");
    }

    /// The printed table, with its placeholders filled in, must load as a whole tapid.toml.
    fn assert_printed_policy_is_complete(text: &str, header: &str) {
        let snippet = text
            .lines()
            .skip_while(|line| !line.starts_with(header))
            .take_while(|line| line.starts_with("  "))
            .map(str::trim)
            .collect::<Vec<_>>()
            .join("\n")
            .replace("<why>", "checked the release")
            .replace("<RFC 3339 time>", "2999-01-01T00:00:00Z");
        assert!(snippet.contains("exceptions]]"), "{text}");
        assert!(
            crate::registry::RegistryConfig::from_toml(&snippet).is_ok(),
            "{snippet}"
        );
    }

    #[test]
    fn an_overruled_project_is_sent_to_its_admin_not_to_its_own_file() {
        use tapid_policy::{provenance, release_age};
        let mut age = release_age::ReleaseAgePolicy::built_in().report(&Default::default());
        let mut attested = provenance::ProvenancePolicy::built_in().report(&Default::default());
        (age.held_back, age.project_exceptions_ignored) = (1, true);
        age.fast_path_unavailable = Some("RELEASE_AGE_FAST_PATH_NO_PROVIDER".into());
        (attested.held_back, attested.project_exceptions_ignored) = (1, true);
        age.rejected = vec![release_age::Finding {
            package: "left-pad".into(),
            version: "1.3.1".into(),
            code: "POLICY_RELEASE_AGE_COOLDOWN",
        }];
        for lines in [
            Reporter::release_age_lines(Some(&age)),
            Reporter::provenance_lines(Some(&attested)),
        ] {
            let text = lines.join("\n");
            assert!(text.contains("organization admin"), "{text}");
            assert!(!text.contains("tapid.toml"), "{text}");
        }
    }

    #[test]
    fn a_downgraded_version_names_its_attested_predecessor_and_the_exception_to_add() {
        use tapid_policy::provenance::{Candidate, Prior, ProvenancePolicy, Tally, Verdict};
        let policy = ProvenancePolicy::built_in();
        let candidate = Candidate {
            package: "left-pad",
            version: "1.3.1",
            published_at: Some(1_000),
            attested: false,
            prior: Prior::Attested("1.3.0"),
        };
        let mut tally = Tally::default();
        tally.record(&candidate, &Verdict::Rejected);
        let text = Reporter::provenance_lines(Some(&policy.report(&tally))).join("\n");
        assert!(text.contains("PROVENANCE_DOWNGRADE"), "{text}");
        assert!(
            text.contains("left-pad@1.3.1 (had provenance at 1.3.0)"),
            "{text}"
        );
        assert!(text.contains("[[policy.provenance.exceptions]]"), "{text}");
        assert!(text.contains("version = \"1.3.1\""), "{text}");
        assert!(Reporter::provenance_lines(None).is_empty());

        assert_printed_policy_is_complete(&text, "  [policy.provenance]");
    }

    #[test]
    fn a_changed_source_names_both_repositories_and_is_not_called_a_downgrade() {
        use tapid_policy::provenance::{
            Candidate, Prior, ProvenancePolicy, SourceCheck, Tally, Verdict,
        };
        let candidate = Candidate {
            package: "left-pad",
            version: "1.3.1",
            published_at: Some(1_000),
            attested: true,
            prior: Prior::Attested("1.3.0"),
        };
        let stranger = SourceCheck::Unrelated {
            source: "https://github.com/stranger/left-pad",
            source_before: "https://github.com/owner/left-pad",
        };
        let mut held = Tally::default();
        held.record_source(&candidate, stranger, &Verdict::Rejected);
        held.record_source(
            &candidate,
            SourceCheck::Unavailable("offline"),
            &Verdict::Unchecked,
        );
        let mut warned = Tally::default();
        warned.record_source(&candidate, stranger, &Verdict::Warned);
        let text = |tally| {
            let report = ProvenancePolicy::built_in().report(tally);
            Reporter::provenance_lines(Some(&report)).join("\n")
        };
        let (held, warned) = (text(&held), text(&warned));
        let both = "left-pad@1.3.1, built from https://github.com/stranger/left-pad while 1.3.0 was built from https://github.com/owner/left-pad";
        for (text, action) in [(&held, "held back"), (&warned, "allowed by policy")] {
            assert!(text.contains(both), "{text}");
            assert!(text.contains(action), "{text}");
            assert!(!text.contains("PROVENANCE_DOWNGRADE"), "{text}");
            assert!(!text.contains("lost provenance"), "{text}");
        }
        assert!(held.contains("source repository of 1 version(s)"), "{held}");
        assert!(held.contains("offline"), "{held}");
        assert!(!held.contains("publication time"), "{held}");
        assert_printed_policy_is_complete(&held, "  [policy.provenance]");

        // The report lists a bounded number of findings; the totals stay exact.
        let mut many = Tally::default();
        for _ in 0..101 {
            many.record_source(&candidate, stranger, &Verdict::Rejected);
            many.record_source(
                &candidate,
                SourceCheck::Unavailable("offline"),
                &Verdict::Unchecked,
            );
        }
        let many = text(&many);
        assert!(!many.contains("PROVENANCE_DOWNGRADE"), "{many}");
        assert!(!many.contains("publication time"), "{many}");
        assert!(many.contains("held back 1 more version(s)"), "{many}");
        assert!(
            many.contains("source repository of 101 version(s)"),
            "{many}"
        );
    }

    #[test]
    fn install_progress_throttles_bursts_but_keeps_phase_changes_and_completion() {
        let mut reporter = Reporter::new(false);
        let now = Duration::ZERO;
        assert_eq!(
            reporter
                .progress_line(Progress::Metadata(1), now)
                .as_deref(),
            Some("Resolving: 1 package(s)")
        );
        for count in 2..1000 {
            assert!(
                reporter
                    .progress_line(Progress::Metadata(count), now)
                    .is_none()
            );
        }
        assert!(
            reporter
                .progress_line(Progress::Metadata(1000), Duration::from_secs(1))
                .is_some()
        );
        assert_eq!(
            reporter
                .progress_line(Progress::Artifact(1, 100), now)
                .as_deref(),
            Some("Verifying: 1/100")
        );
        assert!(
            reporter
                .progress_line(Progress::Artifact(50, 100), now)
                .is_none()
        );
        assert_eq!(
            reporter
                .progress_line(Progress::Artifact(100, 100), now)
                .as_deref(),
            Some("Verifying: 100/100")
        );
        assert!(
            reporter
                .progress_line(Progress::Artifact(100, 100), now)
                .is_none()
        );
        assert_eq!(
            reporter
                .progress_line(Progress::Replay(1, 1), now)
                .as_deref(),
            Some("Reading store: 1/1")
        );
        assert_eq!(
            reporter
                .progress_line(Progress::Materialization(1, 1), now)
                .as_deref(),
            Some("Linking: 1/1")
        );
    }

    #[test]
    fn install_progress_is_silent_in_json_mode() {
        let mut reporter = Reporter::new(true);
        for event in [
            Progress::Metadata(1),
            Progress::Artifact(1, 1),
            Progress::Replay(1, 1),
            Progress::Materialization(1, 1),
        ] {
            assert!(reporter.progress_line(event, Duration::ZERO).is_none());
        }
    }
}
