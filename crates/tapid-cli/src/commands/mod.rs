use clap::{Parser, Subcommand};
use std::process::ExitCode;

mod audit;
mod cache;
mod capabilities;
mod check;
mod ci;
mod dependency_edits;
mod explain;
pub(crate) mod init;
pub(crate) mod install;
mod license;
pub(crate) mod lifecycle;
pub(crate) mod lock;
pub(crate) mod manifest;
mod npm_import;
mod release_verification;
pub(crate) mod run;
mod sandbox;
mod sbom;
mod status;

mod tool;
pub(crate) mod upgrade;
pub(crate) mod why;

#[cfg(test)]
mod documentation;

#[derive(Debug, Parser)]
#[command(
    name = "tapid",
    version,
    about = "A deterministic JavaScript and TypeScript package manager"
)]
pub(crate) struct Cli {
    /// Emit a versioned JSON result for supported package commands.
    #[arg(long, global = true)]
    pub(crate) json: bool,
    #[command(subcommand)]
    pub(crate) command: Option<Command>,
}

impl Cli {
    // Check after Clap propagates global arguments. A subcommand's `requires`
    // check cannot see --json when it appears before the subcommand.
    pub(crate) fn validate_json_options(&self) -> Result<(), clap::Error> {
        if !self.json
            && matches!(&self.command, Some(Command::Outdated(args)) if args.json_limit.is_some())
        {
            return Err(clap::Error::raw(
                clap::error::ErrorKind::MissingRequiredArgument,
                "--json-limit requires --json",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Check the persisted graph for known security reports (provider unavailable).
    #[command(
        long_about = "Read and validate the persisted lock graph without installing, resolving, executing packages, recovering transactions or modifying project/store content. Security-provider configuration is not yet available: reports are explicitly not checked and exit 3. No live requests or private identity disclosure occur. This command does not establish a clean audit."
    )]
    Audit(audit::Args),
    /// List the packages Tapid would block in npm lockfiles, without installing.
    #[command(
        long_about = "Find every npm package-lock.json and npm-shrinkwrap.json below PATH and list the locked packages whose install scripts Tapid does not run by default. Works in repositories that do not use Tapid yet. Read-only, and offline unless --online is given: reads directory listings and those lockfiles, and changes nothing. Skips node_modules, .git, and linked directories.\n\nInstall scripts come from the lockfile's own record, not from package archives. --online also checks release age, lost provenance and known vulnerabilities with Tapid's default rules. It sends the names of packages locked from registry.npmjs.org to that registry, and their names and versions to api.osv.dev. Packages from other sources are not sent and are listed as not checked. Zero findings does not mean the lockfile is safe. Exits 1 when no lockfile is found, one cannot be read, or a lookup fails. Findings alone exit 0 unless --fail-on-findings is given.",
        after_help = "Examples:\n  tapid check\n  tapid check --online\n  tapid check ./apps --fail-on-findings\n  tapid --json check"
    )]
    Check(check::Args),
    /// Inspect local project readiness without installing or recovering.
    #[command(
        long_about = "Inspect project/workspace selection, manifest and lock agreement, installation ownership, pending project recovery, registry configuration, and local compatibility blockers. Offline and read-only. Does not verify installed trees, inspect the shared store, assess runner assurance, or exclude concurrent writers. Exit 0 means no local blockers were found; complete compatibility remains unchecked.",
        after_help = "Examples:\n  tapid status\n  tapid --json status --workspace web\n  tapid status --project-dir ./app"
    )]
    Status(status::Args),

    /// Report what this machine supports: platform, store location, network trust, and containment prerequisites.
    #[command(
        long_about = "Report what this machine supports so a person or agent can choose how to run Tapid: platform and libc, whether the process runs as root, the default store location, proxy variable names and TLS trust, and per assurance level whether sandbox prerequisites are present. Reads no project files, writes nothing, contacts no network, and launches no process. Containment results come from a read-only prerequisite probe, not from enforcement; tapid run repeats every check before launch. Proxy variable values are never printed.",
        after_help = "Examples:\n  tapid capabilities\n  tapid --json capabilities"
    )]
    Capabilities(capabilities::Args),

    /// Install and manage standalone npm tools in separate locked environments.
    #[command(
        long_about = "Install standalone npm commands without a project. Each tool has its own locked environment and shares the verified package cache. Lifecycle scripts never run. Add the reported bin directory to PATH once; Tapid does not edit shell profiles. JavaScript commands require an existing Node runtime. Commands run with your user permissions, independently of tapid run containment. Additional package-specific runtime setup must be invoked explicitly.",
        after_help = "Examples:\n  tapid tool install typescript@^5\n  tapid tool list\n  tapid tool update typescript\n  tapid tool remove typescript"
    )]
    Tool(tool::Args),
    #[command(name = "__tool-exec", hide = true)]
    ToolExec(tool::ExecArgs),
    /// Summarize integrity, provenance, and missing security checks for an exact npm version.
    #[command(
        long_about = "Inspect full npm registry metadata for <package>@<exact-version>. Distinguishes registry claims, byte verification, and missing checks. Reads tapid.toml routing without requiring package.json. Does not install, recover transactions, or write project/store files. Signatures and provenance references are unverified. Vulnerability feeds, malware analysis, and publisher identity verification are unsupported. Use --artifact-file to verify local bytes against the reported SHA-512 digest; a mismatch exits 1.",
        after_help = "Examples:\n  tapid explain react@19.0.0\n  tapid explain @example/pkg@1.2.3 --artifact-file package.tgz\n  tapid --json explain react@19.0.0"
    )]
    Explain(explain::Args),
    /// Inspect or safely clear the published package cache.
    Cache(cache::Args),
    /// Preview package-cache removal. Pass --yes to delete published cache entries.
    Clean(cache::CleanArgs),
    /// Print the Apache-2.0 license and copyright attribution.
    License,
    /// Manage the administrator-installed Windows network guard for unattended contained runs.
    Sandbox(sandbox::Args),
    #[command(name = "__verify-release-record", hide = true)]
    VerifyReleaseRecord(release_verification::Args),
    #[command(name = "__verify-release-archive", hide = true)]
    VerifyReleaseArchive(release_verification::ArchiveArgs),
    #[command(name = "__prepare-release-install", hide = true)]
    PrepareReleaseInstall(release_verification::InstallArgs),
    /// Create a private package.json manifest.
    #[command(
        long_about = "Create a private package.json in an existing directory. Uses the directory name as the package name and sets version 0.1.0. Refuses to overwrite an existing package.json.",
        after_help = "Examples:
  tapid init
  tapid init ./my-project"
    )]
    Init(init::Args),
    /// Import an npm v3 package-lock.json offline without changing selected versions.
    #[command(
        long_about = "Import an npm lockfileVersion 3 lock into tapid.lock without network access or dependency resolution. Validates package.json in the current directory. Linked/workspace entries and unsupported metadata fail before writing. The first frozen install verifies the pinned tarballs; dependency scripts do not run."
    )]
    ImportPackageLock(npm_import::Args),
    /// Validate package.json manifests.
    Manifest(manifest::Args),
    /// Validate tapid.lock.
    Lock(lock::Args),
    /// Run a root package script.
    #[command(
        long_about = "Run a script from the root package.json using Node.js. Requires tapid.toml with an explicit [run.scripts.<name>] profile. Unsupported containment settings fail before the script starts. Pass script arguments after --.",
        after_help = "Examples:
  tapid run test
  tapid run dev -- --hostname 127.0.0.1 --port 3001"
    )]
    Run(run::Args),

    /// Install dependencies, optionally adding one package first.
    #[command(
        visible_alias = "i",
        long_about = "Install dependencies into node_modules and write tapid.lock. Optionally add one package to dependencies in package.json first.\n\nOnline installs resolve dependencies using registry metadata. Offline installs replay verified trees without network access. Frozen installs preserve lockfile selections; imported npm locks can fetch pinned tarballs for their first verification. Dependency lifecycle scripts are denied by default. Exact tapid.lifecycle.toml approvals can build verified derived outputs on supported Linux ManagedTree hosts; offline/frozen replay never executes hooks.",
        after_help = "Examples:
  tapid install
  tapid install 'react@^19.0.0'
  tapid install --frozen
  tapid install --offline --store-dir ./verified-store"
    )]
    Install(install::Args),
    /// Install exact locked dependencies without changing package.json or tapid.lock.
    #[command(
        long_about = "Install the exact dependency graph in tapid.lock. Requires matching project and workspace manifests and download URLs for every registry package, including with --offline. Explicit local registry fixtures can supply artifacts without URLs. Missing verified trees are downloaded and verified without version resolution. Atomically replaces managed node_modules. Dependency lifecycle scripts do not run."
    )]
    Ci(ci::Args),
    /// Add packages to package.json and install dependencies.
    #[command(
        long_about = "Add one or more packages to dependencies in package.json, then resolve and install the dependency graph and write tapid.lock.\n\nUse --dev, --optional, or --peer to select another dependency section. A package without a version, or with @latest, is saved as a caret range of the installed version, such as ^19.0.0.",
        after_help = "Examples:
  tapid add react
  tapid add 'react@^19.0.0'
  tapid add --dev 'typescript@^5.0.0'
  tapid add --peer 'react@^19.0.0'"
    )]
    Add(lifecycle::AddArgs),
    /// Apply a version-1 JSON batch with one recoverable install.
    EditDependencies(dependency_edits::Args),
    /// Remove packages from package.json and reinstall dependencies.
    #[command(
        long_about = "Remove one or more declared packages from package.json, then resolve and install the remaining dependency graph and write tapid.lock. Pass package names as declared in the manifest, without version requirements.",
        after_help = "Examples:
  tapid remove react
  tapid remove eslint typescript"
    )]
    Remove(lifecycle::RemoveArgs),
    /// Resolve and reinstall dependencies using the declared version ranges.
    #[command(
        long_about = "Refresh selected direct dependencies and write tapid.lock. Named updates preserve unrelated valid locked versions. Selected requirements and peer constraints may require transitive changes, which are reported with their requiring edges. Without names, refresh the whole graph.\n\nDeclared ranges stay unchanged unless a save policy or --latest is used. --latest permits versions beyond the declared range and saves a caret requirement by default. Use --save-exact, --save-caret, or --save-tilde to choose how resolved versions are saved. Alias targets, sections, workspace references, and copied sources are preserved.",
        after_help = "Examples:
  tapid update
  tapid update react
  tapid update --latest react
  tapid update --latest --save-exact react"
    )]
    Update(lifecycle::UpdateArgs),
    /// Compare declared and locked dependencies with registry versions.
    #[command(
        long_about = "Report each direct dependency's declared requirement, locked version, newest compatible version, and newest available version. Show the SemVer change, direct lockfile pin impact if each version is selected, and whether the available version requires changing the declared range.\n\nLockfile impact compares direct versions only. Transitive changes and whether an update resolves successfully require full dependency resolution. SemVer change labels do not establish API compatibility.\n\nRequires package.json and tapid.lock. Reads live registry metadata unless --offline or --registry-fixture is supplied. --offline without a fixture reports registry versions and impact as unknown; local workspace versions remain available. Available means the highest published SemVer, including prereleases, rather than the latest dist-tag. Does not modify the manifest, lockfile, store, or node_modules. Pending interrupted transactions require recovery through tapid install before inspection.\n\n--store-dir and --allow-unverified-registry-artifacts have no effect on this command.",
        after_help = "Examples:
  tapid outdated
  tapid outdated --offline
  tapid outdated --workspace web"
    )]
    Outdated(lifecycle::OutdatedArgs),
    /// Rebuild node_modules from tapid.lock to remove stale packages.
    #[command(
        long_about = "Replay tapid.lock from the verified store to replace managed node_modules and remove stale packages.\n\nRequires a matching package.json, a valid lockfile, and all referenced verified trees. Uses frozen replay without network access. Does not delete cached trees from the store.\n\n--registry-fixture and --allow-unverified-registry-artifacts have no effect on this command.",
        after_help = "Examples:
  tapid prune
  tapid prune --store-dir ./verified-store"
    )]
    Prune(lifecycle::ReadOnlyArgs),
    /// Explain which dependency paths bring a package into the project.
    #[command(
        long_about = "Trace a package through the resolved graph in package.json and tapid.lock. Reads local project files only and does not contact registries or change the manifest, lockfile, store, or node_modules. Direct dependency kinds are read from the selected manifest; the lockfile currently does not preserve kinds for transitive edges.",
        after_help = "Examples:\n  tapid why react\n  tapid why @scope/package --project-dir ./app\n  tapid --json why lodash --workspace web"
    )]
    Why(why::Args),
    /// Print a CycloneDX or SPDX software bill of materials from tapid.lock.
    #[command(
        long_about = "Print one SBOM document for the locked dependency graph, in CycloneDX 1.6 or SPDX 2.3 JSON. Reads package.json and tapid.lock only: offline, read-only, no store or node_modules access, and no changes to project files. Lists every package reachable from the project roots, including workspace members, with name, version, purl, SHA-512 archive hash, download URL, and dependency edges. Peer and platform variants appear as separate components. Licenses are not recorded in the lockfile and stay unasserted. Output is deterministic; set SOURCE_DATE_EPOCH to record a timestamp (SPDX uses the Unix epoch without it). With --json the document is returned under data.document.",
        after_help = "Examples:\n  tapid sbom > bom.cdx.json\n  tapid sbom --format spdx > bom.spdx.json\n  tapid --json sbom --format cyclonedx"
    )]
    Sbom(sbom::Args),
    /// Download, verify, and install the latest stable Tapid release.
    #[command(
        long_about = "Download and verify the latest stable Tapid release for this platform, then replace the current executable or --destination.\n\nUses the signed release record from limetip.com by default. If release discovery is unavailable, a cached release may be used for recovery; the command reports when it cannot check the latest version.",
        after_help = "Examples:
  tapid upgrade --dry-run
  tapid upgrade"
    )]
    Upgrade(upgrade::Args),
}

impl Command {
    fn operation(&self) -> &'static str {
        match self {
            Self::Status(_) => "status",
            Self::Capabilities(_) => "capabilities",
            Self::Audit(_) => "audit",
            Self::Check(_) => "check",

            Self::Tool(_) => "tool",
            Self::ToolExec(_) => "__tool-exec",
            Self::Explain(_) => "explain",
            Self::Cache(_) => "cache",
            Self::Clean(_) => "clean",
            Self::License => "license",
            Self::Sandbox(_) => "sandbox",
            Self::VerifyReleaseArchive(_) => "__verify-release-archive",
            Self::VerifyReleaseRecord(_) => "__verify-release-record",
            Self::PrepareReleaseInstall(_) => "__prepare-release-install",
            Self::Init(_) => "init",
            Self::ImportPackageLock(_) => "import-package-lock",
            Self::Manifest(_) => "manifest",
            Self::Lock(_) => "lock",
            Self::Run(_) => "run",
            Self::Install(_) => "install",
            Self::Ci(_) => "ci",
            Self::Add(_) => "add",
            Self::EditDependencies(_) => "edit-dependencies",
            Self::Remove(_) => "remove",
            Self::Update(_) => "update",
            Self::Outdated(_) => "outdated",
            Self::Prune(_) => "prune",
            Self::Why(_) => "why",
            Self::Sbom(_) => "sbom",
            Self::Upgrade(_) => "upgrade",
        }
    }
}

/// Routes a parsed command to its handler, or prints usage guidance when no command is given.
pub(crate) fn dispatch(command: Option<Command>, json: bool) -> ExitCode {
    if json
        && !matches!(
            command,
            Some(
                Command::Status(_)
                    | Command::Capabilities(_)
                    | Command::Audit(_)
                    | Command::Check(_)
                    | Command::Ci(_)
                    | Command::Manifest(_)
                    | Command::Lock(_)
                    | Command::ImportPackageLock(_)
                    | Command::Cache(_)
                    | Command::Tool(_)
                    | Command::Clean(_)
                    | Command::Install(_)
                    | Command::Explain(_)
                    | Command::Add(_)
                    | Command::EditDependencies(_)
                    | Command::Remove(_)
                    | Command::Update(_)
                    | Command::Outdated(_)
                    | Command::Prune(_)
                    | Command::Why(_)
                    | Command::Sbom(_)
                    | Command::Init(_)
                    | Command::Upgrade(_)
            )
        )
    {
        return crate::output::json::protocol_error(
            command.as_ref().map_or("none", Command::operation),
            "JSON_UNSUPPORTED_COMMAND",
            1,
        );
    }
    match command {
        Some(Command::Status(args)) => status::run(args, json),
        Some(Command::Capabilities(args)) => capabilities::run(args, json),
        Some(Command::Audit(args)) => audit::run(args, json),
        Some(Command::Check(args)) => check::run(args, json),

        Some(Command::Tool(args)) => tool::run(args, json),
        Some(Command::ToolExec(args)) => tool::execute(args),
        Some(Command::Explain(args)) => explain::run(args, json),
        Some(Command::Cache(args)) => cache::run(args, json),
        Some(Command::Clean(args)) => cache::clean(args, json),
        Some(Command::License) => license::run(),
        Some(Command::Sandbox(args)) => sandbox::run(args),
        Some(Command::VerifyReleaseArchive(args)) => release_verification::verify_archive(args),
        Some(Command::VerifyReleaseRecord(args)) => release_verification::run(args),
        Some(Command::PrepareReleaseInstall(args)) => release_verification::prepare_install(args),
        None => {
            println!("Run 'tapid --help' for usage");
            ExitCode::SUCCESS
        }
        Some(Command::Init(args)) => init::run(args, json),
        Some(Command::ImportPackageLock(args)) => npm_import::run(args, json),
        Some(Command::Manifest(args)) => manifest::run(args, json),
        Some(Command::Lock(args)) => lock::run(args, json),
        Some(Command::Run(args)) => run::run(args),

        Some(Command::Install(args)) => install::run(args, json),
        Some(Command::Ci(args)) => ci::run(args, json),
        Some(Command::Add(args)) => lifecycle::add(args, json),
        Some(Command::EditDependencies(args)) => dependency_edits::run(args, json),
        Some(Command::Remove(args)) => lifecycle::remove(args, json),
        Some(Command::Update(args)) => lifecycle::update(args, json),
        Some(Command::Outdated(args)) => lifecycle::outdated(args, json),
        Some(Command::Prune(args)) => lifecycle::prune(args, json),
        Some(Command::Why(args)) => why::run(args, json),
        Some(Command::Sbom(args)) => sbom::run(args, json),
        Some(Command::Upgrade(args)) => upgrade::run(args, json),
    }
}
