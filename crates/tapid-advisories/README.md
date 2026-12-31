# tapid-advisories

Offline matching of public [OSV](https://ossf.github.io/osv-schema/) advisory
snapshots against exact package versions, for `tapid audit`, and live queries for installs.

`OsvSnapshot::from_dir` loads every `*.json` record in a directory, such as the
extracted OSV npm archive. A malformed, oversized or non-regular record fails the
whole load. The snapshot identity is a SHA-256 digest over record names and bytes,
plus the newest record `modified` time, which callers report as the data's age.

`check(name, version)` returns active and withdrawn reports that list the exact
version, using OSV `SEMVER` ranges and explicit `versions` lists. `MAL-` records
and GitHub-reviewed records with a `MAL-` alias or CWE-506 are reported malware. Severity comes from `database_specific.severity` when it is
`low`, `moderate`, `high` or `critical`; otherwise it is unknown. Unsupported
ranges and non-SemVer versions are returned as limitations, never as clean.

`shared_fix(name, version)` returns the lowest listed fix that no active report in the
snapshot covers. A live snapshot holds only the reports of the queried version, so
callers present it as a suggestion.

`query_npm` builds the same snapshot from the live OSV API for exact npm
name/version pairs, through an injected transport; `https_transport` is the
production adapter (no credentials, no redirects, one collection deadline). Any
failure, paginated result or malformed record fails the whole query.

`reviewed_fixes(name, version)` returns the lowest fix that each active, GitHub-reviewed
`GHSA-` record lists for the version, with its severity and review time. Malware reports are left out.
`query_npm_fixes` asks the live API which of those apply to an older version but not to a
newer one, for many packages in one batch. It returns nothing for a newer version that has
a report the older one lacks. The caller decides whether a fix may be used early.

`query_npm_malware` returns only `MAL-` record ids, read from the batch response without
fetching records. It keeps the answers it got when a later request fails, because a
report must still block. GitHub-only malware records are not recognised here.

OSV data is unsigned. Only apply it to packages locked from
`https://registry.npmjs.org`; the crate does not see origins. Only the `query_` functions use the
network, and nothing writes files. [ADR 0014](../../docs/adr/0014-osv-public-advisory-source.md)
records the decision for audit, and
[ADR 0021](../../docs/adr/0021-known-malware-check.md) and
[ADR 0024](../../docs/adr/0024-security-fixes-skip-the-cooldown.md) for installs.

```text
node --experimental-strip-types scripts/dev.ts test -p tapid-advisories --locked
```
