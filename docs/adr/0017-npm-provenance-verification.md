# ADR 0017: Verify npm provenance offline against a pinned Sigstore root

Status: Accepted
Date: 2026-12-27

## Context

npm registry metadata can reference an attestation document (`dist.attestations`)
holding a Sigstore bundle with SLSA provenance for a published tarball. Until now
`tapid explain` printed that reference as "unverified; not fetched". Agents that
update dependencies unattended need a checkable answer to one question: was this
exact tarball built from the source repository and workflow the package claims?

Verification must stay fail-closed and work without a Sigstore client, Node, or
a TUF fetch at run time.

## Decision

- **A focused crate.** `tapid-provenance` verifies one attestation document with
  RustCrypto primitives (`p256`, `p384`, `x509-cert`, `sha2`). It performs no
  I/O. The `sigstore` crate and `npm audit signatures` were rejected: the first
  brings a large async dependency tree, the second needs Node and the network.
- **What "verified" means.** All of the following hold, and any failure is an
  error with a stable `PROVENANCE_*` code, never a partial result:
  1. The statement is an in-toto v1 SLSA provenance statement, and exactly one
     such attestation is present.
  2. The Fulcio leaf certificate chains to a pinned authority whose validity
     window covers the log's integrated time, and each certificate was valid
     then. The leaf must be a non-CA code-signing certificate with digital
     signature usage. Only the leaf from the bundle is used; intermediates come
     from the pinned file.
  3. The DSSE signature verifies under the leaf key.
  4. A pinned Rekor key signed the entry's `signedEntryTimestamp`, and the
     entry's body names the same payload hash, envelope signature, and
     certificate. The leaf's ten-minute validity is judged at the log's
     integrated time, as Sigstore intends. Bundle versions 0.2 (certificate chain, Rekor `intoto` body) and 0.3 (single certificate, Rekor `dsse` body) are both accepted; a bundle with both or neither certificate form is rejected, and the `dsse` envelope hash is not recomputed because Rekor hashes the submitted bytes.
  5. The statement has a subject `pkg:npm/<name>@<version>` whose `sha512` equals
     the registry-declared integrity, or the local tarball digest when
     `--artifact-file` is supplied.
  6. When both state it, the predicate's workflow repository and ref equal the
     certificate's. The certificate is authoritative.
- **Pinned trust root.** The crate embeds a snapshot of the Sigstore public-good
  `trusted_root.json` (SHA-256
  `6494e21ea73fa7ee769f85f57d5a3e6a08725eae1e38c755fc3517c9e6bc0b66`, copied from
  `sigstore/root-signing` `targets/trusted_root.json`). The snapshot was not
  TUF-verified when copied, so reviewers should compare it against that
  repository. Rotation ships with a Tapid release; there is no run-time update
  and no private Sigstore instance support. Only ECDSA P-256 log keys are used.
- **Same-origin retrieval.** `tapid-registry-client` fetches the attestation URL
  only if it shares the configured registry origin, bounds the document to 1 MiB,
  and sends no credentials elsewhere.
- **Opt-in surface.** `tapid explain --provenance` fetches and verifies;
  `--attestations-file` verifies a local document; pair it with `--registry-metadata` for fully offline use, because `explain` otherwise fetches metadata first. Default output is
  unchanged. A verified result reports repository, commit, ref, workflow
  identity, OIDC issuer, and log index. A failed verification exits 1 with
  `data.provenance.status = "failed"` and its `PROVENANCE_*` code.
- **No enforcement here.** Install does not consult provenance. A policy gate may
  consume `VerifiedProvenance` later.

## Consequences

- A verified result proves that the OIDC identity in the certificate signed a
  statement naming this tarball digest, and that a pinned log signed a promise to include it. It
  does not prove the source is benign, the maintainer is trustworthy, or the
  workflow is unmodified beyond what the certificate states.
- The log's inclusion proof and checkpoint are not verified (the signed entry
  timestamp is). A compromised log key could forge timestamps; the inclusion
  proof check is deferred.
- The npm "publish" attestation, signed by the registry's own key, is not
  verified. Packages with only that attestation report no provenance.
- A stale embedded root fails closed for certificates issued after rotation.
