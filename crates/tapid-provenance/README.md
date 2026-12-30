# tapid-provenance

Offline verification of npm package provenance. `verify_npm_provenance` takes the
registry's attestation document, the exact package name, version and tarball
SHA-512, and a `TrustRoot`, and returns the signer's source repository, commit,
ref, OIDC issuer and transparency-log index, or a typed `ProvenanceError` with a
stable `PROVENANCE_*` code. There is no partial success.

It checks the SLSA provenance statement's DSSE signature, the Fulcio leaf
certificate chain against pinned authorities at the log's integrated time, the
Rekor signed entry timestamp and its binding to the envelope, the subject name and
digest, and agreement between the predicate and the certificate. It performs no
I/O; `tapid-registry-client` fetches the document and `tapid explain --provenance`
renders the result.

`TrustRoot::sigstore_public_good()` is an embedded snapshot of the Sigstore
`trusted_root.json`; see [ADR 0017](../../docs/adr/0017-npm-provenance-verification.md)
for what is and is not verified. Verified provenance identifies who built the
tarball. It does not show that the package is safe.

```text
node --experimental-strip-types scripts/dev.ts test -p tapid-provenance --locked
```
