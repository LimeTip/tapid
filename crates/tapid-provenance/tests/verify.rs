use tapid_provenance::{ExpectedPackage, ProvenanceError, TrustRoot, verify_npm_provenance};

const DOCUMENT: &[u8] = include_bytes!("fixtures/sigstore-2.0.0-attestations.json");
// sha512 of sigstore-2.0.0.tgz as published (registry dist.integrity).
const SHA512: &str = "46d4e2f74c4877316640000a6fdf8a8b59f1e0847667973e9859f774dd31b8f1e0937813b777fb66a2ac67d50540fe34640966eee9fc2ccca387082b4c85cd3c";

fn digest(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn verify(
    doc: &[u8],
    name: &str,
    version: &str,
    sha: &str,
) -> Result<tapid_provenance::VerifiedProvenance, ProvenanceError> {
    let sha = digest(sha);
    verify_npm_provenance(
        doc,
        &ExpectedPackage {
            name,
            version,
            sha512: &sha,
        },
        &TrustRoot::sigstore_public_good(),
    )
}

#[test]
fn real_npm_bundle_verifies_with_signer_identity() {
    let verified = verify(DOCUMENT, "sigstore", "2.0.0", SHA512).unwrap();
    assert_eq!(
        verified.signer.source_repository,
        "https://github.com/sigstore/sigstore-js"
    );
    assert_eq!(
        verified.signer.oidc_issuer,
        "https://token.actions.githubusercontent.com"
    );
    assert_eq!(
        verified.signer.source_commit.as_deref(),
        Some("f0b49a04e5a62250e0f60fb128004a73110fe311")
    );
    assert_eq!(
        verified.signer.source_ref.as_deref(),
        Some("refs/heads/main")
    );
    assert_eq!(verified.log.log_index, 31821305);
}

fn edit(change: impl FnOnce(&mut serde_json::Value)) -> Vec<u8> {
    let mut doc: serde_json::Value = serde_json::from_slice(DOCUMENT).unwrap();
    change(&mut doc);
    serde_json::to_vec(&doc).unwrap()
}

/// The SLSA attestation is the second entry in the real document.
fn provenance(doc: &mut serde_json::Value) -> &mut serde_json::Value {
    &mut doc["attestations"][1]["bundle"]
}

fn expect_error(doc: &[u8], code: &str) {
    match verify(doc, "sigstore", "2.0.0", SHA512) {
        Err(error) => assert_eq!(error.code(), code, "{error}"),
        Ok(_) => panic!("expected {code}, verified"),
    }
}

#[test]
fn another_version_or_name_is_not_the_subject() {
    assert_eq!(
        verify(DOCUMENT, "sigstore", "2.0.1", SHA512)
            .unwrap_err()
            .code(),
        "PROVENANCE_SUBJECT_MISMATCH"
    );
    assert_eq!(
        verify(DOCUMENT, "@scope/sigstore", "2.0.0", SHA512)
            .unwrap_err()
            .code(),
        "PROVENANCE_SUBJECT_MISMATCH"
    );
}

#[test]
fn different_tarball_bytes_do_not_verify() {
    let other = SHA512.replace('4', "5");
    assert_eq!(
        verify(DOCUMENT, "sigstore", "2.0.0", &other)
            .unwrap_err()
            .code(),
        "PROVENANCE_DIGEST_MISMATCH"
    );
}

#[test]
fn tampered_payload_fails_the_signature() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let doc = edit(|doc| {
        let payload = &mut provenance(doc)["dsseEnvelope"]["payload"];
        let text = String::from_utf8(STANDARD.decode(payload.as_str().unwrap()).unwrap()).unwrap();
        let forged = text.replace("sigstore/sigstore-js", "attacker/sigstore-js");
        assert_ne!(text, forged);
        *payload = STANDARD.encode(forged).into();
    });
    expect_error(&doc, "PROVENANCE_BAD_SIGNATURE");
}

#[test]
fn corrupted_signature_fails() {
    let doc = edit(|doc| {
        let sig = &mut provenance(doc)["dsseEnvelope"]["signatures"][0]["sig"];
        let mut text = sig.as_str().unwrap().to_owned();
        text.replace_range(10..11, if &text[10..11] == "A" { "B" } else { "A" });
        *sig = text.into();
    });
    let error = verify(&doc, "sigstore", "2.0.0", SHA512).unwrap_err();
    assert!(
        matches!(
            error.code(),
            "PROVENANCE_BAD_SIGNATURE" | "PROVENANCE_MALFORMED"
        ),
        "{error}"
    );
}

#[test]
fn missing_or_duplicated_provenance_is_rejected() {
    let only_publish = edit(|doc| {
        doc["attestations"].as_array_mut().unwrap().remove(1);
    });
    expect_error(&only_publish, "PROVENANCE_MISSING");
    let twice = edit(|doc| {
        let copy = doc["attestations"][1].clone();
        doc["attestations"].as_array_mut().unwrap().push(copy);
    });
    expect_error(&twice, "PROVENANCE_MALFORMED");
    expect_error(b"{}", "PROVENANCE_MALFORMED");
}

#[test]
fn stripped_log_evidence_is_rejected() {
    let no_entries =
        edit(|doc| provenance(doc)["verificationMaterial"]["tlogEntries"] = serde_json::json!([]));
    expect_error(&no_entries, "PROVENANCE_LOG_EVIDENCE_MISSING");
    let no_promise = edit(|doc| {
        provenance(doc)["verificationMaterial"]["tlogEntries"][0]
            .as_object_mut()
            .unwrap()
            .remove("inclusionPromise");
    });
    expect_error(&no_promise, "PROVENANCE_LOG_EVIDENCE_MISSING");
}

#[test]
fn tampered_log_fields_break_the_signed_entry_timestamp() {
    let index = edit(|doc| {
        provenance(doc)["verificationMaterial"]["tlogEntries"][0]["logIndex"] = "1".into()
    });
    expect_error(&index, "PROVENANCE_LOG_SIGNATURE_INVALID");
    let body = edit(|doc| {
        let body =
            &mut provenance(doc)["verificationMaterial"]["tlogEntries"][0]["canonicalizedBody"];
        let mut text = body.as_str().unwrap().to_owned();
        text.replace_range(20..21, if &text[20..21] == "A" { "B" } else { "A" });
        *body = text.into();
    });
    let error = verify(&body, "sigstore", "2.0.0", SHA512).unwrap_err();
    assert!(
        matches!(
            error.code(),
            "PROVENANCE_LOG_SIGNATURE_INVALID" | "PROVENANCE_MALFORMED"
        ),
        "{error}"
    );
}

#[test]
fn certificate_must_have_been_valid_when_the_log_integrated_the_entry() {
    // Fulcio leaves live ten minutes; moving the claimed time past that must fail
    // before the log signature is even considered.
    let late = edit(|doc| {
        provenance(doc)["verificationMaterial"]["tlogEntries"][0]["integratedTime"] =
            "1692375735".into();
    });
    expect_error(&late, "PROVENANCE_CERTIFICATE_EXPIRED_AT_LOG_TIME");
}

#[test]
fn log_entry_for_another_envelope_is_rejected() {
    // The publish attestation's log entry carries a genuine signed timestamp but
    // describes a different envelope.
    let swapped = edit(|doc| {
        let foreign =
            doc["attestations"][0]["bundle"]["verificationMaterial"]["tlogEntries"][0].clone();
        provenance(doc)["verificationMaterial"]["tlogEntries"][0] = foreign;
    });
    // Its integrated time lies inside the leaf's window, so the failure must be the binding.
    expect_error(&swapped, "PROVENANCE_LOG_ENTRY_MISMATCH");
}

#[test]
fn chain_must_reach_a_pinned_authority() {
    let trust = TrustRoot::sigstore_public_good().without_authorities();
    let sha = digest(SHA512);
    let error = verify_npm_provenance(
        DOCUMENT,
        &ExpectedPackage {
            name: "sigstore",
            version: "2.0.0",
            sha512: &sha,
        },
        &trust,
    )
    .unwrap_err();
    assert_eq!(error.code(), "PROVENANCE_UNTRUSTED_CHAIN");
}

#[test]
fn oversized_documents_are_refused() {
    let big = vec![b' '; tapid_provenance::MAX_DOCUMENT_BYTES + 1];
    expect_error(&big, "PROVENANCE_MALFORMED");
}

// Bundle version 0.3 with a single `certificate` and a Rekor `dsse` body, as npm publishes today.
const DOCUMENT_V03: &[u8] = include_bytes!("fixtures/sigstore-4.0.0-attestations.json");
const SHA512_V03: &str = "1b0fc5807b6b2ccf563fc3f994b7121a1f4e41cad3aee58210b0224b8f2293541b2f4707f9d7e3a268914d413dcf3cfe0f537aace2e4c1752f5665d902c344d1";

fn edit_v03(change: impl FnOnce(&mut serde_json::Value)) -> Vec<u8> {
    let mut doc: serde_json::Value = serde_json::from_slice(DOCUMENT_V03).unwrap();
    change(&mut doc);
    serde_json::to_vec(&doc).unwrap()
}

fn expect_v03_error(doc: &[u8], code: &str) {
    match verify(doc, "sigstore", "4.0.0", SHA512_V03) {
        Err(error) => assert_eq!(error.code(), code, "{error}"),
        Ok(_) => panic!("expected {code}, verified"),
    }
}

#[test]
fn real_v03_bundle_with_dsse_log_body_verifies() {
    let verified = verify(DOCUMENT_V03, "sigstore", "4.0.0", SHA512_V03).unwrap();
    assert_eq!(
        verified.signer.source_repository,
        "https://github.com/sigstore/sigstore-js"
    );
}

#[test]
fn v03_bundle_rejects_a_different_artifact_digest() {
    let other = "00".repeat(64);
    match verify(DOCUMENT_V03, "sigstore", "4.0.0", &other) {
        Err(error) => assert_eq!(error.code(), "PROVENANCE_DIGEST_MISMATCH", "{error}"),
        Ok(_) => panic!("verified a different digest"),
    }
}

#[test]
fn v03_bundle_with_both_certificate_forms_or_none_is_rejected() {
    let none = edit_v03(|doc| {
        provenance_of(doc)["verificationMaterial"]
            .as_object_mut()
            .unwrap()
            .remove("certificate");
    });
    expect_v03_error(&none, "PROVENANCE_UNTRUSTED_CHAIN");
    let both = edit_v03(|doc| {
        let material = &mut provenance_of(doc)["verificationMaterial"];
        let certificate = material["certificate"].clone();
        material["x509CertificateChain"] = serde_json::json!({ "certificates": [certificate] });
    });
    expect_v03_error(&both, "PROVENANCE_UNTRUSTED_CHAIN");
}

#[test]
fn v03_dsse_log_body_for_another_signature_is_rejected() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let doc = edit_v03(|doc| {
        let entry = &mut provenance_of(doc)["verificationMaterial"]["tlogEntries"][0];
        let body = STANDARD
            .decode(entry["canonicalizedBody"].as_str().unwrap())
            .unwrap();
        let mut body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        body["spec"]["payloadHash"]["value"] = "0".repeat(64).into();
        entry["canonicalizedBody"] = STANDARD.encode(serde_json::to_vec(&body).unwrap()).into();
    });
    // The altered body no longer matches the signed entry timestamp.
    expect_v03_error(&doc, "PROVENANCE_LOG_SIGNATURE_INVALID");
}

fn provenance_of(doc: &mut serde_json::Value) -> &mut serde_json::Value {
    let attestations = doc["attestations"].as_array_mut().unwrap();
    attestations
        .iter_mut()
        .find(|a| a["predicateType"] == "https://slsa.dev/provenance/v1")
        .map(|a| &mut a["bundle"])
        .unwrap()
}

#[test]
fn signer_identity_carries_the_permanent_repository_and_owner_ids() {
    let signer = verify(DOCUMENT, "sigstore", "2.0.0", SHA512)
        .unwrap()
        .signer;
    assert_eq!(signer.source_repository_id.as_deref(), Some("495574555"));
    assert_eq!(signer.source_owner_id.as_deref(), Some("71096353"));
    assert_eq!(signer.same_source(&signer), Some(true));
}
