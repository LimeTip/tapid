//! CycloneDX 1.6 and SPDX 2.3 JSON renderings of a lock-derived inventory.
//!
//! Documents carry no wall-clock time. License fields stay unasserted because
//! the lockfile does not record them.

use crate::application::sbom::{Component, Inventory, contexts};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub(crate) const CYCLONEDX_SPEC: &str = "1.6";
pub(crate) const SPDX_SPEC: &str = "SPDX-2.3";
const ROOT_REF: &str = "tapid-root";
const NO_ASSERTION: &str = "NOASSERTION";

/// Stable UUID derived from the lock and format, so equal input yields equal output.
fn document_uuid(inventory: &Inventory, format: &str) -> String {
    let digest = Sha256::digest(format!(
        "tapid-sbom-v1\0{format}\0{}",
        inventory.lock_digest
    ));
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x80;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex = hex::encode(bytes);
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

/// `timestamp` is an RFC 3339 time supplied by the caller (see `SOURCE_DATE_EPOCH`).
pub(crate) fn cyclonedx(inventory: &Inventory, timestamp: Option<&str>) -> Value {
    let mut metadata = json!({
        "tools": {"components": [{
            "type": "application", "name": "tapid", "version": env!("CARGO_PKG_VERSION"),
        }]},
        "component": {
            "type": "application", "bom-ref": ROOT_REF,
            "name": inventory.root.name, "version": inventory.root.version,
        },
    });
    if let Some(timestamp) = timestamp {
        metadata["timestamp"] = json!(timestamp);
    }
    let mut dependencies = vec![json!({"ref": ROOT_REF, "dependsOn": inventory.root.depends_on})];
    dependencies.extend(
        inventory
            .components
            .iter()
            .map(|c| json!({"ref": c.reference, "dependsOn": c.depends_on})),
    );
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": CYCLONEDX_SPEC,
        "serialNumber": format!("urn:uuid:{}", document_uuid(inventory, "cyclonedx")),
        "version": 1,
        "metadata": metadata,
        "components": inventory.components.iter().map(cyclonedx_component).collect::<Vec<_>>(),
        "dependencies": dependencies,
    })
}

fn cyclonedx_component(component: &Component) -> Value {
    let mut result =
        json!({"type": "library", "bom-ref": component.reference, "version": component.version});
    match component.name.split_once('/') {
        Some((scope, name)) if scope.starts_with('@') => {
            result["group"] = json!(scope);
            result["name"] = json!(name);
        }
        _ => result["name"] = json!(component.name),
    }
    if let Some(purl) = &component.purl {
        result["purl"] = json!(purl);
    }
    if let Some(sha512) = &component.sha512 {
        result["hashes"] = json!([{"alg": "SHA-512", "content": sha512}]);
    }
    if let Some(url) = &component.download_url {
        result["externalReferences"] = json!([{"type": "distribution", "url": url}]);
    }
    let mut properties = vec![json!({"name": "tapid:source", "value": component.source_kind})];
    properties.extend(
        contexts(component)
            .into_iter()
            .map(|(name, value)| json!({"name": format!("tapid:{name}"), "value": value})),
    );
    if !component.unresolved_peers.is_empty() {
        properties.push(json!({
            "name": "tapid:unresolved-peers", "value": component.unresolved_peers.join(","),
        }));
    }
    result["properties"] = json!(properties);
    result
}

fn spdx_comment(component: &Component) -> String {
    let mut comment = format!("tapid source: {}", component.source_kind);
    if !component.unresolved_peers.is_empty() {
        comment.push_str(&format!(
            "; peer providers not determined by the lock for: {}",
            component.unresolved_peers.join(", ")
        ));
    }
    comment
}

/// `created` is an RFC 3339 UTC time; SPDX requires one.
pub(crate) fn spdx(inventory: &Inventory, created: &str) -> Value {
    let id = |reference: &str| match reference {
        ROOT_REF => "SPDXRef-RootPackage".to_owned(),
        other => format!("SPDXRef-Package-{}", other.trim_start_matches("tapid-")),
    };
    let mut packages = vec![json!({
        "name": inventory.root.name,
        "SPDXID": id(ROOT_REF),
        "versionInfo": inventory.root.version,
        "downloadLocation": NO_ASSERTION,
        "filesAnalyzed": false,
        "licenseConcluded": NO_ASSERTION,
        "licenseDeclared": NO_ASSERTION,
        "copyrightText": NO_ASSERTION,
    })];
    packages.extend(inventory.components.iter().map(|component| {
        let mut package = json!({
            "name": component.name,
            "SPDXID": id(&component.reference),
            "versionInfo": component.version,
            "downloadLocation": component.download_url.as_deref().unwrap_or(NO_ASSERTION),
            "filesAnalyzed": false,
            "licenseConcluded": NO_ASSERTION,
            "licenseDeclared": NO_ASSERTION,
            "copyrightText": NO_ASSERTION,
            "comment": spdx_comment(component),
        });
        if let Some(sha512) = &component.sha512 {
            package["checksums"] = json!([{"algorithm": "SHA512", "checksumValue": sha512}]);
        }
        if let Some(purl) = &component.purl {
            package["externalRefs"] = json!([{
                "referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": purl,
            }]);
        }
        package
    }));
    let relationship = |from: &str, kind: &str, to: &str| json!({"spdxElementId": from, "relationshipType": kind, "relatedSpdxElement": to});
    let mut relationships = vec![relationship("SPDXRef-DOCUMENT", "DESCRIBES", &id(ROOT_REF))];
    relationships.extend(
        inventory
            .root
            .depends_on
            .iter()
            .map(|to| relationship(&id(ROOT_REF), "DEPENDS_ON", &id(to))),
    );
    for component in &inventory.components {
        relationships.extend(
            component
                .depends_on
                .iter()
                .map(|to| relationship(&id(&component.reference), "DEPENDS_ON", &id(to))),
        );
    }
    let uuid = document_uuid(inventory, "spdx");
    json!({
        "spdxVersion": SPDX_SPEC,
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": format!("{}@{}", inventory.root.name, inventory.root.version),
        "documentNamespace": format!("https://tapid.dev/spdx/{uuid}"),
        "creationInfo": {
            "created": created,
            "creators": [format!("Tool: tapid-{}", env!("CARGO_PKG_VERSION"))],
        },
        "packages": packages,
        "relationships": relationships,
    })
}
