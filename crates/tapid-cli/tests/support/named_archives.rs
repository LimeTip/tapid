//! Gives identity-only fixture archives the identity of the record that serves them.
use base64::{Engine as _, engine::general_purpose::STANDARD};
use sha2::{Digest as _, Sha512};
use std::{io::Read as _, path::Path};

/// Rewrites a registry fixture in place so shared placeholder archives name their package.
///
/// Many cases describe several packages with one placeholder archive, while installs
/// refuse an archive that declares another package. Only archives that hold nothing but
/// a name and version are replaced; every other record keeps its exact bytes, and a
/// record whose integrity already disagreed with its archive keeps disagreeing.
pub(crate) fn name_fixture_archives(fixture: &Path) {
    let Some(mut registry) = std::fs::read(fixture)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
    else {
        return;
    };
    let mut changed = false;
    for record in registry["packages"].as_array_mut().into_iter().flatten() {
        let (Some(name), Some(version), Some(archive)) = (
            record["name"].as_str(),
            record["version"].as_str(),
            record["artifact"]
                .as_str()
                .and_then(|artifact| artifact.strip_prefix("base64:"))
                .and_then(|encoded| STANDARD.decode(encoded).ok()),
        ) else {
            continue;
        };
        let expected = serde_json::json!({"name": name, "version": version});
        if identity_only(&archive).is_none_or(|declared| declared == expected) {
            continue;
        }
        let named = archive_of(&expected);
        let previous = format!("sha512-{}", STANDARD.encode(Sha512::digest(&archive)));
        let next = format!("sha512-{}", STANDARD.encode(Sha512::digest(&named)));
        let declared = record["integrity"].as_str().map(str::to_owned);
        if declared.as_deref() == Some(&previous) {
            record["integrity"] = next.into();
        } else if declared.as_deref() == Some(previous.trim_end_matches('=')) {
            record["integrity"] = next.trim_end_matches('=').into();
        }
        record["artifact"] = format!("base64:{}", STANDARD.encode(named)).into();
        changed = true;
    }
    if changed {
        std::fs::write(fixture, registry.to_string()).unwrap();
    }
}

/// Serves a record from an identity-only archive that names it.
#[allow(dead_code)]
pub(crate) fn set_named_archive(record: &mut serde_json::Value) {
    let named =
        archive_of(&serde_json::json!({"name": record["name"], "version": record["version"]}));
    record["integrity"] = format!("sha512-{}", STANDARD.encode(Sha512::digest(&named))).into();
    record["artifact"] = format!("base64:{}", STANDARD.encode(named)).into();
}

fn identity_only(archive: &[u8]) -> Option<serde_json::Value> {
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(archive));
    let mut manifest = None;
    for entry in archive.entries().ok()? {
        let mut entry = entry.ok()?;
        if manifest.is_some() || entry.path().ok()? != Path::new("package/package.json") {
            return None;
        }
        let mut text = String::new();
        entry.read_to_string(&mut text).ok()?;
        manifest = serde_json::from_str::<serde_json::Value>(&text).ok();
    }
    manifest.filter(|manifest| {
        manifest
            .as_object()
            .is_some_and(|fields| fields.keys().all(|key| key == "name" || key == "version"))
    })
}

fn archive_of(manifest: &serde_json::Value) -> Vec<u8> {
    let bytes = manifest.to_string().into_bytes();
    let mut header = tar::Header::new_gnu();
    header.set_size(bytes.len() as u64);
    header.set_mode(0o644);
    let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
        Vec::new(),
        flate2::Compression::default(),
    ));
    builder
        .append_data(&mut header, "package/package.json", bytes.as_slice())
        .unwrap();
    builder.into_inner().unwrap().finish().unwrap()
}
