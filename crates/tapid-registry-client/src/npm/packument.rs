//! Reads the parts of an npm package document that installs use.
//!
//! A full document is mostly readmes, scripts and maintainer lists for every version ever
//! published, and can be tens of megabytes. Keeping only the used fields bounds what
//! concurrent requests hold in memory. Skipped values are still checked for JSON syntax.
use crate::MetadataError;
use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use std::fmt;

/// What to keep of one JSON value.
enum Keep {
    Everything,
    /// Every member of an object, each reduced to the same parts.
    Each(&'static Keep),
    /// The named members of an object. Others become null when `mark_dropped` is set,
    /// for callers that look at which members exist.
    Members {
        named: &'static [(&'static str, Keep)],
        mark_dropped: bool,
    },
}

const DIST: Keep = Keep::Members {
    named: &[
        ("tarball", Keep::Everything),
        ("integrity", Keep::Everything),
        ("attestations", Keep::Everything),
    ],
    mark_dropped: false,
};

const VERSION: Keep = Keep::Members {
    named: &[
        ("name", Keep::Everything),
        ("version", Keep::Everything),
        ("dist", DIST),
        ("dependencies", Keep::Everything),
        ("optionalDependencies", Keep::Everything),
        ("bundleDependencies", Keep::Everything),
        ("bundledDependencies", Keep::Everything),
        ("peerDependencies", Keep::Everything),
        ("peerDependenciesMeta", Keep::Everything),
        ("os", Keep::Everything),
        ("cpu", Keep::Everything),
        ("libc", Keep::Everything),
    ],
    mark_dropped: false,
};

// A document of an unpublished package is recognised by the members it has.
const PACKUMENT: Keep = Keep::Members {
    named: &[
        ("name", Keep::Everything),
        ("modified", Keep::Everything),
        ("_id", Keep::Everything),
        ("_rev", Keep::Everything),
        ("time", Keep::Everything),
        ("dist-tags", Keep::Everything),
        ("versions", Keep::Each(&VERSION)),
    ],
    mark_dropped: true,
};

/// Parses a package document, returning `InvalidJson` for malformed JSON or a
/// non-object root.
pub(super) fn parse(body: &[u8]) -> Result<Map<String, Value>, MetadataError> {
    let invalid = |error: serde_json::Error| MetadataError::InvalidJson(error.to_string());
    let mut input = serde_json::Deserializer::from_slice(body);
    let value = PACKUMENT.deserialize(&mut input).map_err(invalid)?;
    input.end().map_err(invalid)?;
    match value {
        Value::Object(object) => Ok(object),
        _ => Err(MetadataError::InvalidJson(
            "metadata must be an object".into(),
        )),
    }
}

impl<'de> DeserializeSeed<'de> for &Keep {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, input: D) -> Result<Value, D::Error> {
        match self {
            Keep::Everything => serde::Deserialize::deserialize(input),
            Keep::Each(_) | Keep::Members { .. } => input.deserialize_any(self),
        }
    }
}

/// Values of an unexpected type keep that type, so validation still rejects them.
impl<'de> Visitor<'de> for &Keep {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any JSON value")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_f64<E>(self, value: f64) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_str<E>(self, value: &str) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Value, A::Error> {
        while items.next_element::<IgnoredAny>()?.is_some() {}
        Ok(Value::Array(Vec::new()))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut members: A) -> Result<Value, A::Error> {
        let mut kept = Map::new();
        while let Some(name) = members.next_key::<String>()? {
            let keep = match self {
                Keep::Everything => Some(&Keep::Everything),
                Keep::Each(each) => Some(*each),
                Keep::Members { named, .. } => named
                    .iter()
                    .find(|(known, _)| *known == name)
                    .map(|(_, keep)| keep),
            };
            match keep {
                Some(keep) => {
                    let value = members.next_value_seed(keep)?;
                    kept.insert(name, value);
                }
                None => {
                    members.next_value::<IgnoredAny>()?;
                    if let Keep::Members {
                        mark_dropped: true, ..
                    } = self
                    {
                        kept.insert(name, Value::Null);
                    }
                }
            }
        }
        Ok(Value::Object(kept))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_the_fields_an_install_uses_are_kept() {
        let document = json!({
            "name": "app",
            "readme": "long",
            "time": {"1.0.0": "2020-01-01T00:00:00Z"},
            "dist-tags": {"latest": "1.0.0"},
            "versions": {"1.0.0": {
                "name": "app", "version": "1.0.0",
                "scripts": {"test": "x"}, "readme": "long",
                "dependencies": {"a": "^1"}, "os": ["linux"],
                "dist": {
                    "tarball": "t", "integrity": "i", "fileCount": 3,
                    "attestations": {"url": "u"}, "signatures": [{"sig": "s"}]
                }
            }}
        });
        let kept = parse(document.to_string().as_bytes()).unwrap();
        assert_eq!(
            Value::Object(kept),
            json!({
                "name": "app",
                "readme": null,
                "time": {"1.0.0": "2020-01-01T00:00:00Z"},
                "dist-tags": {"latest": "1.0.0"},
                "versions": {"1.0.0": {
                    "name": "app", "version": "1.0.0",
                    "dependencies": {"a": "^1"}, "os": ["linux"],
                    "dist": {"tarball": "t", "integrity": "i", "attestations": {"url": "u"}}
                }}
            })
        );
    }

    #[test]
    fn unexpected_types_and_broken_json_are_still_visible() {
        for (versions, kept) in [
            (json!([1, 2]), json!([])),
            (json!("text"), json!("text")),
            (json!({"1.0.0": 7}), json!({"1.0.0": 7})),
            (
                json!({"1.0.0": {"dist": null}}),
                json!({"1.0.0": {"dist": null}}),
            ),
        ] {
            let body = json!({ "versions": versions }).to_string();
            assert_eq!(parse(body.as_bytes()).unwrap()["versions"], kept);
        }
        for body in ["[]", "{", r#"{"readme": }"#, r#"{"name":"app"} trailing"#] {
            assert!(
                matches!(parse(body.as_bytes()), Err(MetadataError::InvalidJson(_))),
                "{body}"
            );
        }
    }
}
