//! Advisory startup check; compare declarations, not requiredness or any user's actual values.
use super::{KratosBackend, kratos};
use crate::config::OAuthConfig;
use serde_json::Value;

impl KratosBackend {
    pub(crate) async fn warn_on_profile_schema_mismatch(&self, cfg: &OAuthConfig) {
        // Use the configured internal public endpoint, not URLs advertised in identities or schema refs.
        let schemas = match tokio::time::timeout(
            std::time::Duration::from_secs(5),
            kratos::schema_documents(&self.clients.kratos_public),
        )
        .await
        {
            Ok(Ok(schemas)) if !schemas.is_empty() => schemas,
            _ => {
                tracing::warn!(
                    "OIDC profile mapping check incomplete: could not read all Kratos schema pages, no schemas returned, or deadline exceeded"
                );
                return;
            }
        };
        for schema in schemas {
            for (claim, path) in cfg.profile_claim_paths() {
                match declaration(&schema.schema, path) {
                    Declaration::Found => {}
                    Declaration::Missing => {
                        tracing::warn!(schema_id = %schema.id, claim, path, "OIDC mapping: trait path not declared in this Kratos identity schema")
                    }
                    Declaration::Unknown => {
                        tracing::warn!(schema_id = %schema.id, claim, path, "OIDC mapping: cannot verify path in this Kratos identity schema")
                    }
                }
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Declaration {
    Found,
    Missing,
    Unknown,
}

fn declaration(root: &Value, path: &str) -> Declaration {
    let mut node = root;
    for key in path.split('.') {
        // Bound chains of local JSON Pointer refs, including cyclic or unresolved schemas.
        let mut refs = 0;
        if !std::ptr::eq(node, root) && node.get("$id").is_some() {
            return Declaration::Unknown;
        }
        while let Some(reference) = node.get("$ref") {
            refs += 1;
            let Some(pointer) = reference
                .as_str()
                .and_then(|s| s.strip_prefix('#'))
                .filter(|p| p.starts_with('/') && !p.contains('%'))
            else {
                return Declaration::Unknown;
            };
            if refs > 32 {
                return Declaration::Unknown;
            }
            // A pointer may jump into a nested resource without visiting its ancestors
            // in the trait walk. Never resolve subsequent fragments against the outer root.
            let mut prefix = pointer;
            while let Some((parent, _)) = prefix.rsplit_once('/') {
                if root.pointer(prefix).is_some_and(|n| n.get("$id").is_some()) {
                    return Declaration::Unknown;
                }
                prefix = parent;
            }
            let Some(target) = root.pointer(pointer) else {
                return Declaration::Unknown;
            };
            node = target;
        }
        if let Some(child) = node.get("properties").and_then(|p| p.get(key)) {
            node = child;
        } else if !node.is_object()
            || [
                "oneOf",
                "anyOf",
                "allOf",
                "if",
                "patternProperties",
                "$dynamicRef",
                "$recursiveRef",
                "dependencies",
                "dependentSchemas",
            ]
            .iter()
            .any(|k| node.get(k).is_some())
            || node
                .get("additionalProperties")
                .is_some_and(Value::is_object)
        {
            return Declaration::Unknown;
        } else {
            return Declaration::Missing;
        }
    }
    Declaration::Found
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn checks_nested_optional_declarations_and_distinct_schema_versions() {
        let schema = json!({"properties":{"traits":{"$ref":"#/definitions/traits"}},"definitions":{"traits":{"properties":{"name":{"properties":{"first":{"type":"string"}}}}}}});
        assert_eq!(
            declaration(&schema, "traits.name.first"),
            Declaration::Found
        );
        assert_eq!(
            declaration(&schema, "traits.name.last"),
            Declaration::Missing
        );
        assert_eq!(
            declaration(
                &json!({"properties":{"traits":{"properties":{"name":{"type":"string"}}}}}),
                "traits.name.first"
            ),
            Declaration::Missing
        );
    }

    #[test]
    fn nested_schema_id_never_resolves_a_fragment_against_the_outer_document() {
        let schema = json!({"$id":"https://example.org/outer", "definitions":{"shape":{"properties":{"outer_only":{}}}}, "properties":{"traits":{"$id":"inner", "definitions":{"shape":{"properties":{"inner_only":{}}}}, "properties":{"name":{"$ref":"#/definitions/shape"}}}}});
        assert_ne!(
            declaration(&schema, "traits.name.outer_only"),
            Declaration::Found
        );
        assert_ne!(
            declaration(&schema, "traits.name.inner_only"),
            Declaration::Missing
        );
    }

    #[test]
    fn does_not_treat_unresolved_or_composed_paths_as_missing() {
        for traits in [
            json!({"$ref":"https://example.com/schema"}),
            json!({"$ref":"#/properties/traits"}),
            json!({"anyOf":[{},{}]}),
            json!({"patternProperties":{".*":{}}}),
        ] {
            assert_eq!(
                declaration(&json!({"properties":{"traits":traits}}), "traits.username"),
                Declaration::Unknown
            );
        }
    }
}
