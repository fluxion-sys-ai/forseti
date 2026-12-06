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
                    "OIDC profile mapping check skipped: Kratos /schemas unavailable, empty, or unreadable"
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
        while let Some(reference) = node.get("$ref") {
            refs += 1;
            let Some(target) = reference
                .as_str()
                .and_then(|s| s.strip_prefix('#'))
                .filter(|p| p.starts_with('/') && !p.contains('%'))
                .and_then(|p| root.pointer(p))
            else {
                return Declaration::Unknown;
            };
            if refs > 32 {
                return Declaration::Unknown;
            }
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
