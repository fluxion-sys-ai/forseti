//! Session assurance policy evaluation and enrolled strong-factor checks.

use crate::config::SessionAssurancePolicy;

use super::{Credential, Identity, Session};

/// True when a credential method carries real enrolment data, not just the
/// identifier reservation Kratos seeds for an OIDC-created identity (whose
/// password/webauthn/code entries exist with empty `config`).
pub(crate) fn credential_enrolled(method: &str, cred: &Credential) -> bool {
    let config = cred.config.as_ref();
    let non_empty_str = |key: &str| {
        config
            .and_then(|c| c.get(key))
            .and_then(|v| v.as_str())
            .map(|s| !s.is_empty())
            .unwrap_or(false)
    };
    let non_empty_arr = |key: &str| {
        config
            .and_then(|c| c.get(key))
            .and_then(|v| v.as_array())
            .map(|a| !a.is_empty())
            .unwrap_or(false)
    };
    match method {
        // An imported password has no hash until Kratos's migration hook accepts it at a sign-in.
        "password" => {
            non_empty_str("hashed_password")
                || config.is_some_and(|c| c["use_password_migration_hook"] == true)
        }
        "webauthn" | "passkey" => non_empty_arr("credentials"),
        "lookup_secret" => config
            .and_then(|c| c.get("recovery_codes"))
            .and_then(|v| v.as_array())
            .is_some_and(|codes| {
                codes.iter().any(|entry| {
                    entry.get("used_at").is_none_or(|v| {
                        v.is_null() || v.as_str().is_some_and(|s| s.trim().is_empty())
                    })
                })
            }),
        "totp" => non_empty_str("totp_url"),
        _ => false,
    }
}

/// True when a Kratos `webauthn` credential holds at least one non-passwordless
/// security key (an AAL2 second factor, as opposed to legacy passwordless AAL1 keys).
pub(crate) fn has_webauthn_security_key(cred: &Credential) -> bool {
    cred.config
        .as_ref()
        .and_then(|c| c.get("credentials"))
        .and_then(|v| v.as_array())
        .is_some_and(|arr| {
            arr.iter()
                .any(|entry| entry.get("is_passwordless").and_then(|v| v.as_bool()) != Some(true))
        })
}

/// True when a Kratos `webauthn` credential has at least one registered key
/// and EVERY key is a legacy passwordless (`is_passwordless: true`) key.
pub(crate) fn has_only_passwordless_webauthn(cred: &Credential) -> bool {
    credential_enrolled("webauthn", cred) && !has_webauthn_security_key(cred)
}

/// True when a Kratos `lookup_secret` credential holds a non-empty
/// `recovery_codes` array and EVERY code has already been spent (`used_at` set).
pub(crate) fn has_only_spent_lookup_secret(cred: &Credential) -> bool {
    cred.config
        .as_ref()
        .and_then(|c| c.get("recovery_codes"))
        .and_then(|v| v.as_array())
        .is_some_and(|codes| !codes.is_empty())
        && !credential_enrolled("lookup_secret", cred)
}

impl Identity {
    /// True when this identity already has any strong factor enrolled: TOTP,
    /// WebAuthn security key, recovery lookup codes, or a Passkey.
    ///
    /// Used to gate the AAL1 `/settings/2fa` first-factor enrolment escape hatch
    /// so a password-only AAL1 session cannot open a settings flow on an account
    /// that already has a Passkey or AAL2 factor configured.
    pub(crate) fn has_enrolled_strong_factor(&self) -> bool {
        if let Some(enrolled) = self.has_enrolled_strong_factor {
            return enrolled;
        }
        if self.has_second_factor == Some(true) {
            return true;
        }
        let Some(creds) = self.credentials.as_ref() else {
            return false;
        };
        const STRONG_METHODS: [&str; 4] = ["totp", "webauthn", "lookup_secret", "passkey"];
        STRONG_METHODS.iter().any(|&kind| {
            creds.get(kind).is_some_and(|cred| {
                if kind == "webauthn" {
                    has_webauthn_security_key(cred)
                } else {
                    credential_enrolled(kind, cred)
                }
            })
        })
    }
}

impl Session {
    /// The most recent actual authentication method recorded on this session,
    /// ignoring non-credential step markers (`identifier_first`, `profile`).
    ///
    /// When every candidate entry carries a parseable RFC 3339 `completed_at`,
    /// orders by `(completed_at, slice_index)`; if any entry lacks a parseable
    /// timestamp, falls back to slice append order (the last valid entry) so a
    /// later untimestamped entry can never lose to an earlier timestamped one.
    pub(crate) fn latest_auth_method(&self) -> Option<&str> {
        let methods = self.authentication_methods.as_deref()?;
        let entries: Vec<(Option<chrono::DateTime<chrono::Utc>>, usize, &str)> = methods
            .iter()
            .enumerate()
            .filter_map(|(idx, m)| {
                let method = m.method.as_deref()?.trim();
                if method.is_empty() || matches!(method, "identifier_first" | "profile") {
                    return None;
                }
                let ts = m
                    .completed_at
                    .as_deref()
                    .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                    .map(|d| d.with_timezone(&chrono::Utc));
                Some((ts, idx, method))
            })
            .collect();
        if entries.iter().all(|(ts, _, _)| ts.is_some()) {
            entries
                .into_iter()
                .max_by_key(|&(ts, idx, _)| (ts, idx))
                .map(|(_, _, method)| method)
        } else {
            entries.last().map(|&(_, _, method)| method)
        }
    }

    /// True when the session's latest authentication method is an account
    /// recovery flow (`code_recovery` or `link_recovery`).
    pub(crate) fn is_recovery_session(&self) -> bool {
        matches!(
            self.latest_auth_method(),
            Some("code_recovery" | "link_recovery")
        )
    }

    /// Whether `[auth].session_assurance_policy` requires this session to
    /// complete an AAL2 second-factor step-up before accessing normal portal
    /// routes or completing OAuth login/consent.
    ///
    /// Deliberately separate from [`Session::satisfies_aal2`]: a Passkey AAL1
    /// session returns `false` here (allowed directly on normal login/OAuth),
    /// while [`Session::satisfies_aal2`] remains `false` so `/admin/*` and
    /// OAuth clients explicitly requesting `acr_values=aal2` still enforce
    /// genuine AAL2.
    pub(crate) fn requires_second_factor_step_up(&self, policy: SessionAssurancePolicy) -> bool {
        match policy {
            SessionAssurancePolicy::Default => false,
            SessionAssurancePolicy::PasswordRequiresSecondFactor => {
                if self.satisfies_aal2() {
                    return false;
                }
                match self.latest_auth_method() {
                    // Fail closed when an AAL1 session carries no identifiable method.
                    Some("password") | None => true,
                    Some(_) => false,
                }
            }
            SessionAssurancePolicy::PasskeyOrAal2 => {
                if self.satisfies_aal2() {
                    return false;
                }
                self.latest_auth_method() != Some("passkey")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::backend::identity::{Aal, AuthMethod, Credential};
    use crate::config::SessionAssurancePolicy::{
        Default as DefaultPolicy, PasskeyOrAal2, PasswordRequiresSecondFactor,
    };

    fn auth_method(method: &str, aal: Aal, completed_at: Option<&str>) -> AuthMethod {
        AuthMethod {
            method: Some(method.into()),
            aal: Some(aal),
            completed_at: completed_at.map(str::to_string),
            ..AuthMethod::default()
        }
    }

    fn session_with(aal: Aal, methods: Option<Vec<AuthMethod>>, has_passkey_cred: bool) -> Session {
        let mut credentials = HashMap::new();
        credentials.insert("password".into(), Credential::default());
        if has_passkey_cred {
            credentials.insert(
                "passkey".into(),
                Credential {
                    config: Some(serde_json::json!({ "credentials": [{ "id": "pk-1" }] })),
                    ..Credential::default()
                },
            );
        }
        Session {
            id: "sid".into(),
            active: Some(true),
            authenticator_assurance_level: Some(aal),
            authentication_methods: methods,
            identity: Some(Box::new(Identity {
                id: "ident-1".into(),
                schema_id: "default".into(),
                credentials: Some(credentials),
                ..Default::default()
            })),
            ..Default::default()
        }
    }

    #[test]
    fn session_assurance_policy_uses_actual_session_methods_not_enrolled_credentials() {
        let passkey_aal1 = session_with(
            Aal::Aal1,
            Some(vec![auth_method(
                "passkey",
                Aal::Aal1,
                Some("2026-09-29T10:00:00Z"),
            )]),
            true,
        );
        // Never spoof AAL2 for Passkey AAL1.
        assert!(!passkey_aal1.satisfies_aal2());
        assert_eq!(passkey_aal1.aal_string(), "aal1");
        assert!(!passkey_aal1.requires_second_factor_step_up(DefaultPolicy));
        assert!(!passkey_aal1.requires_second_factor_step_up(PasswordRequiresSecondFactor));
        assert!(!passkey_aal1.requires_second_factor_step_up(PasskeyOrAal2));

        // Password-only login MUST require step-up even when the account also has a Passkey enrolled.
        let password_aal1_with_passkey_enrolled = session_with(
            Aal::Aal1,
            Some(vec![auth_method(
                "password",
                Aal::Aal1,
                Some("2026-09-29T10:00:00Z"),
            )]),
            true,
        );
        assert!(!password_aal1_with_passkey_enrolled.requires_second_factor_step_up(DefaultPolicy));
        assert!(
            password_aal1_with_passkey_enrolled
                .requires_second_factor_step_up(PasswordRequiresSecondFactor)
        );
        assert!(password_aal1_with_passkey_enrolled.requires_second_factor_step_up(PasskeyOrAal2));

        // Password + verified second factor (AAL2) is always allowed.
        let password_aal2 = session_with(
            Aal::Aal2,
            Some(vec![
                auth_method("password", Aal::Aal1, Some("2026-09-29T10:00:00Z")),
                auth_method("totp", Aal::Aal2, Some("2026-09-29T10:01:00Z")),
            ]),
            false,
        );
        assert!(password_aal2.satisfies_aal2());
        assert!(!password_aal2.requires_second_factor_step_up(DefaultPolicy));
        assert!(!password_aal2.requires_second_factor_step_up(PasswordRequiresSecondFactor));
        assert!(!password_aal2.requires_second_factor_step_up(PasskeyOrAal2));

        // Refresh transitions follow the latest actual credential proof.
        let password_then_passkey = session_with(
            Aal::Aal1,
            Some(vec![
                auth_method("password", Aal::Aal1, Some("2026-09-29T10:00:00Z")),
                auth_method("passkey", Aal::Aal1, Some("2026-09-29T10:05:00Z")),
            ]),
            true,
        );
        assert!(
            !password_then_passkey.requires_second_factor_step_up(PasswordRequiresSecondFactor)
        );
        assert!(!password_then_passkey.requires_second_factor_step_up(PasskeyOrAal2));

        let passkey_then_password = session_with(
            Aal::Aal1,
            Some(vec![
                auth_method("passkey", Aal::Aal1, Some("2026-09-29T10:00:00Z")),
                auth_method("password", Aal::Aal1, Some("2026-09-29T10:05:00Z")),
            ]),
            true,
        );
        assert!(passkey_then_password.requires_second_factor_step_up(PasswordRequiresSecondFactor));
        assert!(passkey_then_password.requires_second_factor_step_up(PasskeyOrAal2));

        // Out-of-order timestamps still select the newer `completed_at` rather than slice tail.
        let out_of_order_timestamps = session_with(
            Aal::Aal1,
            Some(vec![
                auth_method("passkey", Aal::Aal1, Some("2026-09-29T10:05:00Z")),
                auth_method("password", Aal::Aal1, Some("2026-09-29T10:00:00Z")),
            ]),
            true,
        );
        assert_eq!(
            out_of_order_timestamps.latest_auth_method(),
            Some("passkey")
        );
        assert!(!out_of_order_timestamps.requires_second_factor_step_up(PasskeyOrAal2));

        // Mixed timestamped + untimestamped entries fall back to append order so a later
        // untimestamped entry cannot lose to an earlier timestamped one.
        let timestamped_then_untimed = session_with(
            Aal::Aal1,
            Some(vec![
                auth_method("password", Aal::Aal1, Some("2026-09-29T10:00:00Z")),
                auth_method("passkey", Aal::Aal1, None),
            ]),
            true,
        );
        assert_eq!(
            timestamped_then_untimed.latest_auth_method(),
            Some("passkey")
        );
        assert!(!timestamped_then_untimed.requires_second_factor_step_up(PasskeyOrAal2));

        // Tie-breaking when timestamps are absent or unparseable favours the later slice entry.
        let untimed_pw_then_pk = session_with(
            Aal::Aal1,
            Some(vec![
                auth_method("password", Aal::Aal1, Some("not-a-timestamp")),
                auth_method("passkey", Aal::Aal1, None),
            ]),
            true,
        );
        assert_eq!(untimed_pw_then_pk.latest_auth_method(), Some("passkey"));
        assert!(!untimed_pw_then_pk.requires_second_factor_step_up(PasskeyOrAal2));

        // Non-credential markers (identifier_first, profile) do not mask password login.
        for marker in ["identifier_first", "profile"] {
            let password_with_marker = session_with(
                Aal::Aal1,
                Some(vec![
                    auth_method("password", Aal::Aal1, Some("2026-09-29T10:00:00Z")),
                    auth_method(marker, Aal::Aal1, Some("2026-09-29T10:01:00Z")),
                ]),
                false,
            );
            assert!(
                password_with_marker.requires_second_factor_step_up(PasswordRequiresSecondFactor),
                "marker {marker} must not mask password"
            );
        }

        // OIDC / recovery AAL1 pass under PasswordRequiresSecondFactor, but step up under PasskeyOrAal2.
        let oidc_aal1 = session_with(
            Aal::Aal1,
            Some(vec![auth_method("oidc", Aal::Aal1, None)]),
            false,
        );
        assert!(!oidc_aal1.requires_second_factor_step_up(PasswordRequiresSecondFactor));
        assert!(oidc_aal1.requires_second_factor_step_up(PasskeyOrAal2));

        for recovery in ["code_recovery", "link_recovery"] {
            let recovery_aal1 = session_with(
                Aal::Aal1,
                Some(vec![auth_method(recovery, Aal::Aal1, None)]),
                false,
            );
            assert!(recovery_aal1.is_recovery_session(), "{recovery}");
            assert!(!recovery_aal1.requires_second_factor_step_up(PasswordRequiresSecondFactor));
            assert!(recovery_aal1.requires_second_factor_step_up(PasskeyOrAal2));
        }

        // Missing or empty authentication_methods on AAL1 fail closed when any policy is active.
        for missing in [None, Some(Vec::new())] {
            let unknown_aal1 = session_with(Aal::Aal1, missing, true);
            assert!(!unknown_aal1.requires_second_factor_step_up(DefaultPolicy));
            assert!(unknown_aal1.requires_second_factor_step_up(PasswordRequiresSecondFactor));
            assert!(unknown_aal1.requires_second_factor_step_up(PasskeyOrAal2));
        }
    }

    #[test]
    fn has_enrolled_strong_factor_detects_passkey_and_aal2_credentials() {
        let password_only = Identity {
            id: "u1".into(),
            schema_id: "default".into(),
            credentials: Some(HashMap::from([(
                "password".into(),
                Credential {
                    config: Some(serde_json::json!({ "hashed_password": "$argon2..." })),
                    ..Credential::default()
                },
            )])),
            ..Default::default()
        };
        assert!(!password_only.has_enrolled_strong_factor());

        let with_passkey = Identity {
            id: "u2".into(),
            schema_id: "default".into(),
            credentials: Some(HashMap::from([(
                "passkey".into(),
                Credential {
                    config: Some(serde_json::json!({ "credentials": [{ "id": "pk-1" }] })),
                    ..Credential::default()
                },
            )])),
            ..Default::default()
        };
        assert!(with_passkey.has_enrolled_strong_factor());

        let with_totp = Identity {
            id: "u3".into(),
            schema_id: "default".into(),
            credentials: Some(HashMap::from([(
                "totp".into(),
                Credential {
                    config: Some(serde_json::json!({ "totp_url": "otpauth://..." })),
                    ..Credential::default()
                },
            )])),
            ..Default::default()
        };
        assert!(with_totp.has_enrolled_strong_factor());

        // Kratos placeholder with empty credentials array must not be mistaken for enrolled.
        let empty_passkey_slot = Identity {
            id: "u4".into(),
            schema_id: "default".into(),
            credentials: Some(HashMap::from([(
                "passkey".into(),
                Credential {
                    config: Some(serde_json::json!({ "credentials": [] })),
                    ..Credential::default()
                },
            )])),
            ..Default::default()
        };
        assert!(!empty_passkey_slot.has_enrolled_strong_factor());

        // Pre-computed backend flag wins (used by Native's `to_identity`, which omits `config`).
        let backend_flagged = Identity {
            id: "u5".into(),
            schema_id: "default".into(),
            has_enrolled_strong_factor: Some(true),
            ..Default::default()
        };
        assert!(backend_flagged.has_enrolled_strong_factor());

        // Legacy Kratos passwordless WebAuthn (`is_passwordless: true`) cannot satisfy AAL2
        // and must NOT block `/settings/2fa` enrolment under `passkey_or_aal2`.
        let passwordless_webauthn = Identity {
            id: "u6".into(),
            schema_id: "default".into(),
            credentials: Some(HashMap::from([(
                "webauthn".into(),
                Credential {
                    config: Some(serde_json::json!({
                        "credentials": [{ "id": "wk-1", "is_passwordless": true }]
                    })),
                    ..Credential::default()
                },
            )])),
            ..Default::default()
        };
        assert!(!passwordless_webauthn.has_enrolled_strong_factor());

        // Non-passwordless WebAuthn security key IS a genuine second factor.
        let security_key = Identity {
            id: "u7".into(),
            schema_id: "default".into(),
            credentials: Some(HashMap::from([(
                "webauthn".into(),
                Credential {
                    config: Some(serde_json::json!({
                        "credentials": [{ "id": "wk-2", "is_passwordless": false }]
                    })),
                    ..Credential::default()
                },
            )])),
            ..Default::default()
        };
        assert!(security_key.has_enrolled_strong_factor());
        assert!(has_only_passwordless_webauthn(
            &passwordless_webauthn.credentials.as_ref().unwrap()["webauthn"]
        ));
        assert!(!has_only_passwordless_webauthn(
            &security_key.credentials.as_ref().unwrap()["webauthn"]
        ));

        // `lookup_secret` with at least one unused recovery code is enrolled; empty or
        // all-spent `recovery_codes` (every entry carrying a non-empty `used_at`) are not.
        let with_recovery_codes = Identity {
            id: "u8".into(),
            schema_id: "default".into(),
            credentials: Some(HashMap::from([(
                "lookup_secret".into(),
                Credential {
                    config: Some(serde_json::json!({
                        "recovery_codes": [
                            { "code": "spent", "used_at": "2026-01-01T00:00:00Z" },
                            { "code": "abc", "used_at": null }
                        ]
                    })),
                    ..Credential::default()
                },
            )])),
            ..Default::default()
        };
        assert!(with_recovery_codes.has_enrolled_strong_factor());
        let with_empty_used_at = Identity {
            id: "u8b".into(),
            schema_id: "default".into(),
            credentials: Some(HashMap::from([(
                "lookup_secret".into(),
                Credential {
                    config: Some(serde_json::json!({
                        "recovery_codes": [{ "code": "abc", "used_at": "" }]
                    })),
                    ..Credential::default()
                },
            )])),
            ..Default::default()
        };
        assert!(with_empty_used_at.has_enrolled_strong_factor());
        let all_spent_recovery_codes = Identity {
            id: "u8c".into(),
            schema_id: "default".into(),
            credentials: Some(HashMap::from([(
                "lookup_secret".into(),
                Credential {
                    config: Some(serde_json::json!({
                        "recovery_codes": [
                            { "code": "spent-1", "used_at": "2026-01-01T00:00:00Z" },
                            { "code": "spent-2", "used_at": "2026-01-02T00:00:00Z" }
                        ]
                    })),
                    ..Credential::default()
                },
            )])),
            ..Default::default()
        };
        assert!(!all_spent_recovery_codes.has_enrolled_strong_factor());
        assert!(has_only_spent_lookup_secret(
            &all_spent_recovery_codes.credentials.as_ref().unwrap()["lookup_secret"]
        ));
        assert!(!has_only_spent_lookup_secret(
            &with_recovery_codes.credentials.as_ref().unwrap()["lookup_secret"]
        ));
        let empty_recovery_codes = Identity {
            id: "u9".into(),
            schema_id: "default".into(),
            credentials: Some(HashMap::from([(
                "lookup_secret".into(),
                Credential {
                    config: Some(serde_json::json!({ "recovery_codes": [] })),
                    ..Credential::default()
                },
            )])),
            ..Default::default()
        };
        assert!(!empty_recovery_codes.has_enrolled_strong_factor());
        assert!(!has_only_spent_lookup_secret(
            &empty_recovery_codes.credentials.as_ref().unwrap()["lookup_secret"]
        ));

        // `has_second_factor: Some(true)` fallback when `has_enrolled_strong_factor` is unset.
        let second_factor_fallback = Identity {
            id: "u10".into(),
            schema_id: "default".into(),
            has_second_factor: Some(true),
            ..Default::default()
        };
        assert!(second_factor_fallback.has_enrolled_strong_factor());
    }
}
