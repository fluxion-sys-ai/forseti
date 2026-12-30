//! Argon2id hashing and verification over NFC-normalised passwords for the native identity store.

use std::sync::Arc;

use tokio::sync::Semaphore;

use crate::argon2_pool::{self, HashError};

pub(crate) use crate::password_policy::{
    BreachCheck, MAX_LENGTH, PolicyError, check_policy, normalise,
};

/// `identity_credentials.config` for kind `password`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) struct PasswordConfig {
    /// Argon2id PHC string.
    pub(super) hashed_password: String,
}

fn over_length(password: &str) -> bool {
    password.chars().count() > MAX_LENGTH
}

/// Argon2id PHC string for the NFC form of `password`.
pub(super) async fn hash(permits: &Arc<Semaphore>, password: String) -> Result<String, HashError> {
    let password = normalise(&password).into_owned();
    if over_length(&password) {
        return Err(HashError::Failed(anyhow::anyhow!(
            "password is longer than {MAX_LENGTH} characters"
        )));
    }
    argon2_pool::hash(permits, password).await
}

/// Whether the NFC form of `password` matches `phc`. An over-length password costs one dummy
/// verify and answers `false`, as [`argon2_pool::verify`] does for an unusable `phc`.
pub(super) async fn verify(
    permits: &Arc<Semaphore>,
    password: String,
    phc: Option<String>,
) -> Result<bool, HashError> {
    let password = normalise(&password).into_owned();
    if over_length(&password) {
        return argon2_pool::verify(permits, String::new(), None).await;
    }
    argon2_pool::verify(permits, password, phc).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn permits(n: usize) -> Arc<Semaphore> {
        Arc::new(Semaphore::new(n))
    }

    #[tokio::test]
    async fn nfc_composed_and_decomposed_hash_and_verify_alike() {
        let permits = permits(1);
        let composed = "caf\u{e9} cr\u{e8}me br\u{fb}l\u{e9}e";
        let decomposed = "cafe\u{301} cre\u{300}me bru\u{302}le\u{301}e";
        assert_ne!(composed, decomposed);
        for (stored, typed) in [(composed, decomposed), (decomposed, composed)] {
            let phc = hash(&permits, stored.into()).await.unwrap();
            assert!(
                verify(&permits, typed.into(), Some(phc.clone()))
                    .await
                    .unwrap()
            );
            assert!(verify(&permits, stored.into(), Some(phc)).await.unwrap());
        }
        let over = "e\u{301}".repeat(MAX_LENGTH);
        let phc = hash(&permits, over.clone()).await.unwrap();
        assert!(verify(&permits, over, Some(phc)).await.unwrap());
    }

    #[tokio::test]
    async fn over_length_input_is_refused_by_hash_and_never_verifies() {
        let permits = permits(1);
        let max = "x".repeat(MAX_LENGTH);
        let phc = hash(&permits, max.clone()).await.unwrap();
        assert!(
            verify(&permits, max.clone(), Some(phc.clone()))
                .await
                .unwrap()
        );
        let long = format!("{max}x");
        assert!(matches!(
            hash(&permits, long.clone()).await,
            Err(HashError::Failed(_))
        ));
        let long_phc = argon2_pool::hash_blocking(long.as_bytes()).unwrap();
        assert!(!verify(&permits, long, Some(long_phc)).await.unwrap());
    }
}
