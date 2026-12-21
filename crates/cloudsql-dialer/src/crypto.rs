use std::fmt;

use rand::rngs::OsRng;
use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
use rsa::RsaPrivateKey;
use rustls_pki_types::PrivateKeyDer;

use crate::error::{Error, Result};

/// Default RSA key size used by official Cloud SQL Language Connectors (2048 bits).
pub const DEFAULT_RSA_KEY_BITS: usize = 2048;

/// Ephemeral in-memory RSA keypair used to request and authenticate with Cloud SQL
/// short-lived client certificates. Private key material never touches disk.
#[derive(Clone)]
pub struct ClientKeyPair {
    public_key_pem: String,
    private_key_pkcs8_der: Vec<u8>,
}

impl fmt::Debug for ClientKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientKeyPair")
            .field("public_key_pem_len", &self.public_key_pem.len())
            .field("private_key", &"<redacted>")
            .finish()
    }
}

impl ClientKeyPair {
    /// Generate a fresh 2048-bit RSA keypair on a blocking worker thread so the async runtime
    /// is never stalled during prime generation.
    pub async fn generate() -> Result<Self> {
        Self::generate_bits(DEFAULT_RSA_KEY_BITS).await
    }

    /// Generate an RSA keypair with an explicit bit length (must be at least 2048 bits for
    /// Cloud SQL production instances).
    pub async fn generate_bits(bits: usize) -> Result<Self> {
        tokio::task::spawn_blocking(move || Self::generate_sync(bits))
            .await
            .map_err(|e| Error::KeyGeneration(format!("key generation task panicked: {e}")))?
    }

    /// Synchronous RSA keypair generation.
    pub fn generate_sync(bits: usize) -> Result<Self> {
        let mut rng = OsRng;
        let private_key = RsaPrivateKey::new(&mut rng, bits)
            .map_err(|e| Error::KeyGeneration(format!("RSA-{bits} generation failed: {e}")))?;

        let public_key_pem = private_key
            .to_public_key()
            .to_public_key_pem(LineEnding::LF)
            .map_err(|e| {
                Error::KeyGeneration(format!("failed to encode SPKI public key PEM: {e}"))
            })?;

        let private_key_pkcs8_der = private_key
            .to_pkcs8_der()
            .map_err(|e| Error::KeyGeneration(format!("failed to encode PKCS#8 private key: {e}")))?
            .as_bytes()
            .to_vec();

        Ok(Self {
            public_key_pem,
            private_key_pkcs8_der,
        })
    }

    /// SPKI PEM-encoded public key (`-----BEGIN PUBLIC KEY-----`) sent to `generateEphemeralCert`.
    pub fn public_key_pem(&self) -> &str {
        &self.public_key_pem
    }

    /// PKCS#8 DER-encoded private key for `rustls` client authentication.
    pub fn private_key_der(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(self.private_key_pkcs8_der.clone().into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn generates_valid_rsa_keypair() {
        let pair = ClientKeyPair::generate().await.unwrap();
        assert!(pair
            .public_key_pem()
            .starts_with("-----BEGIN PUBLIC KEY-----"));
        assert!(pair
            .public_key_pem()
            .trim_end()
            .ends_with("-----END PUBLIC KEY-----"));
        match pair.private_key_der() {
            PrivateKeyDer::Pkcs8(der) => assert!(!der.secret_pkcs8_der().is_empty()),
            _ => panic!("expected PKCS#8 private key"),
        }
    }
}
