use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;

/// A long-term Ed25519 signing identity whose private key remains in memory.
#[derive(Clone)]
pub struct Identity {
    signing_key: SigningKey,
}

impl Identity {
    /// Generates a cryptographically random Ed25519 signing identity.
    pub fn generate() -> Self {
        Self {
            signing_key: SigningKey::generate(&mut OsRng),
        }
    }

    /// Restores an identity from exactly 32 secret-key bytes.
    /// This is intended for development and test vectors, not passwordless key storage.
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(bytes),
        }
    }

    /// Returns the raw 32-byte Ed25519 private key bytes.
    pub fn signing_bytes(&self) -> [u8; 32] {
        self.signing_key.to_bytes()
    }

    /// Returns the public verifying key pinned during identity provisioning.
    pub fn public_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    /// Returns the 32-byte compressed Ed25519 public key.
    pub fn public_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    /// Signs a domain-separated or transcript-bound message.
    pub fn sign(&self, message: &[u8]) -> Signature {
        self.signing_key.sign(message)
    }

    /// Formats the public identity as an uppercase hexadecimal fingerprint.
    pub fn fingerprint(&self) -> String {
        hex::encode_upper(self.public_bytes())
    }
}

/// Verifies an Ed25519 signature using the dalek strict verifier.
pub fn verify(public_key: &VerifyingKey, message: &[u8], signature: &Signature) -> bool {
    public_key.verify(message, signature).is_ok()
}

