use thiserror::Error;

/// Typed protocol and cryptographic failures. Handshake and frame rejection paths
/// never return plaintext or partially derived session state.
#[derive(Debug, Error)]
pub enum Error {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid protocol version")]
    InvalidVersion,
    #[error("invalid frame length")]
    InvalidFrameLength,
    #[error("frame type mismatch")]
    FrameTypeMismatch,
    #[error("invalid Ed25519 signature")]
    InvalidSignature,
    #[error("invalid X25519 public key")]
    InvalidX25519Key,
    #[error("invalid public identity key")]
    InvalidIdentityKey,
    #[error("AEAD authentication failed")]
    AeadFailure,
    #[error("message replay detected")]
    ReplayDetected,
    #[error("message sequence is too old")]
    TooOld,
    #[error("malformed handshake or frame")]
    Malformed,
    #[error("connection closed")]
    Closed,
    #[error("invalid cryptographic operation")]
    Crypto,
}

