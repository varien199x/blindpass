use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum BlindPassError {
    #[error("cryptographic RNG unavailable (fail-closed)")]
    EntropyUnavailable,
    #[error("invalid RSA or SPKI key material: {0}")]
    InvalidKey(String),
    #[error("unsupported or mismatched token type: expected 0x0002, got 0x{0:04x}")]
    UnsupportedTokenType(u16),
    #[error("truncated key ID mismatch")]
    KeyIdMismatch,
    #[error("challenge digest mismatch")]
    ChallengeMismatch,
    #[error("token replay detected (nonce already spent)")]
    TokenReplay,
    #[error("RSA-PSS signature verification failed")]
    InvalidSignature,
    #[error("wire encoding/decoding error: {0}")]
    WireFormat(String),
    #[error("blinding or signing operation failed: {0}")]
    CryptoOp(String),
    #[error("batch size {0} exceeds maximum allowed ({1})")]
    BatchLimitExceeded(usize, usize),
}

pub type Result<T> = std::result::Result<T, BlindPassError>;
