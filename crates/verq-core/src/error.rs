//! Deterministic protocol, accounting, and `ContentId` error types.

use thiserror::Error;

/// Canonical VERQ error codes shared across accounting and wire layers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Error)]
#[repr(u16)]
pub enum ErrorCode {
    #[error("malformed message encoding (0x0001)")]
    MalformedFrame = 0x0001,

    #[error("protocol or accounting invariant violation (0x0002)")]
    ProtocolViolation = 0x0002,

    #[error("hard protocol limit exceeded (0x0003)")]
    LimitExceeded = 0x0003,

    #[error("host credit window exhausted (0x0004)")]
    CreditExhausted = 0x0004,

    #[error("cryptographic signature or MAC verification failed (0x0005)")]
    InvalidSignature = 0x0005,

    #[error("verified slice proof failed (0x0006)")]
    SliceVerificationFailed = 0x0006,
}

impl TryFrom<u16> for ErrorCode {
    type Error = Self;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            0x0001 => Ok(Self::MalformedFrame),
            0x0002 => Ok(Self::ProtocolViolation),
            0x0003 => Ok(Self::LimitExceeded),
            0x0004 => Ok(Self::CreditExhausted),
            0x0005 => Ok(Self::InvalidSignature),
            0x0006 => Ok(Self::SliceVerificationFailed),
            _ => Err(Self::MalformedFrame),
        }
    }
}

/// Validation errors returned when parsing a 35-byte canonical `ContentId`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Error)]
pub enum ContentIdError {
    #[error("ContentId must be exactly 35 bytes")]
    InvalidLength,

    #[error("unknown IntegrityProfileID: 0x{0:04X}")]
    UnknownIntegrityProfile(u16),

    #[error("unknown ObjectKind: 0x{0:02X}")]
    UnknownObjectKind(u8),
}
