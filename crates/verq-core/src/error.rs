//! Deterministic wire error registry (`SPEC.md §5.2`) and core trait error types (`SPEC.md §6`).

use alloc::string::String;
use core::fmt;
use thiserror::Error;

/// Deterministic wire and QUIC stream error codes (`SPEC.md §5.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum ErrorCode {
    /// Clean graceful shutdown.
    NoError = 0x0000,
    /// Unknown reserved frame (`0x0C–0x7F`), 0-RTT forbidden frame, or illegal state transition.
    ProtocolViolation = 0x0001,
    /// Non-minimal LEB128 varint, unsorted/overlapping RLE `BITFIELD`, or truncated payload.
    MalformedFrame = 0x0002,
    /// Unknown even TLV `TypeID` or even extension frame (`0x80–0xFF`).
    UnsupportedCritical = 0x0003,
    /// Control frame `> 64 KiB`, `BITFIELD > 64 KiB`, `ReferrerEnvelope > 16 KiB`, or stream cap breached.
    LimitExceeded = 0x0004,
    /// Invalid `RealmProof` or unauthorized Realm access.
    RealmDenied = 0x0010,
    /// Capability token expired (`> ±60 s` skew) or signed below responder `RevocationEpoch`.
    CapabilityRevoked = 0x0011,
    /// No overlapping `IntegrityProfileID` or unsupported post-quantum signature suite.
    SuiteUnsupported = 0x0012,
    /// Slice failed `IntegrityProfile::verify_slice`; abort stream and ban peer locally.
    HashMismatch = 0x0020,
    /// Host violated quoted `MaxSliceLatencyMs` or `MinThroughputBps`.
    SlaBreach = 0x0021,
    /// Receiver aborted in-flight range (seek / hedged race); non-punitive.
    RangeCancelled = 0x0022,
    /// `QuoteExpiryUnixMs` elapsed prior to `SESSION_BIND`.
    QuoteExpired = 0x0030,
    /// Payer escrow/quota depleted or `FLOW_ACK` window timed out.
    CreditExhausted = 0x0031,
}

impl ErrorCode {
    /// Returns the big-endian wire representation of this error code.
    #[must_use]
    pub const fn to_u16(self) -> u16 {
        self as u16
    }

    /// Returns `true` if this error requires immediate connection termination rather than
    /// single-stream reset or control-plane rejection.
    #[must_use]
    pub const fn is_connection_fatal(self) -> bool {
        matches!(
            self,
            Self::ProtocolViolation
                | Self::MalformedFrame
                | Self::UnsupportedCritical
                | Self::LimitExceeded
                | Self::RealmDenied
                | Self::CapabilityRevoked
                | Self::SuiteUnsupported
        )
    }
}

impl TryFrom<u16> for ErrorCode {
    type Error = u16;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            0x0000 => Ok(Self::NoError),
            0x0001 => Ok(Self::ProtocolViolation),
            0x0002 => Ok(Self::MalformedFrame),
            0x0003 => Ok(Self::UnsupportedCritical),
            0x0004 => Ok(Self::LimitExceeded),
            0x0010 => Ok(Self::RealmDenied),
            0x0011 => Ok(Self::CapabilityRevoked),
            0x0012 => Ok(Self::SuiteUnsupported),
            0x0020 => Ok(Self::HashMismatch),
            0x0021 => Ok(Self::SlaBreach),
            0x0022 => Ok(Self::RangeCancelled),
            0x0030 => Ok(Self::QuoteExpired),
            0x0031 => Ok(Self::CreditExhausted),
            other => Err(other),
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?} (0x{:04x})", self.to_u16())
    }
}

/// Errors encountered when decoding or validating a 35-byte `ContentId` or `verq://` URI.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ContentIdError {
    #[error("invalid ContentID byte length: expected 35, got {0}")]
    InvalidByteLength(usize),
    #[error("invalid ContentID Base32 length: expected 56, got {0}")]
    InvalidBase32Length(usize),
    #[error("invalid lowercase RFC 4648 Base32 character at index {0}")]
    InvalidBase32Char(usize),
    #[error("unknown ObjectKind byte: 0x{0:02x}")]
    UnknownObjectKind(u8),
    #[error("invalid verq:// URI prefix")]
    InvalidUriPrefix,
}

/// Integrity verification failure returned by `IntegrityProfile::verify_slice`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum VerifyError {
    #[error("merkle proof mismatch at slice {0}")]
    HashMismatch(u64),
    #[error("malformed proof encoding")]
    MalformedProof,
}

/// Transport-level failure returned by `TransportConnection` implementations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TransportError {
    #[error("stream reset with code {0:?}")]
    StreamReset(ErrorCode),
    #[error("transport io error: {0}")]
    Io(String),
}

/// Settlement failure returned by `SettlementDriver` implementations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SettlementError {
    #[error("insufficient escrow or quota backing")]
    InsufficientFunds,
    #[error("invalid funding proof or signature")]
    InvalidProof,
}

/// Peer resolution failure returned by `DiscoveryProvider` implementations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DiscoveryError {
    #[error("no providers found for content")]
    NotFound,
    #[error("discovery backend unavailable: {0}")]
    Backend(String),
}
