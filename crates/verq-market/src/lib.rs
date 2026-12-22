//! VERQ Market Vocabulary (`verq-market/0.2`, backwards-compatible with `v0.1` wire concepts).
//!
//! Implements the 4 canonical wire messages (`Quote`, `RangeRequest`, `SliceAck`, `Receipt`)
//! encoded in Deterministic CBOR (RFC 8949 §4.2.1), native 16 KiB BLAKE3 `bao-tree` verified
//! range proofs (bit-for-bit root parity with `iroh_blobs::Hash`), host-verified cumulative
//! session vouchers, and bounded-credit host/buyer transfer sessions.

#![forbid(unsafe_code)]

pub mod bao;
pub mod cbor;
pub mod crypto;
pub mod engine;
pub mod settlement;
pub mod types;

use thiserror::Error;
use verq_core::ErrorCode;

/// Unified error type for `verq-market`.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum MarketError {
    #[error("invalid canonical CBOR: {0}")]
    InvalidCbor(&'static str),

    #[error("invalid protocol field: {0}")]
    InvalidField(&'static str),

    #[error("quote is expired or not yet valid for live session start")]
    QuoteExpiredOrNotYetValid,

    #[error("cryptographic verification failed: {0}")]
    CryptoFailed(&'static str),

    #[error("bao-tree slice verification failed at index {slice_index}: {reason}")]
    SliceVerificationFailed { slice_index: u64, reason: String },

    #[error(
        "host credit window exceeded: requested {requested_bytes} bytes with {available_bytes} available"
    )]
    CreditLimitExceeded {
        requested_bytes: u64,
        available_bytes: u64,
    },

    #[error("payment voucher rejected: {0}")]
    PaymentVoucherInvalid(String),

    #[error("receipt failed host-side session validation: {0}")]
    ReceiptValidationFailed(&'static str),

    #[error("settlement deposit cap exceeded: cumulative {cumulative_units} > cap {deposit_cap}")]
    DepositCapExceeded {
        cumulative_units: u128,
        deposit_cap: u128,
    },

    #[error("settlement rail failed: {0}")]
    SettlementFailed(String),

    #[error(
        "connection severed mid-slice at index {slice_index} after {received_bytes} partial bytes"
    )]
    ConnectionSeveredMidSlice {
        slice_index: u64,
        received_bytes: usize,
    },

    #[error("accounting/protocol error: {0:?}")]
    Protocol(ErrorCode),
}

impl From<ErrorCode> for MarketError {
    fn from(code: ErrorCode) -> Self {
        Self::Protocol(code)
    }
}

pub use bao::{
    BAO_BLOCK_SIZE, BaoContent, encode_slice_range, root_bytes_from_content_id,
    slice_range_to_chunk_ranges, verify_and_decode_slice_range,
};
pub use crypto::{
    DST_KEY_ID, DST_QUOTE_SIG, DST_RECEIPT_SIG, DST_SLICE_ACK_MAC, ED25519_ALG_ID, Ed25519Identity,
    ExpectedSessionReceipt, compute_slice_ack_mac, derive_key_id, validate_receipt_against_session,
    verify_quote_live, verify_quote_offline, verify_receipt_offline,
};
pub use engine::{BaoRangeBatch, BuyerSession, HostSession};
pub use settlement::{
    DST_SESSION_VOUCHER, FreeHostVerifier, FreeRailAdapter, HostVoucherVerifier,
    SessionVoucherAdapter, SettlementAdapter, SignedVoucherHostVerifier,
};
pub use types::{
    ByteRange, CreditWindowParams, Quote, QuoteBody, RailOffer, RangeRequest, Receipt, ReceiptBody,
    SettlementRef, SlaCommitment, SliceAck, ValidityWindow, VerificationBundle,
};
