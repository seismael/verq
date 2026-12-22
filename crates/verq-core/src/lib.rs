//! Core `#![no_std]` domain primitives, normative constants, error codes, and deterministic
//! credit/accounting state machine for the **VERQ Market Vocabulary** (`verq-market/0.1` & `0.2`).
//!
//! Zero I/O, zero `unsafe`, and zero heap allocation required.

#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "std")]
extern crate std;

pub mod accounting;
pub mod constants;
pub mod error;
pub mod types;

pub use accounting::{AimdCreditWindow, SessionAccounting, VerifiedAckDelta};
pub use constants::{
    DEFAULT_CREDIT_WINDOW_STEP_BYTES, DEFAULT_INITIAL_CREDIT_WINDOW_BYTES,
    DEFAULT_MAX_CREDIT_WINDOW_BYTES, MAX_UNACKED_RETRIES_PER_WINDOW, MIN_CREDIT_WINDOW_FLOOR_BYTES,
    SLICE_QUANTUM_BYTES,
};
pub use error::{ContentIdError, ErrorCode};
pub use types::{
    ContentId, Digest32, IntegrityProfileId, KeyId, Nonce16, ObjectKind, QuoteId, SessionId,
    compute_cumulative_units, compute_scaled_cumulative_units, slice_count_for_bytes,
};
