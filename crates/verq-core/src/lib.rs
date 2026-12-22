//! Core domain types, normative constants, Domain Separation Tags, deterministic error registry,
//! and pluggable Hexagonal trait contracts for the **VERQ** (*Verifiable Exchange over QUIC*,
//! ALPN `verq/1`) protocol.
//!
//! This crate contains zero I/O, zero unsafe code, and is `#![no_std]`-compatible (requiring
//! `alloc`) so it compiles identically across native daemons, FIPS 140-3 strict builds, and
//! browser WebAssembly targets.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

pub mod constants;
pub mod dst;
pub mod error;
pub mod traits;
pub mod types;

pub use constants::*;
pub use dst::*;
pub use error::{
    ContentIdError, DiscoveryError, ErrorCode, SettlementError, TransportError, VerifyError,
};
pub use traits::{
    BoxFuture, DataStreamResult, DiscoveryProvider, IntegrityProfile, PeerHint, SettlementDriver,
    TransportConnection,
};
pub use types::{
    CapabilityScopes, ContentId, Digest32, IntegrityProfileId, KeyId, Nonce16, ObjectKind, QuoteId,
    RealmId, ReceiptPolicy, SessionId, SigAlgId, compute_cumulative_units, is_critical_id,
    is_grease_tlv, is_ignorable_id, slice_count_for_bytes, validate_capability_ttl,
    validate_revocation_epoch,
};
