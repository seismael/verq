//! Live `iroh 1.7` + `iroh-blobs 0.105` QUIC hoster and buyer harness for VERQ (`verq-market/0`).
//!
//! Multiplexes `verq-market` CBOR control frames (Stream 0) and 16 KiB `bao-tree` verified ranges
//! committed to `iroh_blobs::Hash` (Streams 1..N) over a single `iroh::endpoint::Connection`,
//! sharing one TLS exporter secret via `Connection::export_keying_material()`.

#![forbid(unsafe_code)]

pub mod bao;
pub mod buyer;
pub mod host;
pub mod settlement_hook;
pub mod wire;

use thiserror::Error;
use verq_market::MarketError;

/// Single-connection ALPN carrying both `verq-market` control and verified Bao data streams.
pub const VERQ_MARKET_ALPN: &[u8] = b"verq-market/0";

/// RFC 8446 / QUIC TLS exporter label for deriving the shared 32-byte `SliceAck` MAC key.
pub const TLS_EXPORTER_LABEL: &[u8] = b"EXPORTER-verq-market-v0";

/// Exporter context binding the derived secret strictly to the `verq-market/0` ALPN.
pub const TLS_EXPORTER_CONTEXT: &[u8] = b"verq-market/0";

pub use verq_core::MAX_UNACKED_RETRIES_PER_WINDOW;

/// Unified error type for live `iroh` QUIC hoster/buyer operations.
#[derive(Debug, Error)]
pub enum NodeError {
    #[error("market error: {0}")]
    Market(#[from] MarketError),

    #[error("iroh transport error: {0}")]
    Transport(String),

    #[error("wire framing error: {0}")]
    Wire(String),

    #[error("bao-tree verified streaming error at slice {slice_index}: {reason}")]
    BaoVerificationFailed { slice_index: u64, reason: String },

    #[error("remote host refused request ({code}): {message}")]
    RemoteError { code: String, message: String },

    #[error("QUIC stream truncated mid-slice (received {received_bytes} bytes before EOF/reset)")]
    StreamSeveredMidSlice { received_bytes: usize },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub use bao::BaoBlob;
pub use buyer::{IrohBuyer, TransferOutcome};
pub use host::{FaultMode, IrohHost};
pub use settlement_hook::{SettlementMode, TestnetSettlementHook};
pub use verq_market::bao::{encode_slice_range, verify_and_decode_slice_range};
pub use wire::derive_connection_exporter_secret;
