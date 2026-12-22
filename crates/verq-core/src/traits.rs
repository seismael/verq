//! Normative Hexagonal trait boundaries (`SPEC.md §6`).
//!
//! Layer 3 depends exclusively on these four traits, ensuring zero circular dependencies
//! and strict separation between wire framing, cryptography, transport, settlement, and discovery.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;

use crate::error::{DiscoveryError, ErrorCode, SettlementError, TransportError, VerifyError};
use crate::types::{ContentId, Digest32, KeyId, RealmId, SessionId};

/// Heap-allocated `Send` future alias used across object-safe async protocol traits.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Result type for opening or accepting a multiplexed Data Stream pair.
pub type DataStreamResult<S, R> = Result<(S, R), TransportError>;

/// Peer connection hint returned by Layer 4B `DiscoveryProvider` implementations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerHint {
    pub key_id: KeyId,
    pub addrs: Vec<String>,
    pub relay_url: Option<String>,
}

/// Seam 1: Algorithm-Agile 16 KiB Merkle/Bao Stream Verification.
pub trait IntegrityProfile: Send + Sync + 'static {
    /// Returns the wire `IntegrityProfileID` (`0x0001`, `0x0002`, or `0x8000–0xFFFF`).
    fn profile_id(&self) -> u16;

    /// Computes a 32-byte digest using this profile's underlying hash function.
    fn hash_bytes(&self, data: &[u8]) -> Digest32;

    /// Verifies a single 16 KiB slice (or final shorter trailing slice) against `root`
    /// using range-amortized or standalone proof nodes.
    fn verify_slice(
        &self,
        root: &Digest32,
        slice_index: u64,
        total_slices: u64,
        proof_nodes: &[u8],
        slice_payload: &[u8],
    ) -> Result<(), VerifyError>;
}

/// Seam 2: Multiplexed Independent-Stream Transport (Iroh QUIC / WebTransport / PQ-mTLS).
pub trait TransportConnection: Send + Sync + 'static {
    type SendStream: Send + Unpin;
    type RecvStream: Send + Unpin;

    /// Returns the authenticated peer's 32-byte `KeyID`.
    fn peer_key_id(&self) -> KeyId;

    /// Returns `true` while the connection is processing QUIC 0-RTT early data.
    ///
    /// Layer 3 MUST reject `SESSION_BIND (0x05)`, `FLOW_ACK (0x08)`, and `CHALLENGE_PROBE (0x0A)`
    /// whenever this returns `true`.
    fn is_early_data_0rtt(&self) -> bool;

    /// Exports key material bound to the Phase-1 `X25519MLKEM768` TLS 1.3 handshake.
    fn tls_exporter_secret(&self, label: &[u8], out: &mut [u8]) -> Result<(), TransportError>;

    /// Opens a new independent Data Stream (`Stream N`) for `RANGE_OPEN` or `CHALLENGE_PROBE`.
    fn open_data_stream(
        &self,
    ) -> BoxFuture<'_, DataStreamResult<Self::SendStream, Self::RecvStream>>;

    /// Accepts an incoming independent Data Stream (`Stream N`).
    fn accept_data_stream(
        &self,
    ) -> BoxFuture<'_, DataStreamResult<Self::SendStream, Self::RecvStream>>;

    /// Closes the underlying connection immediately with a normative `ErrorCode`.
    fn close(&self, error_code: ErrorCode, reason: &[u8]);
}

/// Seam 3: Opaque Economic Settlement (`none/v1`, `direct-escrow/v1`, `clearinghouse/v1`).
pub trait SettlementDriver: Send + Sync + 'static {
    /// Returns the canonical profile string negotiated in `HELLO` / `QUOTE_RES`.
    fn profile_name(&self) -> &'static str;

    /// Validates opaque `FundingProof` during `SESSION_BIND` before serving byte 0.
    /// Returns the authorized maximum atomic spend cap for this session.
    fn verify_funding_proof<'a>(
        &'a self,
        session_id: SessionId,
        payer_key: KeyId,
        ask_rate_per_slice: u128,
        proof: &'a [u8],
    ) -> BoxFuture<'a, Result<u128, SettlementError>>;

    /// Records a verified cumulative `FLOW_ACK` (and optional PQ checkpoint) for batch redemption.
    fn record_cumulative_ack<'a>(
        &'a self,
        session_id: SessionId,
        cumulative_slices: u64,
        cumulative_units: u128,
        driver_payload: &'a [u8],
        pq_checkpoint_sig: Option<&'a [u8]>,
    ) -> BoxFuture<'a, Result<(), SettlementError>>;
}

/// Seam 4: Pluggable Peer & Content Discovery (URI Hints / K8s-DNS / HTTP Router / DHT).
pub trait DiscoveryProvider: Send + Sync + 'static {
    /// Resolves up to `max_peers` candidate provider endpoints for `content_id` within `realm_id`.
    fn resolve_providers<'a>(
        &'a self,
        realm_id: RealmId,
        content_id: ContentId,
        max_peers: usize,
    ) -> BoxFuture<'a, Result<Vec<PeerHint>, DiscoveryError>>;
}
