//! Normative protocol constants, wire limits, and default parameters (`SPEC.md §1–§6`).

use crate::types::RealmId;

/// Wire protocol version integer (`1.0-draft`).
pub const PROTOCOL_VERSION: u16 = 0x0001;

/// Canonical QUIC / WebTransport ALPN identifier.
pub const ALPN_VERQ_V1: &[u8] = b"verq/1";

/// Canonical URI scheme prefix (`verq://<base32-content-id>`).
pub const URI_SCHEME: &str = "verq";

/// Fixed byte length of a serialized `ContentID` (`IntegrityProfileID || ObjectKind || RootDigest`).
pub const CONTENT_ID_BYTE_LEN: usize = 35;

/// Exact lowercase RFC 4648 Base32 character length for a 35-byte `ContentID` (`35 * 8 / 5 = 56`).
pub const CONTENT_ID_BASE32_LEN: usize = 56;

/// Verifiable chunk-group slice quantum (16 KiB).
pub const SLICE_QUANTUM_BYTES: usize = 16_384;

/// Normative hard cap on any Control Stream (`Stream 0`) frame payload (64 KiB).
pub const MAX_CONTROL_FRAME_BYTES: usize = 65_536;

/// Normative hard cap on `BITFIELD (0x06)` RLE interval payloads (64 KiB).
pub const MAX_BITFIELD_BYTES: usize = 65_536;

/// Normative hard cap on detached `ReferrerEnvelope` payloads (16 KiB).
pub const MAX_REFERRER_ENVELOPE_BYTES: usize = 16_384;

/// Normative hard cap on UTF-8 error reason strings in `ERROR / CLOSE (0x0B)`.
pub const MAX_REASON_UTF8_BYTES: usize = 256;

/// Default negotiated limit on concurrent Data Streams per connection.
pub const DEFAULT_MAX_CONCURRENT_DATA_STREAMS: u16 = 16;

/// Hard protocol ceiling on concurrent Data Streams per connection.
pub const MAX_CONCURRENT_DATA_STREAMS_CEILING: u16 = 256;

/// Default AIMD initial credit window for unknown peers (256 KiB).
pub const DEFAULT_INITIAL_CREDIT_WINDOW_BYTES: u32 = 262_144;

/// Default AIMD additive increase step per qualifying `FLOW_ACK` (256 KiB).
pub const DEFAULT_CREDIT_WINDOW_STEP_BYTES: u32 = 262_144;

/// Default AIMD credit window ceiling (4 MiB).
pub const DEFAULT_MAX_CREDIT_WINDOW_BYTES: u32 = 4_194_304;

/// Normative AIMD credit window floor on multiplicative decrease (64 KiB).
pub const MIN_CREDIT_WINDOW_FLOOR_BYTES: u32 = 65_536;

/// Deterministic UTC clock-skew tolerance applied to offline PQ Capability Token TTLs (±60 s).
pub const CAPABILITY_CLOCK_SKEW_TOLERANCE_SECS: u64 = 60;

/// Public Commons `RealmID` (`0x00..00`).
pub const PUBLIC_REALM_ID: RealmId = [0u8; 32];

/// Ignorable W3C `traceparent` TLV ID in `HELLO (0x01)`. MUST NOT be emitted in Public Commons.
pub const TLV_W3C_TRACEPARENT: u16 = 0x0101;

/// Mandatory ignorable GREASE TLV IDs (`SPEC.md §1.1`).
pub const GREASE_TLV_IDS: [u16; 4] = [0x0A0B, 0x1A1B, 0x2A2B, 0x3A3B];

/// Minimum `IntegrityProfileID` reserved for private or future post-quantum hash suites.
pub const PRIVATE_INTEGRITY_PROFILE_MIN: u16 = 0x8000;

/// Mandatory-to-Implement (MTI) zero-cost settlement profile identifier.
pub const SETTLEMENT_PROFILE_NONE_V1: &str = "none/v1";

/// Payer-side TAP/RAV escrow settlement profile identifier.
pub const SETTLEMENT_PROFILE_DIRECT_ESCROW_V1: &str = "direct-escrow/v1";

/// Pooled facilitator (`x402` v2 / Enterprise FinOps) settlement profile identifier.
pub const SETTLEMENT_PROFILE_CLEARINGHOUSE_V1: &str = "clearinghouse/v1";
