# VERQ v1.0-draft — Core Protocol Specification (`SPEC.md`)

* **Protocol:** VERQ (*Verifiable Exchange over QUIC*)
* **Version:** `1.0-draft` (Protocol Version Wire Integer: `0x0001`)
* **ALPN:** `verq/1`
* **URI Scheme:** `verq://<base32-content-id>[?p=<peer-id>&r=<router-url>&realm=<realm-hex>]`
* **License:** Dual `MIT OR Apache-2.0`
* **Status:** **Normative Source of Truth** (Layers 1–3 wire framing, cryptographic derivations, state-machine invariants, error registry, and `verq-core` trait contracts).
* **Explicit Scope Boundary:** Payload encryption at rest is strictly out of scope. VERQ transports opaque, integrity-verified bytes only; applications apply confidentiality above Layer 4 prior to computing a `ContentID`.

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in RFC 2119 and RFC 8179.

---

## 1. Normative Encoding, Identifiers & Hard Caps

### 1.1 Wire Primitives & Extensibility Rules
* **Fixed Integers:** Network byte order (Big-Endian) for `u8`, `u16`, `u32`, `u64`, and `u128`.
* **Variable-Length Integers (`varint`):** Unsigned LEB128 (up to 64-bit unsigned values). Encoders MUST emit the canonical minimal byte representation; decoders MUST reject overlong/non-minimal encodings (e.g., `0x80 0x00` for `0`) with `ERR_MALFORMED_FRAME (0x0002)`.
* **Byte Slices (`bytes`):** `Len (varint) || Data ([u8; Len])`.
* **URI Encoding (`verq://`):** `<base32-content-id>` is lowercase RFC 4648 Base32 without padding (`=` omitted) over the 35-byte `ContentID`.
* **TLV Extensions (`tlv`):** `TypeID (u16) || Len (varint) || Value ([u8; Len])`.
  * **Parity Rule (Anti-Ossification):** For all TLV `TypeID`s and Extension Frame IDs (`0x80–0xFF`):
    * **Even IDs are Critical:** Unknown even IDs MUST fail closed and terminate the connection with `ERR_UNSUPPORTED_CRITICAL (0x0003)`.
    * **Odd IDs are Ignorable:** Unknown odd IDs MUST be skipped cleanly using `Len`.
  * **Mandatory GREASE Tolerance:** Implementations MUST accept and skip ignorable GREASE TLVs (`0x0A0B`, `0x1A1B`, `0x2A2B`, `0x3A3B`).

### 1.2 Domain Separation Tags (DSTs)
Every cryptographic signature and MAC MUST prepend its exact ASCII Domain Separation Tag (without a trailing null byte) to the preimage. Cross-context reuse is a protocol violation.

| Operation | Domain Separation Tag (ASCII) |
| :--- | :--- |
| Phase-1 Realm Proof | `verq-v1-realm-proof` |
| Phase-2 Key Registration (`KEY_REGISTER`) | `verq-v1-key-reg` |
| Offline PQ Capability Token | `verq-v1-cap-token` |
| Session Bind / Resume (`SESSION_BIND`) | `verq-v1-session-bind` |
| In-Flight `FLOW_ACK` Session MAC | `verq-v1-flow-ack-mac` |
| Audit / Settlement Checkpoint Signature | `verq-v1-flow-ack-sig` |
| Detached Referrer Envelope | `verq-v1-referrer` |
| Stream Manifest / Compaction Checkpoint | `verq-v1-manifest` |

### 1.3 Canonical Identifiers
* **`ContentID` (35 bytes fixed):**
  ```text
  0                   1                   2                   3
  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |      IntegrityProfileID (u16) | ObjectKind(u8)|               |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+               +
  |                                                               |
  +                    RootDigest ([u8; 32])                      +
  |                                                               |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  ```
* **`KeyID` (32 bytes fixed):** `Hash(SigAlgID (u16) || RawPublicKeyBytes)` computed using the negotiated session hash (`BLAKE3-256` for `0x0001`; `SHA-256` for FIPS `0x0002`).
* **`RealmID` (32 bytes fixed):** `[0u8; 32]` for the Open Public Commons; `Hash(RealmRootPubKey)` for closed private/consortium Realms.

### 1.4 Normative Hard Caps (DoS Bounds)
Decoders MUST validate all length prefixes *prior* to heap allocation and immediately reject violations with `ERR_LIMIT_EXCEEDED (0x0004)`:
* **Max Control Frame Payload (`Stream 0`):** `65,536` bytes (64 KiB).
* **Max `BITFIELD (0x06)` RLE Payload:** `65,536` bytes (64 KiB).
* **Max `ReferrerEnvelope` Size:** `16,384` bytes (16 KiB — accommodates 3,309 B `ML-DSA-65` signature + 32 B `KeyID` + canonical DAG-CBOR payload).
* **Max Concurrent Data Streams:** Negotiated in `HELLO` (default `16`, hard protocol ceiling `256`).
* **Slice Quantum:** `16,384` bytes (16 KiB chunk group; final trailing slice of a blob MAY be `1..=16,384` bytes).

---

## 2. Algorithm-Agile Integrity Profiles & Object Kinds

### 2.1 Integrity Profiles (`IntegrityProfileID`)
| ID | Profile Name | Hash & Tree Format | MTI Compliance Status |
| :--- | :--- | :--- | :--- |
| `0x0001` | `BLAKE3_BAO4` | `BLAKE3-256`, 16 KiB chunk groups (`.obao4` range-amortized interleaved Bao proofs) | **MTI Default** |
| `0x0002` | `SHA256_MERKLE16K` | `SHA-256`, 16 KiB leaf binary Merkle tree (range-amortized proofs) | **MTI for FIPS 140-3 Strict Builds** |
| `0x8000–0xFFFF` | Private / Future | Application-negotiated or future post-quantum hash standards | Optional |

**Mandatory-to-Implement (MTI) Interop Floor:** Every compliant VERQ node MUST implement `IntegrityProfile 0x0001` (or `0x0002` exclusively when compiled with `--features fips-strict`) + `QUIC / WebTransport` + `none/v1` settlement + `URI-Hint` discovery.

### 2.2 Object Kinds (`ObjectKind`)
* `0x00` — **`RAW_BLOB`**: Immutable finite opaque byte sequence addressed by its 16 KiB Merkle/Bao root.
* `0x01` — **`HASH_SEQ`**: Flat packed array of 35-byte `ContentID`s (`[ContentID; N]`). Entry `0` is an opaque application manifest (e.g., encrypted directory table); entries `1..N` map 1:1 to child objects. VERQ Layer 3 never parses entry `0`.
* `0x02` — **`STREAM_MANIFEST`**: Canonical DAG-CBOR envelope signed with `ML-DSA-65` (DST `verq-v1-manifest`) chaining immutable segments for live or collaborative mutable state:
  * `prev_roots: Vec<ContentID>` (`0` elements for genesis, `1` for linear live streams, `2+` for merged collaborative DAG branches).
  * `segment_root: ContentID` (the immutable segment payload).
  * `seq_no: u64` and `timestamp_ms: u64`.
  * `compaction_horizon: Option<u64>` and `checkpoint_root: Option<ContentID>` (optional `COMPACTION_CHECKPOINT` permitting storage nodes to deterministically garbage-collect deltas older than `compaction_horizon`).

### 2.3 Detached Referrer Envelopes (Layer 4D Convention)
Carried inside `META_QUERY / RES (0x09)` as canonical DAG-CBOR payloads ($\le 16\text{ KiB}$) signed by `IssuerKeyID` with `ML-DSA-65` over `b"verq-v1-referrer" || CanonicalCBOR(Body)`:
* Standard fields: `version (1)`, `subject (ContentID)`, `issuer (KeyID)`, `kind (UTF-8 URN)`, `timestamp_ms (u64)`, `payload (CBOR map)`, `signature (ML-DSA-65)`.
* Reserved open kinds (core remains blind to semantics; clients filter via local Issuer Trust Anchors):
  * `core.descriptor/v1` — Universal physical attributes (`media_type`, `byte_size`, `ext_attributes`).
  * `core.key-envelope/v1` — Opaque key-unlock hint (`kms_profile_id`, `hint_uri`, `opaque_params`).
  * `core.checkpoint/v1` — Standalone signed `COMPACTION_CHECKPOINT` reference.
  * `tags/v1`, `c2pa/v2`, `sbom/v1`, `revocation/v1`, `supersedes/v1`.

---

## 3. Two-Phase Post-Quantum Handshake & Realm Isolation

Standalone classical asymmetric cryptography (RSA, ECDSA, Ed25519-only, X25519-only) is **forbidden** in Layers 0–3. Every connection executes a strict two-phase handshake backed by a FIPS-capable provider (`aws-lc-rs`):

### Phase 1: Transport & Zero-Knowledge Realm Proof (QUIC / WebTransport)
1. **TLS 1.3 KEM:** Peers MUST negotiate **`X25519MLKEM768` (NIST FIPS 203 hybrid)** over ALPN `verq/1`.
2. **Zero-Leakage `RealmProof`:** Following transport address validation, peers verify a 32-byte `RealmProof`:
   * Public Commons (`RealmID == [0u8; 32]`): `RealmProof = [0u8; 32]`.
   * Private Realm: `RealmProof = MAC(RealmSecret, b"verq-v1-realm-proof" || TLS_Exporter_Secret)`.
   * On mismatch, the responder MUST abort immediately with a generic TLS `access_denied` alert (or `ERR_REALM_DENIED 0x0010` only on shared ingress), leaking zero Realm identity or `RevocationEpoch` metadata.

### Phase 2: Post-Validation Identity & Transcript Binding (`Stream 0`)
1. Peers exchange **`HELLO (0x01)`** on bidirectional Control Stream `0`, negotiating `IntegrityProfileID`, `ReceiptPolicy`, `SettlementProfiles[]`, `MaxDataStreams`, and 32-byte `KeyID`.
2. Peers exchange **`KEY_REGISTER (0x02)`** carrying their 1,952-byte **`ML-DSA-65` (NIST FIPS 204)** public key, offline PQ Capability Chain (granting `READ`, `WRITE`, `HOST`, `ROUTE` scopes with short TTLs evaluated at deterministic **±60-second clock-skew tolerance**), monotonic `RevocationEpoch`, and anti-downgrade transcript signature:
   $$\text{TranscriptSig} = \text{ML-DSA-65\_Sign}\!\left(\text{b"verq-v1-key-reg"} \parallel \text{Hash}(\text{HELLO}_{\text{client}} \parallel \text{HELLO}_{\text{server}}) \parallel \text{TLS\_Exporter}\right)$$
   Peers verify `KeyID == Hash(SigAlgID || RawPubKey)` and reject stale epochs with `ERR_CAPABILITY_REVOKED (0x0011)`. Private Realm manifests support `(ActiveRootKeyID, NextRootKeyID)` for zero-downtime root rotation.
3. **Session MAC Key Derivation:** Both peers derive a 32-byte symmetric `SessionMacKey` from `TLS_Exporter` and the `HELLO` transcript hash using DST `verq-v1-flow-ack-mac` (`BLAKE3-MAC` for `0x0001`; `HMAC-SHA256` for FIPS `0x0002`) for nanosecond in-flight `FLOW_ACK` authentication.
4. **QUIC 0-RTT Restriction:** `SESSION_BIND (0x05)`, `FLOW_ACK (0x08)`, and `CHALLENGE_PROBE (0x0A)` are **STRICTLY FORBIDDEN** in QUIC 0-RTT early data. Receiving any of these in 0-RTT MUST immediately terminate the connection with `ERR_PROTOCOL_VIOLATION (0x0001)`. Only idempotent `QUOTE_REQ (0x03)` and `META_QUERY (0x09)` MAY ride in 0-RTT.

---

## 4. Binary Wire Framing Specification (11 Canonical Frames)

All frames on Control Stream `0` and Data Stream headers use the common envelope:
```text
FrameEnvelope = FrameType (u8) || Flags (u8) || PayloadLen (varint) || Payload ([u8; PayloadLen])
```
* `0x01–0x0B`: Mandatory Core Frames.
* `0x0C–0x7F`: Reserved Core Space — unknown IDs MUST terminate the connection with `ERR_PROTOCOL_VIOLATION (0x0001)`.
* `0x80–0xFF`: Extension Space — governed by the Section 1.1 Parity Rule (even = Critical, odd = Ignorable).

### 4.1 Control Stream (`Stream 0`, Bidirectional)

| ID | Frame Name | Payload Binary Layout (Strict Field Order) |
| :--- | :--- | :--- |
| `0x01` | `HELLO` | `ProtoVer (u16: 0x0001)` \| `MTI_Flags (u16)` \| `IntegrityProfiles (varint count + [u16])` \| `ReceiptPolicy (u8: 0=NONE, 1=AUDIT_ONLY, 2=SETTLEMENT_LINKED)` \| `MaxDataStreams (u16)` \| `SenderKeyID ([u8; 32])` \| `SettlementProfiles (varint count + [bytes])` \| `TLVs (varint count + [tlv])` *(W3C `traceparent` TLV `0x0101` is ignorable, disabled by default, and MUST NOT be emitted when `RealmID == [0u8; 32]`)* |
| `0x02` | `KEY_REGISTER` | `SigAlgID (u16: 0x0101=ML-DSA-65)` \| `RawPubKey (bytes)` \| `RevocationEpoch (u64)` \| `CapabilityChain (varint count + [bytes])` \| `TranscriptSig (bytes)` |
| `0x03` | `QUOTE_REQ` | `ReqID (varint)` \| `ContentID ([u8; 35])` \| `RangeCount (varint)` \| `[(StartSlice: varint, SliceCount: varint)]` \| `PreferredSettlement (bytes)` \| `MaxBidPerSlice (u128)` |
| `0x04` | `QUOTE_RES` | `ReqID (varint)` \| `QuoteID ([u8; 16])` \| `SettlementProfile (bytes)` \| `AskRatePerSlice (u128)` \| `InitialCreditWindowBytes (u32, default 262144)` \| `MaxCreditWindowBytes (u32, default 4194304)` \| `MinThroughputBps (u64)` \| `MaxSliceLatencyMs (u32)` \| `QuoteExpiryUnixMs (u64)` \| `DriverParams (bytes)` |
| `0x05` | `SESSION_BIND` | `Flags (bit 0: IS_RESUME)` \| `SessionID ([u8; 16])` \| `QuoteID ([u8; 16])` \| `LastKnownCumulativeUnits (u128, 0 if new)` \| `FundingProof (bytes)` \| `BindSig (bytes, ML-DSA-65 over DST verq-v1-session-bind + preceding fields)` *(Omitted when `SettlementProfile == none/v1` AND `ReceiptPolicy == NONE`)* |
| `0x06` | `BITFIELD` | `ContentID ([u8; 35])` \| `IntervalCount (varint)` \| `[(StartSlice: varint, RunLen: varint)]` *(Strictly sorted, non-overlapping RLE intervals; hard cap `65,536` bytes)* |
| `0x08` | `FLOW_ACK` | `Flags (bit 0: HAS_PQ_CHECKPOINT)` \| `SessionID ([u8; 16])` \| `CumulativeVerifiedSlices (u64)` \| `CumulativeUnits (u128)` \| `SessionMac ([u8; 32])` \| `DriverPayload (bytes)` \| `OptionalPqSig (bytes, ML-DSA-65 over DST verq-v1-flow-ack-sig + fields, present iff Flags & 0x01)` |
| `0x09` | `META_QUERY / RES` | `Flags (bit 0: 0=QUERY, 1=RES)` \| `QueryID (varint)` \| `Subject ([u8; 35])` \| `IssuerKeyIDs (varint count + [[u8; 32]])` \| `KindFilter (bytes)` \| `Envelopes (varint count + [bytes], each <= 16,384 B)` |
| `0x0B` | `ERROR / CLOSE` | `ErrorCode (u16)` \| `RefStreamOrReqID (varint)` \| `ReasonUTF8 (bytes, max 256 B)` |

### 4.2 Independent Data Streams (`Stream N`, Per-Range Multiplexed)

| ID | Frame Name | Payload Binary Layout & Streaming Semantics |
| :--- | :--- | :--- |
| `0x07` | `RANGE_OPEN` | `SessionID ([u8; 16])` \| `ContentID ([u8; 35])` \| `StartSlice (varint)` \| `SliceCount (varint)`. Immediately followed on the same stream by **range-amortized interleaved Merkle/Bao stream bytes** (~0.39% proof overhead). To abort a scrubbed seek or losing hedged race, the receiver issues native QUIC **`STOP_SENDING (ERR_RANGE_CANCELLED)`**; the sender resets cleanly with zero Head-of-Line impact on sibling streams. *(No separate `CANCEL_RANGE` frame exists.)* |
| `0x0A` | `CHALLENGE_PROBE` | `Flags (bit 0: 0=CHALLENGE, 1=RESPONSE)` \| `Nonce ([u8; 16])` \| `ContentID ([u8; 35])` \| `TargetSliceIdx (varint)` \| *(present iff `Flags & 0x01`)* `ProofNodes (bytes)` \| `SlicePayload (bytes, <= 16,384 B)`. Supports Lane B Pinning SLA Proof-of-Custody verification. |

*(Compatibility Note: When bridged over TCP/WSS via HTTP/2 or yamux in legacy environments, logical streams map to sub-streams with documented degraded cancellation latency due to TCP Head-of-Line queuing.)*

---

## 5. State Machine Invariants & Deterministic Error Registry

### 5.1 Pipelined AIMD Credit Window, Accounting & SLA Watchdog
1. **Bounded Host Exposure (`BoundedHostRisk`):** In `SETTLEMENT_LINKED` mode, the host tracks `UnpaidBytesInFlight`. It MUST pause `Stream N` writes whenever `UnpaidBytesInFlight >= ActiveCreditWindow`.
2. **AIMD Credit Scaling:** Unknown peers initialize `ActiveCreditWindow = InitialCreditWindowBytes` (`256 KiB`). Upon receiving a valid `FLOW_ACK` advancing acknowledged bytes by $\ge 50\%$ of the active window, the host increases `ActiveCreditWindow` additively (`+256 KiB`, capped at `MaxCreditWindowBytes`, default `4 MiB`). On timeout or partial acknowledgment, the host halves `ActiveCreditWindow` (floor `64 KiB`).
3. **Verify-Before-Ack (`VerifyBeforeAck`):** A receiver MUST NEVER emit a `FLOW_ACK` incrementing `CumulativeVerifiedSlices` for any 16 KiB slice whose `IntegrityProfile::verify_slice` has not returned `Ok(())`.
4. **Atomic Pricing Quantum (`MonotonicAccounting`):** Total owed units for `N` verified slices is strictly `N.saturating_mul(AskRatePerSlice)` (`u128`). The minimum billable quantum is 1 slice (16 KiB), ceiling-rounded for final trailing slices (`< 16 KiB`), eliminating floor-division rounding fraud.
5. **Session Resumption (`IS_RESUME`):** On mid-transfer disconnect or IP handoff, the client reconnects with `SESSION_BIND (Flags |= 0x01)` supplying `(SessionID, LastKnownCumulativeUnits, FundingProof)` so both peers reconcile from the exact last verified slice without double-paying.
6. **Tarpit / Slow-Loris Watchdog:** If a host fails to deliver the next verified slice within `MaxSliceLatencyMs` or falls below `MinThroughputBps` across two consecutive windows, the client MUST issue `STOP_SENDING (ERR_SLA_BREACH 0x0021)` on that Data Stream without advancing `FLOW_ACK`.

### 5.2 Deterministic Error Codes (`ERROR / CLOSE` & QUIC Stream Codes)

| Code | Name | Scope | Normative Behavior |
| :--- | :--- | :--- | :--- |
| `0x0000` | `NO_ERROR` | Conn / Stream | Clean graceful shutdown. |
| `0x0001` | `ERR_PROTOCOL_VIOLATION` | Connection | Unknown reserved frame (`0x0C–0x7F`), 0-RTT forbidden frame, or illegal state transition; close immediately. |
| `0x0002` | `ERR_MALFORMED_FRAME` | Connection | Non-minimal LEB128 varint, unsorted/overlapping RLE `BITFIELD`, or truncated payload. |
| `0x0003` | `ERR_UNSUPPORTED_CRITICAL` | Connection | Unknown even TLV `TypeID` or even extension frame (`0x80–0xFF`). |
| `0x0004` | `ERR_LIMIT_EXCEEDED` | Connection | Control frame `> 64 KiB`, `BITFIELD > 64 KiB`, `ReferrerEnvelope > 16 KiB`, or `MaxDataStreams` exceeded. |
| `0x0010` | `ERR_REALM_DENIED` | Connection | Invalid `RealmProof` or unauthorized Realm access. |
| `0x0011` | `ERR_CAPABILITY_REVOKED` | Connection | Capability token expired (>±60 s skew) or signed below responder `RevocationEpoch`. |
| `0x0012` | `ERR_SUITE_UNSUPPORTED` | Connection | No overlapping `IntegrityProfileID` (e.g., FIPS `0x0002` vs. `0x0001`-only peer) or unsupported PQ suite. |
| `0x0020` | `ERR_HASH_MISMATCH` | Stream / Conn | Slice failed `IntegrityProfile::verify_slice`; abort stream, do not advance `FLOW_ACK`, ban peer locally. |
| `0x0021` | `ERR_SLA_BREACH` | Data Stream | Host violated quoted `MaxSliceLatencyMs` or `MinThroughputBps`. |
| `0x0022` | `ERR_RANGE_CANCELLED` | Data Stream | Receiver aborted in-flight range (seek / hedged race); non-punitive. |
| `0x0030` | `ERR_QUOTE_EXPIRED` | Control | `QuoteExpiryUnixMs` elapsed prior to `SESSION_BIND`. |
| `0x0031` | `ERR_CREDIT_EXHAUSTED` | Control | Payer escrow/quota depleted or `FLOW_ACK` window timed out. |

---

## 6. Normative Rust Core Trait Contracts (`verq-core`)

To enforce strict Hexagonal Architecture and zero circular dependencies across the workspace (`verq-core`, `verq-crypto`, `verq-wire`, `verq-transport`, `verq-node`, `verq-wasm`, `verq-cli`), Layer 3 depends *exclusively* on these four pluggable traits:

```rust
#![forbid(unsafe_code)]

use core::future::Future;
use core::pin::Pin;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output T> + Send + 'a>>;
pub type Digest32 = [u8; 32];
pub type KeyId = [u8; 32];
pub type RealmId = [u8; 32];
pub type SessionId = [u8; 16];

pub const PROTOCOL_VERSION: u16 = 0x0001;
pub const ALPN_VERQ_V1: &[u8] = b"verq/1";
pub const SLICE_QUANTUM_BYTES: usize = 16_384;
pub const MAX_CONTROL_FRAME_BYTES: usize = 65_536;
pub const MAX_BITFIELD_BYTES: usize = 65_536;
pub const MAX_REFERRER_ENVELOPE_BYTES: usize = 16_384;
pub const MAX_CONCURRENT_DATA_STREAMS_CEILING: u16 = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum IntegrityProfileId {
    Blake3Bao4 = 0x0001,
    Sha256Merkle16k = 0x0002,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ObjectKind {
    RawBlob = 0x00,
    HashSeq = 0x01,
    StreamManifest = 0x02,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ContentId {
    pub profile: u16,
    pub kind: ObjectKind,
    pub digest: Digest32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ReceiptPolicy {
    None = 0x00,
    AuditOnly = 0x01,
    SettlementLinked = 0x02,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum ErrorCode {
    NoError = 0x0000,
    ProtocolViolation = 0x0001,
    MalformedFrame = 0x0002,
    UnsupportedCritical = 0x0003,
    LimitExceeded = 0x0004,
    RealmDenied = 0x0010,
    CapabilityRevoked = 0x0011,
    SuiteUnsupported = 0x0012,
    HashMismatch = 0x0020,
    SlaBreach = 0x0021,
    RangeCancelled = 0x0022,
    QuoteExpired = 0x0030,
    CreditExhausted = 0x0031,
}

/// Seam 1: Algorithm-Agile 16 KiB Merkle/Bao Stream Verification
pub trait IntegrityProfile: Send + Sync + 'static {
    fn profile_id(&self) -> u16;
    fn hash_bytes(&self, data: &[u8]) -> Digest32;

    /// Verifies a single 16 KiB slice (or final shorter slice) against `root`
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

/// Seam 2: Multiplexed Independent-Stream Transport (Iroh QUIC / WebTransport / PQ-mTLS)
pub trait TransportConnection: Send + Sync + 'static {
    type SendStream: Send + Unpin;
    type RecvStream: Send + Unpin;

    fn peer_key_id(&self) -> KeyId;
    fn is_early_data_0rtt(&self) -> bool;
    fn tls_exporter_secret(&self, label: &[u8], out: &mut [u8]) -> Result<(), TransportError>;
    fn open_data_stream(&self) -> BoxFuture<'_, Result<(Self::SendStream, Self::RecvStream), TransportError>>;
    fn accept_data_stream(&self) -> BoxFuture<'_, Result<(Self::SendStream, Self::RecvStream), TransportError>>;
    fn close(&self, error_code: ErrorCode, reason: &[u8]);
}

/// Seam 3: Opaque Economic Settlement (none/v1, direct-escrow/v1, clearinghouse/v1)
pub trait SettlementDriver: Send + Sync + 'static {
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

/// Seam 4: Pluggable Peer & Content Discovery (URI Hints / K8s-DNS / HTTP Router / DHT)
pub trait DiscoveryProvider: Send + Sync + 'static {
    fn resolve_providers<'a>(
        &'a self,
        realm_id: RealmId,
        content_id: ContentId,
        max_peers: usize,
    ) -> BoxFuture<'a, Result<Vec<PeerHint>, DiscoveryError>>;
}

#[derive(Debug, Clone)]
pub struct PeerHint {
    pub key_id: KeyId,
    pub addrs: Vec<String>,
    pub relay_url: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    #[error("merkle proof mismatch at slice {0}")]
    HashMismatch(u64),
    #[error("malformed proof encoding")]
    MalformedProof,
}

#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("stream reset with code {0:?}")]
    StreamReset(ErrorCode),
    #[error("transport io error: {0}")]
    Io(String),
}

#[derive(Debug, thiserror::Error)]
pub enum SettlementError {
    #[error("insufficient escrow or quota backing")]
    InsufficientFunds,
    #[error("invalid funding proof or signature")]
    InvalidProof,
}

#[derive(Debug, thiserror::Error)]
pub enum DiscoveryError {
    #[error("no providers found for content")]
    NotFound,
    #[error("discovery backend unavailable: {0}")]
    Backend(String),
}
```