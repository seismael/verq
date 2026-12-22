# VERQ System Architecture & Design Rationale (`ARCHITECTURE.md`)

**Version:** `0.1` (Verified & Frozen from Live QUIC + Python Conformance Implementation)  
**Status:** Authoritative Architectural Reference

---

## 1. Executive Summary & Core Innovation

Data is an economic and operational asset that must be stored, replicated, and retrieved reliably across organizational and trust boundaries. Today, the bulk transfer ecosystem is split into disconnected halves:

* **Verified P2P streaming (`iroh-blobs`)** moves 16 KiB content-addressed chunks over QUIC at wire speed, but assumes every host serves bandwidth for free and emits no commercial or audit receipts.
* **Machine payment rails (`x402`, `MPP`, USDC channels, enterprise FinOps invoices)** settle programmatic value cleanly, but sit over centralized HTTP APIs with zero chunk-level verification against untrusted hosts.
* **Crypto storage networks & paid-CDN prototypes** hard-couple transport, verification, and payment to a single blockchain, native token, or vendor SDK.

**VERQ's innovation is a minimal, chain-agnostic, rail-agnostic Market Vocabulary (Layer 2)** that bridges verified bulk streaming and arbitrary payment rails using **4 canonical CBOR messages** (`Quote`, `RangeRequest`, `SliceAck`, `Receipt`) plus **deterministic credit-window and resume accounting**.

It enables two parties who have never met—and share no proprietary SDK—to exchange gigabyte-to-terabyte artifacts for **free (`ask = 0`)** or **paid (`ask > 0`)** while guaranteeing:

1. **Buyer economic safety:** Never pay for a corrupted byte (`Verify-Before-Ack` at 16 KiB granularity).
2. **Host economic safety:** Unpaid in-flight exposure is strictly bounded (`AimdCreditWindow`, e.g., `256 KiB` scaling to `4 MiB`) and survives reconnects.
3. **Deterministic resilience:** Hard mid-slice disconnects discard partial buffers and resume at the exact byte offset with zero double-counting or skipped bytes.
4. **Portable non-repudiable proof:** Every completed transfer yields an offline-verifiable `Receipt` signed by the buyer (`buyer_ack_sig`) and linked cryptographically to the host's signed `Quote` and settlement reference.

---

## 2. The Three-Layer Architecture

```text
+-----------------------------------------------------------------------------+
| LAYER 3 — APPLICATIONS & PROFILES (Out of Core Wire Spec)                   |
|   * AI Model / Weight Distribution CLI & Cluster Fetcher (v0.1 Primary)     |
|   * Multi-Cloud / Data-Center Audited Replication (s3-bridge, OTel sink)    |
|   * Rights-Cleared Metered Media Delivery                                   |
|   * Discovery Profiles (DHT, HTTP registry, static peers)                   |
|   * Reputation Profiles (accumulated Receipts, optional host bonds)         |
+-----------------------------------------------------------------------------+
| LAYER 2 — VERQ MARKET VOCABULARY (Owned & Standardized by VERQ)             |
|   * 4 Canonical CBOR Messages: Quote, RangeRequest, SliceAck, Receipt       |
|   * Accounting Engine: AimdCreditWindow + SessionAccounting (no_std)        |
|   * Offline Verifier: Quote + Receipt + Rail Math + Signature Verification  |
|   * Rail Registry: none/v1 | x402:<caip2>:<asset> | mpp:* | invoice:*       |
+-----------------------------------------------------------------------------+
| LAYER 1 — COMPOSABLE PLUMBING (Composed, Never Rebuilt)                     |
|   * v0.1 Transport: iroh 1.7 QUIC (single-connection ALPN "verq-market/0")  |
|   * v0.1 Integrity: iroh-blobs 0.105 (16 KiB BLAKE3 bao-tree, root parity)  |
|   * v0.1 Session Binding: QUIC Connection::export_keying_material()         |
|   * v0.1 Settlement: Cumulative off-chain vouchers -> 1 net tx per session  |
|   * v2 Reserved Seam: Raw quinn + rustls (aws-lc-rs FIPS/CNSA) + SHA-256/384|
+-----------------------------------------------------------------------------+
```

---

## 3. Why We Designed It This Way (Key Architectural Decisions)

Every constraint in VERQ v0.1 is the direct result of engineering audits and live implementation tests:

### Decision 1: 4 Canonical CBOR Messages Instead of an 11-Frame Custom Binary Protocol
* **Why:** Earlier drafts invented custom LEB128 varints, 11 bespoke frames, GREASE TLVs, and an explicit host-signed `CreditWindow` frame. Those added massive parser surface area and dead round-trips without adding security.
* **Result:** Only 4 wire messages (`Quote`, `RangeRequest`, `SliceAck`, `Receipt`) encoded in **Deterministic CBOR (RFC 8949 §4.2.1)** with integer keys. Any language with a standard CBOR library (`ciborium` in Rust, `cbor2` in Python) achieves bit-for-bit interoperability in ~150 lines of code and slots natively into **RFC 9942 (COSE Receipts)**.

### Decision 2: Single-Connection Multiplexing Over `iroh` (`ALPN = "verq-market/0"`)
* **Why:** Running a separate sidecar QUIC connection for receipts alongside a separate `iroh-blobs` connection produces two unrelated TLS handshakes and two unrelated exporter secrets—breaking session binding.
* **Result:** Control Stream `0` (`Quote`, `RangeRequest`, `SliceAck`, `Receipt`) and Data Streams `1..N` (`bao-tree` 16 KiB verified ranges) ride the **exact same `iroh::endpoint::Connection`**. Both endpoints derive an identical 32-byte `tls_exporter_secret` via `Connection::export_keying_material()`.

### Decision 3: Native `iroh_blobs::Hash` (`bao-tree` 16 KiB) Root Alignment
* **Why:** Maintaining a custom Merkle tree alongside `iroh-blobs` creates two incompatible content IDs for the exact same file.
* **Result:** `ContentId` (`IntegrityProfileId::Blake3Bao4 = 0x0001`) commits directly to `iroh_blobs::Hash` (`bao-tree` `BlockSize::from_chunk_log(4)`, 16 KiB leaves with exact unpadded trailing leaves). Any blob stored in `iroh-blobs` is immediately quotable and verifiable in VERQ with zero re-hashing.

### Decision 4: Mandatory `buyer_ack_sig` Over Canonical `ReceiptBody` + Symmetric MAC on `SliceAck`
* **Why:**
  * A seller-only receipt is infinitely forgeable (a malicious host can claim it served terabytes to innocent buyers). Making `buyer_ack_sig` mandatory proves beneficiary receipt and enables third-party offline verification using public keys alone.
  * Signing every in-flight `SliceAck` with an asymmetric signature wastes CPU/bandwidth; instead, `SliceAck` uses a fast keyed BLAKE3 MAC derived from `tls_exporter_secret` covering **all** cumulative counters (`session_id`, `content_id`, `slices`, `bytes`, `billable_units`) to defeat counter-rollback attacks.
  * Signing strictly over canonical `ReceiptBody` (never the outer `Receipt` wrapper) lets the host optionally countersign (`host_sig`) without altering the buyer's signed bytes.

### Decision 5: Separate Verified Bytes From Billable Slices
* **Why:** Releasing credit as `delta_slices * 16_384` over-credits the host window on any non-aligned file (e.g., `64 MiB + 1 byte`).
* **Result:**
  * `credit_release_bytes = delta(cumulative_verified_bytes)` (1-byte tail releases `1` byte).
  * `cumulative_billable_units = cumulative_verified_slices * ask_rate_per_slice`.
  * Per-rail `u128` pricing (`RailOffer`) supports 2-decimal fiat invoices, 6-decimal USDC, and 18-decimal EVM/FIL units without overflow.

### Decision 6: Persistent Reconnect Accounting & Bounded Unacked Retries
* **Why:** Resetting `unpaid_bytes_in_flight = 0` when a QUIC connection drops lets an attacker download 256 KiB, never ack, disconnect, reconnect, and steal an entire 5 GiB model for `$0`.
* **Result:** Hosts persist `AimdCreditWindow`, `SessionAccounting`, `highest_sent_slice`, and `unacked_retry_count` per `SessionId` across reconnects. Re-requesting unacked slices after a hard mid-slice drop is allowed up to `MAX_UNACKED_RETRIES_PER_WINDOW = 2`; requesting *new* slices past `highest_sent_slice` actively fails closed with `CreditLimitExceeded`.

### Decision 7: Cumulative Session Vouchers Instead of Per-Window On-Chain Settlements
* **Why:** Settling on-chain every 2 MiB on a 5 GiB download triggers 2,560 transactions, destroying latency and economics.
* **Result:** `SettlementAdapter` authorizes off-chain cumulative vouchers per verified window (zero on-chain tx per window) against a funded deposit cap (`x402 upto` or `MPP session`), executing **one** net settlement transaction at session close.

### Decision 8: Honest Cryptographic Boundaries (No Fake FIPS Claims)
* **Why:** `iroh`, `iroh-blobs`, `blake3`, and `ed25519-dalek` are optimal for high-speed decentralized data markets, but sit outside CMVP FIPS 140-3 validated module boundaries and do not satisfy CNSA 2.0 (`SHA-384` + `ML-KEM-1024` + `ML-DSA-87`).
* **Result:** VERQ v0.1 stays clean and honest on `iroh-blobs` + Ed25519 (`0x0101`) + BLAKE3 (`0x0001`). `ContentId` and `KeyId` reserve algorithm IDs (`0x0002` SHA-256, `0x0003` SHA-384, `ML-DSA-65`/`87`) so a future v2 compliance crate on raw `quinn` + `rustls(aws-lc-rs)` can plug into the exact same 4-message Layer 2 vocabulary without contaminating v0.1.

---

## 4. Proven Capabilities (Verified Across All 5 Gates)

| Capability | Verification Evidence |
| --- | --- |
| **Free (`ask = 0`) & Paid (`ask > 0`) Multi-Rail Quoting** | `QuoteBody.offers` supports `none/v1` and arbitrary `u128` paid rails simultaneously; offline verifier checks `Quote.validity`, `host_key_id`, and `host_sig`. |
| **16 KiB Verify-Before-Ack Streaming** | Live `iroh` QUIC tests prove corrupted slice `0` and corrupted final 1-byte trailing leaf both abort with `0` acks, `0` verified bytes, and `0` vouchers. |
| **Bounded Host Credit + Reconnect Exploit Defense** | Live QUIC tests prove active refusal (`credit_limit_exceeded`) when acks pause and prove hard QUIC reconnect cannot reset unpaid debt. |
| **Exact Mid-Slice Severance & Non-Aligned Resume** | Hard `conn.close()` at 8 KiB mid-slice on non-aligned blobs (`2 MiB + 1 B` / `64 MiB + 1 B`) discards partial buffers, rebinds to a fresh TLS exporter secret, and resumes at exact `cumulative_verified_bytes`. |
| **Single Net Session Settlement** | Multi-window transfers produce `N` off-chain voucher updates and exactly `1` net settlement transaction referenced in `Receipt.settlement_ref`. |
| **Cross-Language Byte-Identical Interoperability** | Independent Python `cbor2` verifier validates Rust-emitted `Quote`, `Receipt`, `ReceiptBody`, Ed25519 signatures, CBOR Tag 2 (`u128 > u64::MAX`) bignums, live `iroh` QUIC receipts, and x402 v2 Sepolia receipts byte-for-byte. |
| **Multi-GB Disk Streaming & Crash Recovery** | `BaoBlob::from_file` streams on-disk files via `outboard_post_order` without RAM buffering; `IrohBuyer::fetch_verified_to_file` persists `.verq.resume` checkpoints, truncates unverified trailing junk on restart, and resumes strictly at `cumulative_verified_bytes`. |
| **Live x402 v2 EIP-3009 USDC Settlement** | `X402FacilitatorAdapter` signs real EIP-712 `TransferWithAuthorization` messages (`k256` + `tiny-keccak`), executes `POST /verify` + `POST /settle` against an x402 v2 facilitator, embeds the 32-byte tx hash in `ReceiptBody.settlement_ref.reference`, and fails closed on rejection. |
| **Standalone `verq` CLI** | `crates/verq-cli` ships `verq host`, `verq fetch`, and `verq verify` (including offline `--file` 16 KiB Bao root verification) backed exclusively by real transport, disk I/O, and cryptographic paths. |

---

## 5. Supported User Stories (Layer 3 Applications)

### Story 1 — AI Model, LoRA & Dataset Distribution (Primary v0.1 Demand Wedge)
* **Scenario:** An AI developer, CI runner, or autonomous agent pulls a 5 GB–70 GB quantized model checkpoint without hitting centralized hub rate limits (`429`) or paying `$0.09/GB` hyperscaler egress.
* **How VERQ powers it:** Independent hosts (GPU clusters, bare-metal mirrors, community seeders) advertise `Quote`s at `ask = 0` (community) or `$0.01–$0.05/GB` (fast SLA-bound peers) on `x402:eip155:8453:USDC` or `mpp:session:*`. The buyer verifies every 16 KiB slice against `iroh_blobs::Hash`, pays only for verified bytes via a single session-close settlement, and archives the signed `Receipt` as provenance.

### Story 2 — Decentralized Cache-to-Earn Data Market
* **Scenario:** Data is hosted as a profitable asset across independent clusters. Operators cache high-demand blobs (datasets, software releases, archival packages) and set competitive per-slice asks to earn bandwidth revenue on demand.
* **How VERQ powers it:** Buyers query competing `Quote`s across hosts via a pluggable Discovery profile, route across free and paid peers by price/throughput/reputation, and generate portable mutually signed `Receipt`s that feed verifiable host reputation.

### Story 3 — Multi-Cloud & Data-Center Audited Bulk Sync
* **Scenario:** An engineering team replicates 100 GB+ snapshots, VM images, or database dumps across unstable WAN links between cloud VPCs or on-prem clusters, streaming verified audit records into SIEM/OpenTelemetry.
* **How VERQ powers it:** Uses `ask = 0` (`none/v1` or `invoice:*`). Dropping the WAN link mid-transfer resumes at the exact verified 16 KiB slice with zero double-counting, while offline-verifiable `Receipt`s prove exact byte ranges arrived intact.

### Story 4 — Private / Internal Artifact Distribution
* **Scenario:** An enterprise distributes internal ML checkpoints, build artifacts, and container layers across internal build farms without external payment rails or public discovery.
* **How VERQ powers it:** Static peer hints + `none/v1` (`ask = 0`) deliver high-speed QUIC verified transfers with exact resume and auditable delivery receipts.

### Story 5 — Rights-Cleared Metered Media Delivery (Layer 3 Application)
* **Scenario:** A content publisher, indie studio, or federated creator platform delivers rights-cleared HLS/DASH video segments via distributed hosts, funding bandwidth from settled subscriptions or compliant ad revenue.
* **How VERQ powers it:** The player requests segmented byte ranges via `RangeRequest`, verifies every 16 KiB chunk before playback, and settles verified host delivery via `MPP` sessions or delayed publisher payouts (`invoice:*`). *Note:* Content licensing, manifests, and ad anti-fraud belong strictly in Layer 3—VERQ stays neutral transport-market infrastructure.

### Story 6 — Regulated Audited Post-Quantum Bulk Transfer (Reserved v2 Compliance Profile)
* **Scenario:** Healthcare, banking, or defense contractors requiring FIPS 140-3 (`SHA-256` + `ML-DSA-65`) or CNSA 2.0 (`SHA-384` + `ML-KEM-1024` + `ML-DSA-87`) over static firewall-controlled endpoints without P2P relays.
* **How VERQ supports it cleanly in v2:** Reuse the exact same Layer 2 `verq-market` 4-message CBOR vocabulary and `verq-core` accounting engine, swap Layer 1 to raw `quinn` + `rustls(aws-lc-rs)` with reserved profiles `0x0002` / `0x0003`, and bind settlement to `invoice:*`.

---

## 6. Explicit Non-Goals (Permanent Boundaries)

* **Not a new transport or P2P network:** Compose `iroh` / `quinn`; never rebuild QUIC or UDP hole-punching.
* **Not a new blockchain, token, or smart-contract escrow:** Settlement is external and referenced opaquely via `SettlementRef`.
* **Not a mandatory discovery or reputation monopoly:** DHTs, HTTP registries, and reputation engines are swappable Layer 2/3 profiles.
* **Not in-protocol encryption at rest or DRM:** Callers encrypt sensitive data before hashing; `ContentId` commits to whatever opaque bytes are transferred.
