# VERQ System Architecture & Design Rationale (`ARCHITECTURE.md`)

**Version:** `0.2` (Verified from Live `iroh` QUIC, `x402` v2 Facilitator, `verq` CLI & Python Conformance)  
**Status:** Authoritative Architectural Reference

---

## 1. Executive Summary & Core Innovation

Data is an economic and operational asset that must be stored, replicated, and retrieved reliably across organizational and trust boundaries. Today, the bulk transfer ecosystem is split into disconnected halves:

* **Verified P2P streaming (`iroh-blobs`)** moves 16 KiB content-addressed chunks over QUIC at wire speed, but assumes every host serves bandwidth for free and emits no commercial or audit receipts.
* **Machine payment rails (`x402` v2, `MPP`, USDC channels, enterprise FinOps invoices)** settle programmatic value cleanly, but sit over centralized HTTP APIs with zero chunk-level verification against untrusted hosts.
* **Crypto storage networks & paid-CDN prototypes** hard-couple transport, verification, and payment to a single blockchain, native token, or vendor SDK.

**VERQ's innovation is a minimal, chain-agnostic, rail-agnostic Market Vocabulary (Layer 2)** that bridges verified bulk streaming and arbitrary payment rails using **4 canonical CBOR messages** (`Quote`, `RangeRequest`, `SliceAck`, `Receipt`), **overflow-free scaled billing** (`verq-market/0.2`), and **deterministic credit-window and resume accounting**.

It enables two parties who have never met—and share no proprietary SDK—to exchange gigabyte-to-terabyte artifacts for **free (`ask = 0`)** or **paid (`ask > 0`, down to exact sub-cent/GiB USDC rates)** while guaranteeing:

1. **Buyer economic safety:** Never pay for a corrupted byte (`Verify-Before-Ack` at 16 KiB granularity).
2. **Host economic safety:** Unpaid in-flight exposure is strictly bounded (`AimdCreditWindow`, `256 KiB` scaling to `4 MiB`) and persists across reconnects.
3. **Constant-RAM multi-GB resilience:** Disk-backed `bao-tree` streaming and `.verq.resume` checkpoints hold peak memory far below file size while recovering from hard mid-slice drops at the exact verified byte with zero double-counting or rounding drift.
4. **Single net settlement with offline-verifiable proof:** Every completed transfer closes in one net payment transaction (e.g., Base Sepolia `x402` v2 EIP-3009 USDC) and produces an offline-verifiable `Receipt` signed by the buyer (`buyer_ack_sig`) and cryptographically bound to the host's signed `Quote` and on-chain tx hash.

---

## 2. The Three-Layer Architecture

```text
+-----------------------------------------------------------------------------+
| LAYER 3 — APPLICATIONS & CLI (Out of Core Wire Spec)                        |
|   * Standalone `verq` CLI (`host`, `fetch`, `verify` — crates/verq-cli)     |
|   * AI Model / Weight Distribution & Cluster Fetchers (Primary Demand Wedge)|
|   * Multi-Cloud / Data-Center Audited Replication (s3-bridge, OTel sink)    |
|   * Rights-Cleared Metered Media Delivery                                   |
|   * Pluggable Discovery (DHT, HTTP registry, JSON HostTickets) & Reputation |
+-----------------------------------------------------------------------------+
| LAYER 2 — VERQ MARKET VOCABULARY (Owned & Standardized by VERQ, v0.2)       |
|   * 4 Canonical CBOR Messages: Quote (v1/v2), RangeRequest, SliceAck, Receipt|
|   * Accounting Engine: AimdCreditWindow + SessionAccounting (no_std)        |
|   * Scaled Billing: ceil(verified_slices * ask_rate / rate_unit_slices)     |
|   * Offline Verifier: Quote + Receipt + Rail Math + Ed25519 Verification    |
|   * Rail Registry: none/v1 | x402:<caip2>:<asset> | mpp:* | invoice:*       |
+-----------------------------------------------------------------------------+
| LAYER 1 — COMPOSABLE PLUMBING (Composed, Never Rebuilt)                     |
|   * Transport: iroh 1.7 QUIC (single-connection ALPN "verq-market/0")       |
|   * Integrity: iroh-blobs 0.105 (16 KiB BLAKE3 bao-tree, disk-streamed)     |
|   * Session Binding: QUIC Connection::export_keying_material()              |
|   * Settlement: Off-chain voucher tracking -> 1 net x402 v2 EIP-3009 tx     |
|   * Reserved Seam: Raw quinn + rustls (aws-lc-rs FIPS/CNSA) + SHA-256/384   |
+-----------------------------------------------------------------------------+
```

---

## 3. Why We Designed It This Way (Key Architectural Decisions)

Every constraint in VERQ `v0.2` reflects an engineering audit or live integration measurement:

### Decision 1: 4 Canonical CBOR Messages Instead of a Custom Binary Protocol
* **Why:** Custom binary codecs, LEB128 varints, and explicit host-signed `CreditWindow` wire messages add parser surface area and dead round-trips without improving security.
* **Result:** Only 4 wire messages (`Quote`, `RangeRequest`, `SliceAck`, `Receipt`) encoded in **Deterministic CBOR (RFC 8949 §4.2.1)** with strictly ascending integer keys. Rust (`ciborium`) and Python (`cbor2`) achieve byte-for-byte parity in ~150 lines of verification code and align natively with **RFC 9942 (COSE Receipts)**.

### Decision 2: `v0.2` Scaled `RailOffer` Pricing Precision (`rate_unit_slices`)
* **Why:** In `v0.1`, pricing integer atomic units per single 16 KiB slice imposed a hard quantization floor for 6-decimal USDC (`10^-6` USDC/unit): the smallest non-zero rate (`1` unit/slice) equaled `$0.065536/GiB` (`$0.061035/GB`), making competitive `$0.01–$0.05/GiB` pricing unrepresentable.
* **Result:** `QuoteBody.version = 2` permits optional `RailOffer` key `4: rate_unit_slices >= 2` (omitted when `1` or when `ask_rate == 0`, and forbidden under `version = 1` so legacy `v0.1` parsers fail closed). Cumulative billing uses overflow-free `u128` **cumulative integer ceiling**:
  ```text
  U(s, R, D) = ceil((s * R) / D)
  ```
  * Setting `R = 20000`, `D = 65536` (`--usd-per-gib 0.02`) prices 5 GiB at exactly `100,000` atomic units (`$0.100000`) and `10 MiB + 1 B` (`641` slices) at `196` atomic units (`$0.000196`).
  * Integer ceiling prevents `$0` micro-session free-riding and satisfies EIP-3009 (`value > 0`); computing strictly from cumulative slices guarantees zero rounding drift across mid-transfer resumes.

### Decision 3: Single-Connection Multiplexing Over `iroh` (`ALPN = "verq-market/0"`)
* **Why:** Separating control messages and blob data across two QUIC connections produces two unrelated TLS handshakes and breaks TLS exporter session binding.
* **Result:** Control Stream `0` (`Quote`, `RangeRequest`, `SliceAck`, `Receipt`) and Data Streams `1..N` (`bao-tree` 16 KiB verified ranges) ride the **exact same `iroh::endpoint::Connection`**, deriving one shared 32-byte `tls_exporter_secret` from `Connection::export_keying_material()`.

### Decision 4: Disk-Streamed Native `iroh_blobs::Hash` (`bao-tree` 16 KiB) Parity
* **Why:** Maintaining a custom Merkle tree alongside `iroh-blobs` creates conflicting content hashes, and loading multi-GB checkpoints into RAM makes 5 GiB–70 GiB model delivery impossible on edge or container nodes.
* **Result:** `ContentId` (`0x0001` `Blake3Bao4`) commits directly to `iroh_blobs::Hash` (`BlockSize::from_chunk_log(4)`). `BaoBlob::from_file` streams files into a compact post-order outboard (~4 MiB per GiB) and reads requested slice windows directly from `std::fs::File`, while `IrohBuyer::fetch_verified_to_file` streams verified slices directly to disk in O(1) RAM (`<= 256 MiB` RSS delta ceiling validated on `5 GiB + 1 B`).

### Decision 5: Mandatory `buyer_ack_sig` Over Canonical `ReceiptBody` + All-Counter `SliceAck` MAC
* **Why:** Seller-only receipts are infinitely forgeable; asymmetric signing on every in-flight `SliceAck` wastes CPU/bandwidth; signing outer wrappers breaks optional countersignatures.
* **Result:**
  * In-flight `SliceAck` authenticates via keyed BLAKE3 MAC (`tls_exporter_secret`) over **all** cumulative counters (`session_id`, `content_id`, `verified_slices`, `verified_bytes`, `billable_units`) to prevent counter-rollback attacks.
  * `Receipt.buyer_ack_sig` (mandatory) and `Receipt.host_sig` (optional) sign strictly over `DST_RECEIPT_SIG || canonical_cbor(ReceiptBody)`. Offline verifiers validate both the `Receipt` and its referenced `Quote` using public keys alone.

### Decision 6: Separate Verified Bytes From Billable Slices + Persistent Reconnect Debt
* **Why:** Releasing credit as `delta_slices * 16384` over-credits the host on trailing partial slices, and resetting `unpaid_bytes_in_flight = 0` on reconnect allows an attacker to steal unlimited data without sending acks.
* **Result:**
  * Credit releases by exact `delta(cumulative_verified_bytes)` (a 1-byte tail releases `1` byte).
  * `IrohHost` persists `AimdCreditWindow`, `SessionAccounting`, `highest_sent_slice`, and `unacked_retry_count` (`MAX_UNACKED_RETRIES_PER_WINDOW = 2`) per `SessionId` across hard QUIC reconnects.
  * `IrohBuyer::fetch_verified_to_file` persists `.verq.resume` (binding `quote_id`, `content_id`, `rail`, `ask_rate`, `rate_unit_slices`), truncates any unverified trailing disk bytes on restart, and resumes strictly at `cumulative_verified_bytes`.

### Decision 7: Live `x402` v2 EIP-3009 Single Net Settlement
* **Why:** Triggering an on-chain settlement every 2 MiB on a 5 GiB download causes 2,560 transactions, destroying latency and economics.
* **Result:** `X402FacilitatorAdapter` (`crates/verq-node/src/x402.rs`) tracks cumulative voucher headroom off-chain per verified window with zero HTTP overhead, then executes **one** gasless EIP-3009 `TransferWithAuthorization` EIP-712 signature (`k256` secp256k1 + `tiny-keccak`) against Base Sepolia (`eip155:84532`, USDC `0x036CbD53842c5426634e7929541eC2318f3dCF7e`) or Base Mainnet (`eip155:8453`, USDC `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`) via `POST /verify` and `POST /settle`. The returned 32-byte Ethereum transaction hash is embedded directly inside `ReceiptBody.settlement_ref.reference`, and any facilitator rejection fails closed with zero receipt emitted.

### Decision 8: Honest Cryptographic Boundaries (No Fake FIPS Claims)
* **Why:** `iroh`, `iroh-blobs`, `blake3`, `ed25519-dalek`, and `k256` are optimal for permissionless paid retrieval markets, but sit outside CMVP FIPS 140-3 validated module boundaries and do not satisfy CNSA 2.0 (`SHA-384` + `ML-KEM-1024` + `ML-DSA-87`).
* **Result:** `verq-market`, `verq-node`, and `verq-cli` expose no misleading `fips-strict` feature. `ContentId` and `KeyId` reserve algorithm IDs (`0x0002` SHA-256, `0x0003` SHA-384, `ML-DSA-65`/`87`) so a future regulated compliance crate on raw `quinn` + `rustls(aws-lc-rs)` can plug into the same Layer 2 vocabulary cleanly.

---

## 4. Proven Capabilities (Verified Across CI, Benchmarks & Python Conformance)

| Capability | Verification Evidence |
| :--- | :--- |
| **Free (`ask = 0`), Paid (`v0.1`) & Exact Sub-Cent (`v0.2`) Quoting** | `five_gates.rs` + `verq-core` unit tests verify `$0.02/GiB` (`20000 / 65536` slices -> `196` units for `10 MiB + 1 B`), `u128` overflow freedom, Tag 2 bignums, and canonical CBOR rejection of invalid key `4` (`0`, `1`, `v1`, or free offers). |
| **16 KiB Verify-Before-Ack Streaming** | Live `iroh` QUIC tests (`live_iroh_gates.rs`) prove corrupted slice `0` and corrupted final 1-byte trailing leaf abort with `0` acks, `0` verified bytes, and `0` voucher advancement. |
| **Bounded Host Credit + Reconnect Exploit Defense** | Live QUIC tests prove active refusal (`credit_limit_exceeded`) when acks pause and prove hard QUIC reconnect cannot reset unpaid debt. |
| **Exact Mid-Slice Severance & Cross-Process Disk Resume** | `live_iroh_gates.rs` (hard `conn.close()` at 8 KiB mid-slice) and `disk_resume_gates.rs` (cross-process crash + simulated 4 KiB unverified trailing junk truncation via `.verq.resume`) prove exact byte-for-byte recovery and zero double-count. |
| **Live Base Sepolia `x402` v2 HTTP Facilitator Settlement** | `x402_facilitator_gates.rs` executes a full `iroh` disk transfer through a real HTTP `/verify` + `/settle` facilitator with `k256` EIP-712 signer recovery, single net settlement (`1` verify, `1` settle), fail-closed rejection on `insufficient_funds`, and 32-byte tx hash embedding. |
| **Multi-GB Constant-RAM Throughput Benchmark** | `crates/verq-node/tests/bench_5gib.rs` streams a `5 GiB + 1 B` on-disk file over live QUIC with a forced 50% cold-start crash + 8 KiB junk injection + resume, asserting peak RSS delta stays under `256 MiB` (`memory-stats`) and verifying start, seam, and tail in O(1) RAM. |
| **Cross-Language Byte-Identical Interoperability** | Both `verq verify` (Rust `ciborium`) and `conformance/python/verify_receipt.py` (Python `cbor2`) validate all 5 Golden Test Vectors (`v0.1`, Tag 2, `v0.2` sub-cent, live `iroh`, and `x402` Base Sepolia) in CI. |

---

## 5. Supported User Stories (Layer 3 Applications)

### Story 1 — AI Model, LoRA & Dataset Distribution (Primary Demand Wedge)
* **Scenario:** An AI engineer, CI runner, or autonomous agent pulls a 5 GB–70 GB quantized checkpoint without hitting centralized hub `429` rate limits or paying `$0.09/GB` cloud egress.
* **How VERQ powers it:** Hosts run `verq host model.gguf --rail x402:eip155:84532:USDC --usd-per-gib 0.02 --pay-to 0x...` (or `--rail none/v1` for community mirrors). Buyers run `verq fetch`, verify every 16 KiB slice against `iroh_blobs::Hash`, survive mid-download drops via `.verq.resume`, settle once net via `x402` (or `MPP`), and verify receipts offline with `verq verify --file` or Python.

### Story 2 — Decentralized Cache-to-Earn Data Market
* **Scenario:** Operators treat popular datasets, model shards, and releases as hostable assets, setting competitive per-GiB asks to earn bandwidth revenue on demand.
* **How VERQ powers it:** Buyers compare signed `Quote`s across competing hosts via pluggable Discovery profiles, stream verified bytes with bounded risk, and accumulate mutually signed `Receipt`s for portable host reputation.

### Story 3 — Multi-Cloud & Data-Center Audited Bulk Sync
* **Scenario:** Engineering teams replicate 100 GB+ snapshots, VM images, or database dumps across unstable WAN links while feeding verified audit records into SIEM/OpenTelemetry.
* **How VERQ powers it:** Uses `none/v1` or `invoice:*` (`ask = 0`). Dropping the WAN link mid-transfer resumes cleanly at the exact verified 16 KiB slice with zero double-counting, while offline-verifiable `Receipt`s prove exact byte delivery.

### Story 4 — Private / Internal Artifact Distribution
* **Scenario:** An organization distributes internal ML checkpoints and build artifacts across build farms with verified streaming, exact crash resume, and zero external payment dependencies.
* **How VERQ powers it:** Direct LAN/static `verq host --bind 0.0.0.0:4433` + `none/v1` provides zero-setup verified bulk delivery.

### Story 5 — Rights-Cleared Metered Media Delivery (Layer 3 Application)
* **Scenario:** A content publisher or federated creator platform delivers rights-cleared HLS/DASH segments via distributed hosts, funding bandwidth from subscriptions or compliant ad revenue.
* **How VERQ powers it:** Players fetch verified segments via `RangeRequest`, check every 16 KiB slice prior to playback, and settle verified delivery via `MPP` sessions or publisher `invoice:*` rails. Content licensing, catalogs, and ad anti-fraud remain strictly in Layer 3.

### Story 6 — Regulated Audited Post-Quantum Bulk Transfer (Reserved Compliance Profile)
* **Scenario:** Healthcare, banking, or defense contractors requiring FIPS 140-3 (`SHA-256` + `ML-DSA-65`) or CNSA 2.0 (`SHA-384` + `ML-KEM-1024` + `ML-DSA-87`) over static firewall-controlled endpoints without P2P relays.
* **How VERQ supports it cleanly:** Reuse the identical Layer 2 `verq-market` 4-message CBOR vocabulary and `verq-core` accounting engine while plugging in a dedicated compliance Layer 1 crate on raw `quinn` + `rustls(aws-lc-rs)` using reserved profiles `0x0002` / `0x0003` and `invoice:*` settlement.

---

## 6. Explicit Non-Goals (Permanent Boundaries)

* **Not a new transport or P2P network:** Compose `iroh` / `quinn`; never rebuild QUIC or UDP hole-punching.
* **Not a new blockchain, token, or smart-contract escrow:** Settlement is external and referenced opaquely via `SettlementRef`.
* **Not a mandatory discovery or reputation monopoly:** DHTs, HTTP registries, `HostTicket` JSON files, and reputation engines are swappable Layer 2/3 profiles.
* **Not in-protocol encryption at rest or DRM:** Callers encrypt sensitive data before hashing; `ContentId` commits to whatever opaque bytes are transferred.
