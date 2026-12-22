# VERQ System Architecture & Design Rationale (`ARCHITECTURE.md`)

**Version:** `0.2` (Security-Hardened Wire Baseline — Verified Across Live `iroh` QUIC, Host-Settled `x402` v2 Facilitator, `verq` CLI & Python Conformance)  
**Status:** Authoritative Architectural Reference

---

## 1. Executive Summary & Core Innovation

Data is an economic and operational asset that must be stored, replicated, and retrieved reliably across organizational and trust boundaries. Today, the bulk transfer ecosystem is split into disconnected halves:

* **Verified P2P streaming (`iroh-blobs`)** moves 16 KiB content-addressed chunks over QUIC at wire speed, but assumes every host serves bandwidth for free and emits no commercial or audit receipts.
* **Machine payment rails (`x402` v2, `MPP`, USDC channels, enterprise FinOps invoices)** settle programmatic value cleanly, but sit over centralized HTTP APIs with zero chunk-level verification against untrusted hosts.
* **Crypto storage networks & paid-CDN prototypes** hard-couple transport, verification, and payment to a single blockchain, native token, or vendor SDK.

**VERQ's innovation is a minimal, chain-agnostic, rail-agnostic Market Vocabulary (Layer 2)** that bridges verified bulk streaming and arbitrary payment rails using **4 canonical CBOR messages** (`Quote`, `RangeRequest`, `SliceAck`, `Receipt`), **overflow-free scaled billing** (`verq-market/0.2`), and **mutually enforceable credit-window, voucher, and receipt invariants**.

It enables two parties who have never met—and share no proprietary SDK—to exchange gigabyte-to-terabyte artifacts for **free (`ask = 0`)** or **paid (`ask > 0`, down to exact sub-cent/GiB USDC rates)** while guaranteeing:

1. **Buyer economic safety:** Never pay for a corrupted byte (`Verify-Before-Ack` at 16 KiB granularity against signed `QuoteBody.content_id` and signed `QuoteBody.total_bytes`).
2. **Host economic safety:** Unpaid in-flight exposure is strictly bounded (`AimdCreditWindow`, `256 KiB` scaling to `4 MiB`), credit releases **only** after cryptographic `payment_voucher` verification, debt persists across reconnects, and hosts can unilaterally settle verified vouchers if a buyer ghosts mid-transfer.
3. **Constant-RAM multi-GB resilience:** Disk-backed `bao-tree` streaming and `.verq.resume` checkpoints hold peak memory far below file size while recovering from hard mid-slice drops at the exact verified byte with zero double-counting, zero rounding drift, and TLS-authenticated anti-hijack protection.
4. **Non-repudiable, offline-verifiable proof:** Every completed transfer closes in one host-executed net settlement transaction (e.g., Base Sepolia `x402` v2 EIP-3009 USDC) and produces an offline-verifiable `Receipt` signed by the buyer (`buyer_ack_sig`) and countersigned by the host (`host_sig`) **only** after strict field-by-field validation against host session state.

---

## 2. The Three-Layer Architecture

| Layer | Responsibility | Components |
| :--- | :--- | :--- |
| **Layer 3 — Applications & CLI** *(Out of Core Wire Spec)* | End-user workflows, discovery, and routing | Standalone `verq` CLI (`host`, `fetch`, `verify` — `crates/verq-cli`), AI model & weight fetchers, multi-cloud audited replication, rights-cleared metered media, pluggable discovery (DHT, HTTP registries, JSON `HostTicket`s) & reputation |
| **Layer 2 — VERQ Market Vocabulary** *(Owned & Standardized, `v0.2`)* | Canonical commercial contract, billing math & security invariants | 4 Deterministic CBOR messages (`Quote` `v1`/`v2` with signed key `10: total_bytes`, `RangeRequest`, `SliceAck` with optional key `7: payment_voucher`, `Receipt`); `#![no_std]` `AimdCreditWindow` & `SessionAccounting`; overflow-free scaled billing `ceil(verified_slices * ask_rate / rate_unit_slices)`; `HostVoucherVerifier` & `validate_receipt_against_session`; offline `Quote`+`Receipt` verifier; Rail Registry (`none/v1`, `x402:*`, `mpp:*`, `invoice:*`) |
| **Layer 1 — Composable Plumbing** *(Composed, Never Rebuilt)* | Verified bulk transport, TLS binding & external settlement | `iroh 1.7` QUIC (single-connection ALPN `verq-market/0`, TLS 1.3 `SecretKey` bound to `Ed25519Identity`, `Connection::export_keying_material()`), `iroh-blobs 0.105` (disk-streamed 16 KiB BLAKE3 `bao-tree`), buyer EIP-3009 cumulative voucher signing (`X402BuyerVoucherAdapter`) & host-side `x402` v2 HTTP facilitator settlement (`X402HostVerifier`); reserved v2+ compliance seam on raw `quinn` + `rustls(aws-lc-rs)` + SHA-256/384 |

---

## 3. Key Architectural & Security Decisions

Every constraint in VERQ `v0.2` reflects an engineering audit or live integration measurement:

### Decision 1: 4 Canonical CBOR Messages with Signed `QuoteBody.total_bytes` (Key `10`)
* **Why:** Custom binary codecs add parser surface area without improving security, while carrying `total_bytes` outside the signed `Quote` prevents out-of-band `Quote` sharing (DHT/registries/`HostTicket`) from proving artifact length and prevents offline auditors from distinguishing full vs. partial receipts.
* **Result:** Only 4 wire messages (`Quote`, `RangeRequest`, `SliceAck`, `Receipt`) encoded in **Deterministic CBOR (RFC 8949 §4.2.1)** with strictly ascending integer keys. `QuoteBody` commits to `total_bytes >= 1` (key `10`), `total_slices` is derived deterministically (`ceil(total_bytes / 16384)`), no unsigned file lengths travel on the wire, and Rust (`ciborium`) and Python (`cbor2`) achieve byte-for-byte parity.

### Decision 2: `v0.2` Scaled `RailOffer` Pricing Precision (`rate_unit_slices`)
* **Why:** Pricing integer atomic units per single 16 KiB slice imposed a hard quantization floor for 6-decimal USDC (`1` unit/slice = `$0.065536/GiB`), making competitive `$0.01–$0.05/GiB` pricing unrepresentable.
* **Result:** `QuoteBody.version = 2` permits optional `RailOffer` key `4: rate_unit_slices >= 2` (omitted when `1` or when `ask_rate == 0`, and forbidden under `version = 1` so legacy parsers fail closed). Cumulative billing uses overflow-free `u128` **cumulative integer ceiling**:
  ```text
  U(s, R, D) = ceil((s * R) / D)
  ```
  * Setting `R = 20000`, `D = 65536` (`--usd-per-gib 0.02`) prices 5 GiB at `100,000` atomic units (`$0.100000`) and `10 MiB + 1 B` (`641` slices) at `196` atomic units (`$0.000196`).
  * Integer ceiling prevents `$0` micro-session free-riding and satisfies EIP-3009 (`value > 0`); computing strictly from cumulative slices guarantees zero rounding drift across resumes.

### Decision 3: Single-Connection QUIC Multiplexing & TLS 1.3 Peer Identity Binding
* **Why:** Separating control and data across two QUIC connections breaks TLS exporter session binding, and leaving `RangeRequest.buyer_key_id` unbound to the TLS peer identity lets attackers spoof arbitrary `buyer_key_id`s or hijack `.verq.resume` sessions.
* **Result:**
  * Control Stream `0` and Data Streams `1..N` ride the **exact same `iroh::endpoint::Connection`** (`ALPN = "verq-market/0"`), sharing one 32-byte `tls_exporter_secret` from `Connection::export_keying_material()`.
  * Both `IrohHost` and `IrohBuyer` initialize `iroh::SecretKey::from_bytes(&identity.secret_seed_bytes())`. The host verifies `RangeRequest.buyer_key_id == derive_key_id(0x0101, conn.remote_id())` on every request, locks `(buyer_pubkey, buyer_key_id, buyer_nonce, selected_rail)` per `SessionId`, and rejects any peer mismatch, `buyer_nonce` mutation, or expired `Quote` (`not_before_ms <= unix_now_ms <= not_after_ms`).

### Decision 4: Disk-Streamed Native `iroh_blobs::Hash` (`bao-tree` 16 KiB) Parity
* **Why:** Maintaining a custom Merkle tree alongside `iroh-blobs` creates conflicting hashes, and buffering multi-GB checkpoints in RAM makes 5 GiB–70 GiB model delivery impossible on edge or container nodes.
* **Result:** `ContentId` (`0x0001` `Blake3Bao4`) commits directly to `iroh_blobs::Hash` (`BlockSize::from_chunk_log(4)`). `BaoBlob::from_file` streams files into a compact post-order outboard (~4 MiB per GiB) and serves slice windows directly from `std::fs::File`, while `IrohBuyer::fetch_verified_to_file` streams verified slices to disk in O(1) RAM (`<= 256 MiB` RSS delta ceiling validated on `5 GiB + 1 B`).

### Decision 5: Payment-Voucher-Gated Credit Release & `buyer_nonce`-Bound `SliceAck` MACs
* **Why:** Releasing host credit on a `SliceAck` TLS-exporter MAC alone allows a malicious buyer to acknowledge windows and drain an entire multi-GB file while paying `$0`.
* **Result:**
  * `SliceAck.session_binding_mac` covers `(session_id, content_id, buyer_nonce, cumulative_verified_slices, cumulative_verified_bytes, cumulative_billable_units)` keyed by `tls_exporter_secret`.
  * Paid `SliceAck`s MUST attach a non-empty `payment_voucher` (key `7`; omitted on free rails).
  * `IrohHost` stages the accounting delta and verifies `payment_voucher` via `HostVoucherVerifier::verify_voucher` **before** committing accounting state or calling `AimdCreditWindow::on_flow_ack(...)`. Missing, underpaid, or forged vouchers fail closed (`payment_voucher_invalid`) with zero credit released.
  * Credit releases by exact `delta(cumulative_verified_bytes)` (a 1-byte tail releases `1` byte), and `PersistentHostSession` retains `unpaid_bytes_in_flight`, `highest_sent_slice`, and `unacked_retry_count` (`MAX_UNACKED_RETRIES_PER_WINDOW = 2`) across hard QUIC reconnects.

### Decision 6: Host-Side `x402` v2 EIP-3009 Settlement & Unilateral Ghosting Recovery
* **Why:** Executing `POST /settle` from the buyer process leaves the host unable to verify on-chain payment before countersigning and unable to collect payment if a buyer disconnects at 50%.
* **Result:**
  * On every paid `SliceAck`, `X402BuyerVoucherAdapter` signs a cumulative EIP-3009 `TransferWithAuthorization` (`ExactEvmPayload`) using **one deterministic 32-byte EIP-3009 nonce per `SessionId`**.
  * `X402HostVerifier` verifies the secp256k1 EIP-712 signature (`recover_eip3009_signer`), `to == pay_to`, `value >= required_units`, time window, and single-nonce consistency locally before releasing credit (with optional `verify_on_first_voucher` to check payer balance via `POST /verify` on window 1).
  * At session close (`SettleSession`) OR unilaterally (`IrohHost::settle_session_unilaterally`) if the buyer ghosts mid-transfer, the **host** submits the highest verified voucher to `POST /verify` + `POST /settle` (offloaded off Tokio worker threads) and embeds the returned 32-byte Ethereum tx hash into `SettlementRef`. Because all vouchers in the session share one EIP-3009 nonce, settling the final voucher permanently invalidates all earlier vouchers on-chain.

### Decision 7: Zero Blind Countersigning (`validate_receipt_against_session`)
* **Why:** Unconditionally countersigning buyer-presented `Receipt`s turns the host into a blind signing oracle capable of attesting to fabricated deliveries or inflated amounts.
* **Result:** `Receipt.buyer_ack_sig` (mandatory) and `Receipt.host_sig` (optional) sign strictly over `DST_RECEIPT_SIG || canonical_cbor(ReceiptBody)`. On `FinalizeReceipt`, `IrohHost` runs `validate_receipt_against_session` to verify `session_id`, TLS peer identity, `quote_id`, `content_id`, `buyer_nonce`, `verified_slices`, `verified_bytes`, `verified_range`, last accepted `SliceAck` MAC, host-settled `SettlementRef`, `receipt.host_sig.is_none()`, and strict `buyer_ack_sig` before countersigning `host_sig`.

### Decision 8: Honest Cryptographic Boundaries (No Fake FIPS Claims)
* **Why:** `iroh`, `iroh-blobs`, `blake3`, `ed25519-dalek`, and `k256` are optimal for permissionless paid retrieval markets, but sit outside CMVP FIPS 140-3 validated module boundaries and do not satisfy CNSA 2.0 (`SHA-384` + `ML-KEM-1024` + `ML-DSA-87`).
* **Result:** `verq-market`, `verq-node`, and `verq-cli` expose no misleading `fips-strict` feature. `ContentId` and `KeyId` reserve algorithm IDs (`0x0002` SHA-256, `0x0003` SHA-384, `ML-DSA-65`/`87`) so a future regulated compliance crate on raw `quinn` + `rustls(aws-lc-rs)` can plug into the same Layer 2 vocabulary cleanly.

---

## 4. Proven Capabilities (Verified Across CI, Adversarial Suites & Python Conformance)

| Capability | Verification Evidence |
| :--- | :--- |
| **Free (`ask = 0`), Paid (`v0.1`) & Exact Sub-Cent (`v0.2`) Quoting** | `five_gates.rs` + `security_and_v02_gates.rs` + `verq-core` unit tests verify `$0.02/GiB` (`20000 / 65536` slices -> `196` units for `10 MiB + 1 B`), `u128` overflow freedom, Tag 2 bignums, signed `total_bytes`, and canonical CBOR rejection rules. |
| **16 KiB Verify-Before-Ack Streaming** | Live `iroh` QUIC tests (`live_iroh_gates.rs`) prove corrupted slice `0` and corrupted final 1-byte trailing leaf abort with `0` acks, `0` verified bytes, and `0` voucher advancement. |
| **Adversarial Host Security Hardening** | `security_and_v02_gates.rs` + `adversarial_iroh_gates.rs` prove blind countersign refusal (unknown & inflated sessions), unpaid/underpaid/forged `SliceAck` voucher rejection with zero credit release, spoofed TLS `buyer_key_id` refusal, mid-session `buyer_nonce` mutation refusal, and expired `Quote` rejection on both buyer and host. |
| **Bounded Host Credit & Persistent Reconnect Debt** | `live_iroh_gates.rs` proves active `credit_limit_exceeded` refusal and proves hard QUIC reconnect cannot reset unpaid host debt. |
| **Exact Mid-Slice Severance & Anti-Hijack Disk Resume** | `live_iroh_gates.rs` (hard `conn.close()` at 8 KiB mid-slice) and `disk_resume_gates.rs` (cross-process crash, 4 KiB trailing junk truncation, TLS session-hijack rejection on `.verq.resume`, and `v0.2` sub-cent resume parity) prove exact byte-for-byte recovery. |
| **Host-Settled Base Sepolia `x402` v2 & Ghosting Recovery** | `x402_facilitator_gates.rs` executes a full `iroh` disk transfer with host-side `POST /verify` + `POST /settle`, single net settlement (`1` tx), fail-closed rejection on `insufficient_funds`, and unilateral host settlement collecting exact 50% payment after buyer ghosting. |
| **Multi-GB Constant-RAM Throughput Benchmark** | `crates/verq-node/tests/bench_5gib.rs` streams a `5 GiB + 1 B` on-disk file over live QUIC with host-verified vouchers, a forced 50% cold-start crash + 8 KiB junk injection + resume, asserting peak RSS delta stays under `256 MiB` (`memory-stats`) and verifying start, seam, and tail in O(1) RAM. |
| **Cross-Language Byte-Identical Interoperability** | Both `verq verify` (Rust `ciborium`) and `conformance/python/verify_receipt.py` (Python `cbor2`) validate all 5 Golden Test Vectors (`v0.1`, Tag 2, `v0.2` sub-cent, live `iroh`, and host-settled `x402` Base Sepolia) in CI. |

---

## 5. Supported User Stories (Layer 3 Applications)

### Story 1 — AI Model, LoRA & Dataset Distribution (Primary Demand Wedge)
* **Scenario:** An AI engineer, CI runner, or autonomous agent pulls a 5 GB–70 GB quantized checkpoint without hitting centralized hub `429` rate limits or paying `$0.09/GB` cloud egress.
* **How VERQ powers it:** Hosts run `verq host model.gguf --rail x402:eip155:84532:USDC --usd-per-gib 0.02 --pay-to 0x... --facilitator-url https://x402.org/facilitator` (or `--rail none/v1` for community mirrors). Buyers run `verq fetch`, verify every 16 KiB slice against `iroh_blobs::Hash`, survive mid-download drops via `.verq.resume`, attach cumulative EIP-3009 vouchers settled once net by the host, and verify receipts offline with `verq verify --file` or Python.

### Story 2 — Decentralized Cache-to-Earn Data Market
* **Scenario:** Operators treat popular datasets, model shards, and releases as hostable assets, setting competitive per-GiB asks to earn bandwidth revenue with bounded credit risk.
* **How VERQ powers it:** Buyers compare signed `Quote`s across competing hosts via pluggable Discovery profiles, stream verified bytes with payment-voucher-gated credit windows, and accumulate mutually signed `Receipt`s for portable host reputation.

### Story 3 — Multi-Cloud & Data-Center Audited Bulk Sync
* **Scenario:** Engineering teams replicate 100 GB+ snapshots, VM images, or database dumps across unstable WAN links while feeding verified audit records into SIEM/OpenTelemetry.
* **How VERQ powers it:** Uses `none/v1` or `invoice:*` (`ask = 0`). Dropping the WAN link mid-transfer resumes cleanly at the exact verified 16 KiB slice with zero double-counting, while offline-verifiable `Receipt`s prove exact byte delivery against signed `QuoteBody.total_bytes`.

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

