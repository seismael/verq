# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-12-22

### Added
- **`verq-market/0.2` scaled pricing:** Added `QuoteBody` field `10` (`total_bytes >= 1`) and optional `RailOffer` field `4` (`rate_unit_slices >= 2` on `version == 2` paid offers) with overflow-free `u128` cumulative ceiling billing (`compute_scaled_cumulative_units`).
- **Payment-voucher-gated `SliceAck`:** Added optional `SliceAck` field `7` (`payment_voucher`), enforced non-empty on paid rails and omitted on free rails.
- **Host-side `x402` v2 EIP-3009 settlement:** Added `X402BuyerVoucherAdapter` (single deterministic per-session nonce) and async `X402HostVerifier` (`reqwest::Client` + `rustls`, no `blocking` client, 64-shard per-session voucher state, unilateral ghosting recovery via `settle_session_unilaterally`).
- **Verification & release suites:** Added `security_and_v02_gates.rs`, `adversarial_iroh_gates.rs`, `gen_negative_vectors.py`, `test_vectors_gate.py`, `vectors/SHA256SUMS.txt`, `vectors/negative/*.cbor`, `.github/workflows/verify-release.yml`, and ignored `5 GiB + 1 B` constant-RAM benchmark (`bench_5gib.rs`).

### Changed
- **Breaking wire baseline:** Removed unsigned sibling file-length fields from `ControlMessage::Quote`; `QuoteBody::from_cbor_value` now requires 10 fields and is **not** backward-compatible with pre-`total_bytes` `v0.1` quotes. Cross-host-restart `session_id` reuse is unsupported in `v0.2` (`.verq.resume` covers reconnects and same-host crashes).
- **TLS & session binding:** Bound `iroh::SecretKey` to `Ed25519Identity`, verified `RangeRequest.buyer_key_id` against `derive_key_id(conn.remote_id())`, locked `buyer_nonce` per session, and included `buyer_nonce` in `compute_slice_ack_mac`.
- **Host concurrency:** Released `shared.sessions` around voucher verification and settlement using `AckInFlightGuard`, `SettleInFlightGuard`, and monotonic re-checks.

### Fixed
- **Zero blind countersigning:** Validated incoming `Receipt`s against `PersistentHostSession`, last `SliceAck` MAC, settled `SettlementRef`, and `buyer_ack_sig` via `validate_receipt_against_session` before attaching `host_sig`.
- **Accounting & resume bounds:** Bounded `SliceAck` counters by `highest_sent_slice`, `total_bytes_sent`, and signed `Quote` ceilings (including Phase 3 defense-in-depth re-checks); rejected non-zero `start_slice` on vacant host sessions.

### Security — `verq-market/0.2` Hardening & Host-Side `x402` Settlement
- **Signed `QuoteBody.total_bytes` (Key `10`):** Added mandatory `total_bytes >= 1` inside signed `QuoteBody` so out-of-band `Quote`s and offline auditors verify exact full vs. partial transfers (`receipt.body.verified_range.end <= quote.body.total_bytes`).
- **Host-Side `x402` v2 EIP-3009 Settlement (`verq-node`):** Reversed settlement execution so buyers sign cumulative EIP-3009 authorizations on every paid `SliceAck` (fixed per-session 32-byte `nonce`, `value = cumulative_billable_units`) and the **host** verifies and executes `POST /verify` + `POST /settle`, including unilateral settlement recovery when a buyer ghosts mid-transfer.
- **Payment-Voucher-Gated Credit Release & `buyer_nonce`-Bound `SliceAck` MACs (`verq-market`):** Added optional `SliceAck` key `7: payment_voucher` (omitted on free rails, mandatory on paid rails) and bound `buyer_nonce` into `compute_slice_ack_mac`. Hosts now verify `payment_voucher` via `HostVoucherVerifier` before releasing `AimdCreditWindow` credit.
- **TLS 1.3 Peer Identity Binding & Zero Blind Countersigning:** Bound `IrohBuyer`'s `iroh::Endpoint` key directly to `Ed25519Identity::secret_seed_bytes()` so hosts authenticate `buyer_key_id` against `conn.remote_id()`, enforce `buyer_nonce` continuity, and run `validate_receipt_against_session` before countersigning `host_sig`.
- **Live `Quote.validity` Clock Check:** Added `verify_quote_live(..., now_ms)` for live session setup (offline auditing remains non-expiring).
- **Adversarial & Hardened Test Suites:** Added `crates/verq-market/tests/security_and_v02_gates.rs` (with shared `tests/common/mod.rs`) and `crates/verq-node/tests/adversarial_iroh_gates.rs`; regenerated all 5 Golden Test Vectors for the hardened wire format.

### Added — `verq-market/0.2` Scaled Sub-Cent Pricing & 5 GiB Release Benchmark
- **Scaled `RailOffer` Pricing (`verq-market/0.2`, backwards-compatible with `v0.1`):** Added optional `RailOffer` key `4: rate_unit_slices >= 2` (permitted only on `QuoteBody.version = 2` for paid offers; omitted when `1` or free). Enables exact `$0.01–$0.05/GiB` USDC pricing (`20000 / 65536` slices = `$0.02/GiB`).
- **Overflow-Free Cumulative Ceiling Billing (`verq-core`):** Added `compute_scaled_cumulative_units`, `SessionAccounting::new_scaled`, and `SessionAccounting::resume_scaled` using decomposed `u128` arithmetic guaranteed never to overflow for Tag 2 rates.
- **CLI Sub-Cent Pricing (`verq-cli`):** Added `--usd-per-gib` and `--rate-unit-slices` flags to `verq host`, backwards-compatible `HostTicket.rate_unit_slices`, and scaled schema reporting in `verq verify`.
- **5 GiB + 1 B Constant-RAM Release Benchmark (`verq-node/tests/bench_5gib.rs`):** Added ignored release benchmark using `memory-stats` to verify sustained `iroh` QUIC throughput, constant-RAM peak RSS ceiling (`<= 256 MiB` delta), and cold-start crash recovery at 50% with 8 KiB junk truncation.
- **v0.2 Golden Test Vector:** Added `vectors/gate5_v02_subcent_bundle.cbor` verified byte-for-byte in both Rust (`verq verify`) and Python (`conformance/python/verify_receipt.py`), plus canonical CBOR rejection tests in `five_gates.rs`.

### Added — Disk Streaming, `verq` CLI & Live x402 v2 EIP-3009 USDC Settlement
- **`crates/verq-cli` (`verq` binary):** Standalone CLI implementing `verq host`, `verq fetch` (free, local voucher, or live Base Sepolia/Mainnet x402 v2 USDC), and `verq verify` (offline canonical CBOR + optional `--file` 16 KiB Bao root check).
- **Multi-GB Disk Streaming & Crash Recovery (`verq-node`):** Added `BaoBlob::from_file` (streaming `outboard_post_order` with zero full-file RAM buffering), `HostConfig`/`IrohHost::spawn_with_config` (LAN/static or `iroh` N0 relays), and `IrohBuyer::fetch_verified_to_file` with persistent `.verq.resume` crash checkpoints and partial-tail truncation (`tests/disk_resume_gates.rs`).
- **Live x402 v2 HTTP Facilitator & EIP-3009 USDC (`verq-node/src/x402.rs`):** Added `X402FacilitatorAdapter` implementing real EIP-712 `TransferWithAuthorization` signing (`k256` + `tiny-keccak`), `POST /verify` + `POST /settle` HTTP calls, EIP-55 checksum formatting, signer recovery, fail-closed rejection handling, and `vectors/gate5_x402_sepolia_bundle.cbor` (`tests/x402_facilitator_gates.rs`).
- **`verq-market`:** Added `VerificationBundle::decode_canonical` and `MarketError::SettlementFailed`.
- **Governance (`AGENTS.md`):** Added mandatory production-grade standards (real implementations only, zero mocks in production, strict doc/architecture alignment on every approved change).

### Changed — End-to-End Refactor to `verq-market/0.1`
- **3-Crate Workspace:** Replaced the legacy 11-frame binary architecture with a lean, zero-leftover 3-crate workspace: `verq-core` (`#![no_std]`), `verq-market` (4-message canonical CBOR + native `bao-tree`), and `verq-node` (live `iroh 1.7` + `iroh-blobs 0.105` QUIC harness).
- **`verq-core`:** Absorbed `AimdCreditWindow`, `SessionAccounting`, and `VerifiedAckDelta` into `src/accounting.rs` (separating exact verified-byte credit release from slice-unit billing), keeping `#![no_std]` and zero `unsafe`.
- **`verq-market`:** Removed custom `merkle.rs` and switched directly to native 16 KiB BLAKE3 `bao-tree` (`BlockSize::from_chunk_log(4)`) with bit-for-bit root parity against `iroh_blobs::Hash`. Enforced persistent reconnect debt tracking (`MAX_UNACKED_RETRIES_PER_WINDOW = 2`), `Quote.validity` bounds, and real CBOR Tag 2 (`0xC2`) `u128` bignum parity.
- **`verq-node`:** Added live single-connection `iroh` QUIC multiplexing (`ALPN = "verq-market/0"`), shared `Connection::export_keying_material()` TLS exporter binding, persistent per-session host ledger across reconnects, and `TestnetSettlementHook` (`x402:eip155:84532:USDC`).
- **Canonical Docs:** Replaced obsolete v0 specification drafts with `docs/ARCHITECTURE.md` and `docs/MARKET_SPEC.md`, and updated `README.md`, `AGENTS.md`, `CONTRIBUTING.md`, `SECURITY.md`, GitHub templates, and CI.
- **Cross-Language Conformance:** Added `conformance/python/verify_receipt.py` verifying `vectors/gate5_bundle.cbor`, `vectors/gate5_tag2_bundle.cbor`, and `vectors/gate5_live_iroh_bundle.cbor`.

### Removed
- Dissolved `crates/verq-wire/` (obsolete 11-frame binary codec, LEB128 varints, and GREASE TLVs).
- Removed `crates/verq-core/src/traits.rs`, `crates/verq-core/src/dst.rs`, and `crates/verq-market/src/merkle.rs`.
- Removed obsolete docs (`docs/SPEC.md`, `docs/ADRS.md`, `docs/ECONOMICS_AND_SETTLEMENT.md`, `docs/INDEX.md`, `docs/ROADMAP.md`, `docs/SECURITY_MODEL.md`, `docs/VERIFICATION_PLAN.md`).
