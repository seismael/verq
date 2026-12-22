# VERQ Agent Governance & Engineering Contract (`AGENTS.md`)

This file is the single source of truth for AI coding agents and human contributors working in this repository.

---

## 1. Project Identity & Locked `v0.2` Hardened Scope

**VERQ** is a verify-before-pay bulk transfer protocol and CLI (`verq-market/0.2`, security-hardened baseline) bridging verified P2P streaming (`iroh` QUIC + `iroh-blobs`) and external payment rails (`none/v1`, `x402` v2, `MPP`, enterprise invoices). Treat **VERQ** as a proper name, not a backronym.

* **Canonical Docs:** `docs/ARCHITECTURE.md` (design rationale & capabilities) and `docs/MARKET_SPEC.md` (normative `verq-market/0.2` wire spec). Do **not** modify `docs/` or `AGENTS.md` unless explicitly approved/instructed by the user. Keep `docs/`, `README.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `AGENTS.md`, and CI strictly aligned on every approved change.
* **4-Crate Workspace:**
  * `crates/verq-core` — `#![no_std]` primitives (`ContentId`, `KeyId`, `SessionId`, `QuoteId`, `ErrorCode`), overflow-free `v0.2` cumulative ceiling billing (`compute_scaled_cumulative_units`), and deterministic accounting (`AimdCreditWindow`, `SessionAccounting`, `VerifiedAckDelta`).
  * `crates/verq-market` — Deterministic RFC 8949 §4.2.1 CBOR codec for `Quote` (`v1`/`v2`, signed key `10: total_bytes`, optional `RailOffer` key `4: rate_unit_slices`), `RangeRequest`, `SliceAck` (optional key `7: payment_voucher`), and `Receipt`; native 16 KiB BLAKE3 `bao-tree` proofs; Ed25519 signing; `buyer_nonce` + all-counter `SliceAck` MACs; `SettlementAdapter` & `HostVoucherVerifier` traits; live/offline `Quote` + `Receipt` verifiers; and strict `validate_receipt_against_session`.
  * `crates/verq-node` — Live `iroh 1.7` + `iroh-blobs 0.105` QUIC hoster (`IrohHost`) and constant-RAM disk-streaming buyer (`IrohBuyer::fetch_verified_to_file` + `.verq.resume`), TLS 1.3 identity binding via `iroh::SecretKey`, single-connection `Connection::export_keying_material()`, persistent reconnect debt tracking, buyer EIP-3009 cumulative voucher signing (`X402BuyerVoucherAdapter`), host-side Base Sepolia / Base Mainnet x402 v2 HTTP facilitator verification & settlement (`X402HostVerifier`, including unilateral ghosting recovery), and ignored `5 GiB + 1 B` release benchmark (`tests/bench_5gib.rs`).
  * `crates/verq-cli` — Standalone `verq` binary (`verq host`, `verq fetch`, `verq verify`) supporting `--usd-per-gib`, `--rate-unit-slices`, host-side `--facilitator-url` / `--facilitator-auth` / `--verify-first-voucher` / `--skip-verify`, buyer-side `--evm-key`, JSON `HostTicket`s, auto-resume, and offline receipt + `--file` Bao root checks.
* **Explicitly Out of Scope (Do Not Smuggle Back In):**
  * No custom 11-frame binary codec, no custom LEB128 varints, no GREASE TLVs, and no duplicate Merkle tree outside `bao-tree` (`iroh_blobs::Hash`).
  * No in-protocol discovery/DHT algorithms, reputation scoring, ad-network logic, or smart-contract escrows.
  * No false FIPS 140-3 or CNSA 2.0 claims on `verq-market`, `verq-node`, or `verq-cli` (which link non-FIPS `blake3`, `ed25519-dalek`, and `k256`). Reserved `SHA-256` (`0x0002`) / `SHA-384` (`0x0003`) + `ML-DSA` profiles belong strictly to a future dedicated compliance crate.

---

## 2. Frozen Version Taxonomy (Do Not Alter Wire Identifiers)

Never rename or bump frozen wire strings casually—doing so invalidates Golden Test Vectors across Rust and Python:

* **`verq-market/0.2`** — Market Vocabulary specification version.
* **`QuoteBody.version = 1 | 2`** — Wire schema discriminator (`1` = per-slice only; `2` = allows optional `RailOffer` key `4: rate_unit_slices >= 2`). Both carry signed key `10: total_bytes >= 1`.
* **`verq-market/0`** — Single-connection `iroh` QUIC ALPN.
* **Frozen DSTs:** `verq-market-v1-key-id`, `verq-market-v1-quote-sig`, `verq-market-v1-receipt-sig`, `verq-market-v1-slice-ack-mac`, `verq-market-v1-session-voucher`, `verq-x402-eip3009-session-nonce-v1`, and TLS exporter `EXPORTER-verq-market-v0` / `verq-market/0`.

---

## 3. Hard Code Quality, Safety & Git Discipline

1. **`#![forbid(unsafe_code)]`** across every crate and integration test in the workspace.
2. **Real implementations only — zero mocks in production code:** Runtime paths MUST use real transport, disk I/O, cryptography, and HTTP settlement. Loopback test servers belong strictly inside `tests/`.
3. **Zero placeholders:** `clippy::dbg_macro = "deny"`, `clippy::todo = "deny"`, `clippy::unimplemented = "deny"`, `missing_debug_implementations = "warn"`.
4. **Clean `#![no_std]` core:** Keep `crates/verq-core` compilable and tested with `--no-default-features`. Never commit scratch files (`TEMP.md`) or dead crates.
5. **Honest cryptographic boundaries:** Never add a dummy `fips-strict` feature to `verq-market`, `verq-node`, or `verq-cli`.
6. **Git commit & push discipline:** Commit focused Conventional Commit slices promptly once verified, and push completed milestones/major changes to `origin/main` after passing the mandatory suite below.

---

## 4. Non-Negotiable Protocol, Security & Settlement Invariants

Every PR and test suite MUST uphold all 12 invariants from `docs/MARKET_SPEC.md`:

1. **Deterministic CBOR Parity (RFC 8949 §4.2.1):** Strictly ascending integer map keys (`1, 2, ...`). Values `u128 > u64::MAX` MUST encode as minimal CBOR Tag 2 (`0xC2`) positive bignums. Rust (`ciborium`) and Python (`cbor2`) MUST produce byte-identical output.
2. **Signed `QuoteBody.total_bytes` (Key `10`) & Live Clock Check:** `QuoteBody` MUST commit to `total_bytes >= 1`; `total_slices` is derived deterministically (`ceil(total_bytes / 16384)`), with no unsigned lengths trusted on the wire. Offline verifiers enforce `not_after_ms >= not_before_ms` and `verified_range.end <= QuoteBody.total_bytes`; live session setup (`verify_quote_live` on buyer and initial `RangeRequest` on host) MUST enforce `not_before_ms <= unix_now_ms <= not_after_ms`.
3. **Canonical `RailOffer` Key `4` (`rate_unit_slices`) Rules:** Default `rate_unit_slices == 1` and free offers (`ask_rate == 0`) MUST omit key `4` (`InvalidCbor` if `0`, `1`, or present on free offers). `QuoteBody.version == 1` MUST reject key `4` (`InvalidField`); `version == 2` permits key `4 >= 2` on paid offers.
4. **Overflow-Free Cumulative Ceiling Billing:** Compute billable units strictly from cumulative slices via `compute_scaled_cumulative_units(s, R, D) = ceil((s * R) / D)` using decomposed `u128` arithmetic (zero overflow on Tag 2 rates, zero rounding drift across resumes, at least `1` unit for any non-empty paid transfer).
5. **TLS 1.3 Peer Identity Binding & Per-Session `buyer_nonce` Lock:** Both `IrohHost` and `IrohBuyer` bind `iroh::SecretKey` directly to their `Ed25519Identity` seed. Host MUST verify `RangeRequest.buyer_key_id == derive_key_id(0x0101, conn.remote_id())` and lock `(buyer_pubkey, buyer_key_id, buyer_nonce, selected_rail)` on the first request for `session_id`, rejecting any peer mismatch or `buyer_nonce` mutation on subsequent requests, acks, settlement, or receipt finalization. Buyer MUST verify `conn.remote_id() == expected_host_pubkey`.
6. **Verify-Before-Ack:** Buyers MUST verify every 16 KiB `bao-tree` slice (including exact unpadded trailing partial leaves) against `Quote.content_id` and signed `Quote.total_bytes` before advancing accounting, signing a payment voucher, writing to disk, or emitting `SliceAck`.
7. **Verified Bytes vs. Billable Slices Separation:** Credit released equals exact verified bytes acknowledged (a 1-byte trailing slice releases `1` byte, never `16_384`); billable units follow Invariant 4.
8. **`buyer_nonce`-Bound All-Counter `SliceAck` MAC & Payment-Voucher-Gated Credit:** `session_binding_mac` MUST cover `(session_id, content_id, buyer_nonce, cumulative_verified_slices, cumulative_verified_bytes, cumulative_billable_units)` keyed by `Connection::export_keying_material()`. `SliceAck` key `7` (`payment_voucher`) MUST be omitted when `billable_units == 0` and non-empty when `> 0`. Host MUST bound acknowledged counters by `highest_sent_slice`, `total_bytes_sent`, and signed `Quote` ceilings, stage accounting, release `shared.sessions` around async/blocking verification with `AckInFlightGuard`, and pass `HostVoucherVerifier::verify_voucher` / `X402HostVerifier::verify_voucher_async` **before** committing accounting state or calling `AimdCreditWindow::on_flow_ack` — any missing, underpaid, inflated, or forged voucher MUST leave credit locked.
9. **Bounded Host Exposure & Persistent Reconnect Debt:** Host MUST actively refuse (`credit_limit_exceeded`) any `RangeRequest` whose newly transmitted bytes exceed `AimdCreditWindow::available_credit_bytes()`. Reconnecting MUST NEVER reset `unpaid_bytes_in_flight`, `highest_sent_slice`, `buyer_nonce`, or `buyer_pubkey`; unacked retries are capped at `MAX_UNACKED_RETRIES_PER_WINDOW = 2` until a valid paid `SliceAck` advances verified slices.
10. **Exact Slice-Boundary Resume & Disk Checkpoints:** `resume_start = cumulative_verified_bytes` (never `+ 1`). Partial unverified mid-slice bytes MUST be discarded cleanly on QUIC severance, and `.verq.resume` MUST verify `(quote_id, content_id, rail, ask_rate, rate_unit_slices)`, truncate unverified trailing bytes on disk, and require the same TLS buyer identity on resume. Vacant host sessions MUST start at `start_slice == 0` (cross-host-restart `session_id` reuse is unsupported in `v0.2`).
11. **Host-Side `x402` v2 EIP-3009 Settlement & Ghosting Recovery:** Buyer signs cumulative EIP-3009 `ExactEvmPayload` vouchers using one deterministic per-session 32-byte nonce (`X402BuyerVoucherAdapter`). Host (`X402HostVerifier`, async `reqwest::Client` + `rustls`, 64-shard per-session state, no `blocking` client) verifies secp256k1 EIP-712 signer recovery, `to == pay_to`, `value >= required_units`, validity window, and single-nonce consistency before releasing credit, then executes one net `POST /verify` + `POST /settle` on `SettleSession` OR unilaterally via `IrohHost::settle_session_unilaterally` if the buyer ghosts mid-transfer. Facilitator rejections fail closed with zero receipt emitted.
12. **Zero Blind Countersigning & Body-Only Signature Preimages:** `Quote.host_sig` signs `DST_QUOTE_SIG || canonical_cbor(QuoteBody)`. `Receipt.buyer_ack_sig` (mandatory) and `Receipt.host_sig` (optional) sign `DST_RECEIPT_SIG || canonical_cbor(ReceiptBody)`. Before countersigning any `Receipt`, host MUST run `validate_receipt_against_session` verifying every `ReceiptBody` field against `PersistentHostSession`, last accepted `SliceAck` MAC, host-settled `SettlementRef`, `receipt.host_sig.is_none()`, and strict `buyer_ack_sig` against TLS-authenticated `buyer_pubkey`.

---

## 5. Test Layout & Mandatory Verification Suite (Run Before Every Commit)

Integration test suites:
* `crates/verq-market/tests/five_gates.rs` & `security_and_v02_gates.rs`
* `crates/verq-node/tests/live_iroh_gates.rs`, `adversarial_iroh_gates.rs`, `disk_resume_gates.rs`, `x402_facilitator_gates.rs`, and `bench_5gib.rs` (`#[ignore]`)

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo check -p verq-core --no-default-features
cargo test -p verq-core --no-default-features
cargo run -p verq-market --example export_gate5_vector

cargo run -p verq-cli -- verify vectors/gate5_bundle.cbor
cargo run -p verq-cli -- verify vectors/gate5_tag2_bundle.cbor
cargo run -p verq-cli -- verify vectors/gate5_v02_subcent_bundle.cbor
cargo run -p verq-cli -- verify vectors/gate5_live_iroh_bundle.cbor
cargo run -p verq-cli -- verify vectors/gate5_x402_sepolia_bundle.cbor

python conformance/python/verify_receipt.py vectors/gate5_bundle.cbor
python conformance/python/verify_receipt.py vectors/gate5_tag2_bundle.cbor
python conformance/python/verify_receipt.py vectors/gate5_v02_subcent_bundle.cbor
python conformance/python/verify_receipt.py vectors/gate5_live_iroh_bundle.cbor
python conformance/python/verify_receipt.py vectors/gate5_x402_sepolia_bundle.cbor
```

Release `5 GiB + 1 B` constant-RAM & crash-resume benchmark:

```powershell
cargo test --release -p verq-node --test bench_5gib -- --ignored --nocapture
```

