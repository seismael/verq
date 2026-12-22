# VERQ Agent Governance & Engineering Contract (`AGENTS.md`)

This file is the single source of truth for AI coding agents and human contributors working in this repository.

---

## 1. Project Identity & Locked v0.1 Scope

**VERQ (`verq-market/0.2`)** is a standardized, rail-agnostic, wire-level **market vocabulary** for free (`ask = 0`) and paid (`ask > 0`, including exact sub-cent/GiB scaled rates) verifiable bulk data exchange.

* **Canonical Docs:** `docs/ARCHITECTURE.md` (why & what) and `docs/MARKET_SPEC.md` (normative wire spec). Keep `docs/`, `README.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, and `AGENTS.md` **strictly aligned** with every approved architectural, wire, CLI, or verification change—never leave stale crate lists, commands, or outdated behavior behind. Any breaking or normative change to `docs/` or `AGENTS.md` requires explicit user approval first.
* **Active v0.1 Workspace (4 Crates):**
  * `crates/verq-core` (`#![no_std]`): Domain primitives, error registry, overflow-free scaled billing (`compute_scaled_cumulative_units`), `AimdCreditWindow`, `SessionAccounting`, `VerifiedAckDelta`.
  * `crates/verq-market`: 4 canonical CBOR messages (`Quote` v1/v2 with optional `RailOffer` key `4: rate_unit_slices`, `RangeRequest`, `SliceAck`, `Receipt`), native 16 KiB BLAKE3 `bao-tree` verification, offline `Quote`+`Receipt` verification, and rail-agnostic `SettlementAdapter`.
  * `crates/verq-node`: Live `iroh 1.7` + `iroh-blobs 0.105` QUIC hoster and disk-streaming resumable buyer (`ALPN = "verq-market/0"`, `.verq.resume`), shared `Connection::export_keying_material()`, persistent reconnect ledger, live x402 v2 HTTP facilitator + EIP-3009 USDC settlement (`x402.rs`), and ignored `5 GiB + 1 B` release benchmark (`tests/bench_5gib.rs`).
  * `crates/verq-cli`: Standalone `verq` binary (`verq host` with `--usd-per-gib` / `--rate-unit-slices`, `verq fetch`, `verq verify`).
* **Explicitly Out of v0.1 Scope (Do Not Smuggle Back In):**
  * No custom 11-frame binary codec, no custom LEB128 varints, no GREASE TLVs, no `verq-wire` crate.
  * No duplicate custom Merkle tree outside `bao-tree` (`iroh_blobs::Hash`).
  * No in-protocol discovery/DHT algorithms, reputation scoring, ad-network logic, or smart-contract escrows.
  * No false FIPS/CNSA claims on `verq-market`, `verq-node`, or `verq-cli` (which link `blake3` and `ed25519-dalek`). Reserved `SHA-256` (`0x0002`) / `SHA-384` (`0x0003`) + `ML-DSA` + raw `quinn`/`aws-lc-rs` profiles belong strictly to a future v2 compliance crate.

---

## 2. Production-Grade Engineering Standards (MANDATORY)

1. **`#![forbid(unsafe_code)]`** across every crate in the workspace.
2. **Real Implementations Only — Zero Mocks in Production Code:**
   * All runtime paths MUST use real transport (`iroh` QUIC), real streaming disk I/O (`BaoBlob::from_file`, `fetch_verified_to_file`), real cryptographic verification (`bao-tree`, `ed25519-dalek`, `k256` EIP-712/EIP-3009), and real HTTP settlement (`X402FacilitatorAdapter`).
   * Never ship stubbed handlers, fake success responses, or placeholder logic inside library or CLI crates. Local loopback test servers (e.g., inside `tests/`) are permitted strictly to exercise real HTTP/QUIC wire serialization, signature recovery, and error paths deterministically in CI.
3. **Zero Placeholders & Strict Lints:** `clippy::dbg_macro = "deny"`, `clippy::todo = "deny"`, `clippy::unimplemented = "deny"`, `missing_debug_implementations = "warn"`, and `cargo clippy --workspace --all-targets -- -D warnings` MUST pass with zero warnings.
4. **Resilience, Reliability & Consistency:**
   * Handle every error explicitly (fail closed; never silently swallow or fabricate state).
   * Stream multi-GB payloads from/to disk in constant bounded memory; never buffer full files in RAM in production paths.
   * Persist crash-recovery state (`.verq.resume`) and host credit debt across disconnects and process restarts.
   * Validate all external inputs (CBOR canonical ordering, Tag 2 bignums, `Quote.validity`, physical 16 KiB slice bounds, EVM checksums/signatures, HTTP status/network/tx hash).
5. **Complete Files, Zero Leftovers:** Never commit scratch files (`TEMP.md`), dead crates, unused code, or stale docs. Keep `crates/verq-core` `#![no_std]` (zero heap allocation required).
6. **Honest Cryptographic Boundaries:** Never add a dummy `fips-strict` feature to any crate that links `blake3` or `ed25519-dalek`.
7. **End-to-End Verification & Doc Alignment Required:** Every change MUST be validated and tested end-to-end across Rust, `no_std`, live QUIC, CLI, and independent Python `cbor2` conformance before completion. For every approved architectural or feature change, update `docs/ARCHITECTURE.md`, `docs/MARKET_SPEC.md`, `README.md`, `CHANGELOG.md`, and CI in the same pass so documentation and implementation never drift.
8. **Git Commit & Push Discipline:**
   * Commit micro changes, fixes, and improvements promptly in focused, Conventional Commit slices once verified.
   * Once a new capability, milestone, or major refactor is finalized and passes the full verification suite, commit all changes and **push to `origin/main`**. Never leave verified milestone work sitting uncommitted locally.

---

## 3. Non-Negotiable Protocol & Accounting Invariants

Every PR and test suite MUST uphold all 8 invariants from `docs/MARKET_SPEC.md`:

1. **Deterministic CBOR Parity (RFC 8949 §4.2.1):** Integer map keys in strictly ascending order (`1, 2, ...`). `u128` values exceeding `u64::MAX` MUST encode as minimal CBOR Tag 2 (`0xC2`) positive bignums. Rust (`ciborium`) and Python (`cbor2`) MUST produce identical bytes.
2. **Body-Only Signature Preimages:**
   * `Quote.host_sig` signs `DST_QUOTE_SIG || canonical_cbor(QuoteBody)`.
   * `Receipt.buyer_ack_sig` (mandatory) and `Receipt.host_sig` (optional) sign `DST_RECEIPT_SIG || canonical_cbor(ReceiptBody)`. Never sign outer wrappers.
3. **Mandatory Beneficiary Proof + Offline Quote Linkage:** A `Receipt` without `buyer_ack_sig` is invalid for settlement and reputation. Offline verifiers MUST validate the referenced `Quote` (`version in {1, 2}`, canonical `RailOffer` key `4` rules, `host_key_id`, `host_sig`, `not_after_ms >= not_before_ms`, matching `quote_id` and `content_id`, advertised `rail`, and `amount == ceil(verified_slices * ask_rate / rate_unit_slices)`).
4. **Verify-Before-Ack:** Buyers MUST verify every 16 KiB `bao-tree` slice (including exact unpadded trailing partial leaves) against `Quote.content_id` before advancing accounting, authorizing a voucher, or sending `SliceAck`. Corrupted slice `0` or corrupted final partial slice MUST emit zero ack advancement.
5. **Verified Bytes vs. Billable Slices Separation:**
   * Credit released equals **exact verified bytes acknowledged** (a 1-byte tail releases `1` byte, never `16_384`).
   * Billable atomic units equal `ceil(verified_slices * ask_rate / rate_unit_slices)` (overflow-free `u128` cumulative ceiling; `rate_unit_slices = 1` omitted on wire in `v0.1` / `v1`).
6. **Bounded Host Exposure & Reconnect Debt Persistence:**
   * Host MUST actively refuse (`CreditLimitExceeded`) any `RangeRequest` whose newly transmitted bytes would exceed `AimdCreditWindow::available_credit_bytes()`.
   * Reconnecting MUST NEVER reset `unpaid_bytes_in_flight` or `highest_sent_slice`. Unacked slice retries are capped at `MAX_UNACKED_RETRIES_PER_WINDOW = 2` until a valid `SliceAck` advances verified slices.
7. **Exact Slice-Boundary Resume:** `resume_start = cumulative_verified_bytes` (never `+ 1`, never `max(verified, settled)`). Any truncated mid-slice bytes MUST be discarded cleanly on QUIC severance or process crash.
8. **All-Counter `SliceAck` MAC:** `session_binding_mac` MUST cover `(session_id, content_id, cumulative_verified_slices, cumulative_verified_bytes, cumulative_billable_units)` keyed by the single-connection QUIC `Connection::export_keying_material()` secret.

---

## 4. Mandatory Verification Suite (Run Before Every Commit)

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
