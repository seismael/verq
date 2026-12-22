# VERQ Agent Governance & Engineering Contract (`AGENTS.md`)

This file is the single source of truth for AI coding agents and human contributors working in this repository.

---

## 1. Project Identity & Locked v0.1 Scope

**VERQ (`verq-market/0.1`)** is a standardized, rail-agnostic, wire-level **market vocabulary** for free (`ask = 0`) and paid (`ask > 0`) verifiable bulk data exchange.

* **Canonical Docs:** `docs/ARCHITECTURE.md` (why & what) and `docs/MARKET_SPEC.md` (normative wire spec). Do **not** modify `docs/` or `AGENTS.md` unless explicitly instructed by the user.
* **Active v0.1 Stack:**
  * **Layer 2 (Owned by VERQ):** 4 canonical CBOR messages (`Quote`, `RangeRequest`, `SliceAck`, `Receipt`), `AimdCreditWindow`, `SessionAccounting`, offline `Quote`+`Receipt` verification, and rail-agnostic `SettlementAdapter`.
  * **Layer 1 (Composed):** `iroh 1.7` + `iroh-blobs 0.105` (16 KiB BLAKE3 `bao-tree`) multiplexed over a single QUIC connection (`ALPN = "verq-market/0"`) sharing `Connection::export_keying_material()`.
  * **Settlement Rails:** `none/v1` (free default), `x402` cumulative vouchers (`upto`), `MPP` streaming sessions, and `invoice:*`.
* **Explicitly Out of v0.1 Scope (Do Not Smuggle Back In):**
  * No custom 11-frame binary codec, no custom LEB128 varints, no GREASE TLVs, no `verq-wire` crate.
  * No duplicate custom Merkle tree outside `bao-tree` (`iroh_blobs::Hash`).
  * No in-protocol discovery/DHT algorithms, reputation scoring, ad-network logic, or smart-contract escrows.
  * No false FIPS/CNSA claims on `verq-market` or `verq-node` (which link `blake3` and `ed25519-dalek`). Reserved `SHA-256` (`0x0002`) / `SHA-384` (`0x0003`) + `ML-DSA` + raw `quinn`/`aws-lc-rs` profiles belong strictly to a future v2 compliance crate.

---

## 2. Hard Code Quality & Safety Rules

1. **`#![forbid(unsafe_code)]`** across every crate in the workspace.
2. **Zero placeholders:** `clippy::dbg_macro = "deny"`, `clippy::todo = "deny"`, `clippy::unimplemented = "deny"`, `missing_debug_implementations = "warn"`.
3. **Complete files, clean workspace:** Never commit scratch files (`TEMP.md`) or dead crates. Keep `crates/verq-core` `#![no_std]` (zero heap allocation required).
4. **Honest cryptographic boundaries:** Never add a dummy `fips-strict` feature to any crate that links `blake3` or `ed25519-dalek`.

---

## 3. Non-Negotiable Protocol & Accounting Invariants

Every PR and test suite MUST uphold all 8 invariants from `docs/MARKET_SPEC.md`:

1. **Deterministic CBOR Parity (RFC 8949 §4.2.1):** Integer map keys in strictly ascending order (`1, 2, ...`). `u128` values exceeding `u64::MAX` MUST encode as minimal CBOR Tag 2 (`0xC2`) positive bignums. Rust (`ciborium`) and Python (`cbor2`) MUST produce identical bytes.
2. **Body-Only Signature Preimages:**
   * `Quote.host_sig` signs `DST_QUOTE_SIG || canonical_cbor(QuoteBody)`.
   * `Receipt.buyer_ack_sig` (mandatory) and `Receipt.host_sig` (optional) sign `DST_RECEIPT_SIG || canonical_cbor(ReceiptBody)`. Never sign outer wrappers.
3. **Mandatory Beneficiary Proof + Offline Quote Linkage:** A `Receipt` without `buyer_ack_sig` is invalid for settlement and reputation. Offline verifiers MUST validate the referenced `Quote` (`host_key_id`, `host_sig`, `not_after_ms >= not_before_ms`, matching `quote_id` and `content_id`, advertised `rail`, and `amount == verified_slices * ask_rate_per_slice`).
4. **Verify-Before-Ack:** Buyers MUST verify every 16 KiB `bao-tree` slice (including exact unpadded trailing partial leaves) against `Quote.content_id` before advancing accounting, authorizing a voucher, or sending `SliceAck`. Corrupted slice `0` or corrupted final partial slice MUST emit zero ack advancement.
5. **Verified Bytes vs. Billable Slices Separation:**
   * Credit released equals **exact verified bytes acknowledged** (a 1-byte tail releases `1` byte, never `16_384`).
   * Billable atomic units equal `verified_slices * ask_rate_per_slice`.
6. **Bounded Host Exposure & Reconnect Debt Persistence:**
   * Host MUST actively refuse (`CreditLimitExceeded`) any `RangeRequest` whose newly transmitted bytes would exceed `AimdCreditWindow::available_credit_bytes()`.
   * Reconnecting MUST NEVER reset `unpaid_bytes_in_flight` or `highest_sent_slice`. Unacked slice retries are capped at `MAX_UNACKED_RETRIES_PER_WINDOW = 2` until a valid `SliceAck` advances verified slices.
7. **Exact Slice-Boundary Resume:** `resume_start = cumulative_verified_bytes` (never `+ 1`, never `max(verified, settled)`). Any truncated mid-slice bytes MUST be discarded cleanly on QUIC severance.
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
python conformance/python/verify_receipt.py vectors/gate5_bundle.cbor
python conformance/python/verify_receipt.py vectors/gate5_tag2_bundle.cbor
python conformance/python/verify_receipt.py vectors/gate5_live_iroh_bundle.cbor
```
