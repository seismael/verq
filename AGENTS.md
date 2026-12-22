# VERQ Agent Governance & Engineering Contract (`AGENTS.md`)

This file is the single source of truth for AI coding agents and human contributors working in this repository.

---

## 1. Project Identity & Locked `v0.2` Scope

**VERQ** is a verify-before-pay bulk transfer protocol and CLI (`verq-market/0.2`, backwards-compatible with `v0.1`) that sits between verified P2P streaming (`iroh` QUIC + `iroh-blobs`) and external payment rails (`none/v1`, `x402` v2, `MPP`, enterprise invoices). Treat **VERQ** as a proper name, not a forced backronym.

* **Canonical Docs:** `docs/ARCHITECTURE.md` (design rationale & capabilities) and `docs/MARKET_SPEC.md` (normative `verq-market/0.2` wire spec). Do **not** modify `docs/` or `AGENTS.md` unless explicitly approved/instructed by the user. Keep `docs/`, `README.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `AGENTS.md`, and CI strictly aligned on every approved change.
* **4-Crate Workspace:**
  * `crates/verq-core` — `#![no_std]` primitives (`ContentId`, `KeyId`, `SessionId`, `QuoteId`, `ErrorCode`), overflow-free `v0.2` cumulative ceiling billing (`compute_scaled_cumulative_units`), and deterministic accounting (`AimdCreditWindow`, `SessionAccounting`, `VerifiedAckDelta`).
  * `crates/verq-market` — Deterministic RFC 8949 §4.2.1 CBOR codec for `Quote` (`v1`/`v2`), `RangeRequest`, `SliceAck`, and `Receipt`; native 16 KiB BLAKE3 `bao-tree` verification; Ed25519 signing; all-counter `SliceAck` MACs; offline `Quote`+`Receipt` verifier; and `SettlementAdapter` traits.
  * `crates/verq-node` — Live `iroh 1.7` + `iroh-blobs 0.105` QUIC hoster (`IrohHost`), constant-RAM disk-streaming buyer (`IrohBuyer::fetch_verified_to_file` + `.verq.resume`), single-connection `Connection::export_keying_material()`, persistent reconnect debt tracking, live Base Sepolia / Base Mainnet `x402` v2 HTTP facilitator adapter (`X402FacilitatorAdapter`), and ignored `5 GiB + 1 B` release benchmark (`tests/bench_5gib.rs`).
  * `crates/verq-cli` — Standalone `verq` binary (`verq host`, `verq fetch`, `verq verify`) supporting `--usd-per-gib`, `--rate-unit-slices`, JSON `HostTicket`s, auto-resume, live `x402` settlement, and offline receipt + `--file` Bao root verification.
* **Explicitly Out of Scope (Do Not Smuggle Back In):**
  * No custom 11-frame binary codec, no custom LEB128 varints, no GREASE TLVs, and no duplicate custom Merkle tree outside `bao-tree` (`iroh_blobs::Hash`).
  * No in-protocol discovery/DHT algorithms, reputation scoring, ad-network logic, or smart-contract escrows.
  * No false FIPS 140-3 or CNSA 2.0 claims on `verq-market`, `verq-node`, or `verq-cli` (which link non-FIPS `blake3`, `ed25519-dalek`, and `k256`). Reserved `SHA-256` (`0x0002`) / `SHA-384` (`0x0003`) + `ML-DSA` profiles belong strictly to a future dedicated compliance crate.

---

## 2. Frozen Version Taxonomy (Do Not Alter Wire Identifiers)

To preserve backwards compatibility across all `v0.1` and `v0.2` Golden Test Vectors, never rename or bump frozen wire strings casually:

* **`verq-market/0.2`** — Market Vocabulary specification version.
* **`QuoteBody.version = 1 | 2`** — Wire schema discriminator (`1` = `v0.1` per-slice only; `2` = `v0.2` allowing optional `RailOffer` key `4: rate_unit_slices`).
* **`verq-market/0`** — Single-connection `iroh` QUIC ALPN (major `0` wire binding, shared across `0.1` and `0.2`).
* **`verq-market-v1-*`** — Frozen Domain Separation Tag family (`DST_KEY_ID`, `DST_QUOTE_SIG`, `DST_RECEIPT_SIG`, `DST_SLICE_ACK_MAC`) and `EXPORTER-verq-market-v0`. Kept at `v1` intentionally so key IDs and signatures stay compatible across `0.1` and `0.2`.

---

## 3. Hard Code Quality, Safety & Git Discipline

1. **`#![forbid(unsafe_code)]`** across every crate in the workspace.
2. **Real implementations only — zero mocks in production code:** Runtime paths MUST use real transport, disk I/O, cryptography, and HTTP settlement. Loopback test servers belong strictly inside `tests/`.
3. **Zero placeholders:** `clippy::dbg_macro = "deny"`, `clippy::todo = "deny"`, `clippy::unimplemented = "deny"`, `missing_debug_implementations = "warn"`.
4. **Complete files & clean workspace:** Never commit scratch files (`TEMP.md`) or dead crates. Keep `crates/verq-core` `#![no_std]` (`--no-default-features` must compile and pass unit tests).
5. **Honest cryptographic boundaries:** Never add a dummy `fips-strict` feature to `verq-market`, `verq-node`, or `verq-cli`.
6. **Git commit & push discipline:** Commit focused Conventional Commit slices promptly once verified, and push completed milestones/major changes to `origin/main` after passing the mandatory suite below.

---

## 4. Non-Negotiable Protocol, Billing & Settlement Invariants

Every PR and test suite MUST uphold all 10 invariants from `docs/MARKET_SPEC.md`:

1. **Deterministic CBOR Parity (RFC 8949 §4.2.1):** Strictly ascending integer map keys (`1, 2, ...`). Values `u128 > u64::MAX` MUST encode as minimal CBOR Tag 2 (`0xC2`) positive bignums. Rust (`ciborium`) and Python (`cbor2`) MUST produce byte-identical output.
2. **Canonical `v0.2` `RailOffer` Key `4` (`rate_unit_slices`) Rules:**
   * Default `rate_unit_slices == 1` MUST omit key `4`; decoding key `4` with value `0` or `1` MUST fail closed (`InvalidCbor`).
   * Free offers (`ask_rate == 0`) MUST use `rate_unit_slices = 1` (key `4` omitted).
   * `QuoteBody.version == 1` MUST reject any `RailOffer` with key `4` present (`InvalidField`).
   * `QuoteBody.version == 2` permits key `4` with `u64 >= 2` on paid offers (`ask_rate > 0`).
3. **Overflow-Free Cumulative Ceiling Billing:** Compute billable units strictly from cumulative slices via `compute_scaled_cumulative_units(s, R, D) = ceil((s * R) / D)` using decomposed `u128` arithmetic (zero overflow on Tag 2 rates, zero rounding drift across resumes, at least `1` unit for any non-empty paid transfer). `SettlementAdapter::authorize_voucher` MUST allow non-decreasing cumulative totals (`new_units >= highest_voucher_units`) when a small batch adds `0` marginal units.
4. **Body-Only Signature Preimages:** `Quote.host_sig` signs `DST_QUOTE_SIG || canonical_cbor(QuoteBody)`. `Receipt.buyer_ack_sig` (mandatory) and `Receipt.host_sig` (optional) sign `DST_RECEIPT_SIG || canonical_cbor(ReceiptBody)` — never the outer wrapper.
5. **Mandatory Beneficiary Proof + Offline Quote Linkage:** No `Receipt` is valid without `buyer_ack_sig`. Offline verifiers MUST validate the referenced `Quote` (`version in {1, 2}`, `slice_size == 16384`, `not_after_ms >= not_before_ms`, canonical `RailOffer` rules, `host_key_id`, `host_sig`, matching `quote_id`/`content_id`, advertised `rail`, and exact scaled amount).
6. **Verify-Before-Ack:** Buyers MUST verify every 16 KiB `bao-tree` slice (including exact unpadded trailing partial leaves) against `Quote.content_id` (`iroh_blobs::Hash`) before advancing accounting, authorizing a voucher, writing to disk, or emitting `SliceAck`.
7. **Verified Bytes vs. Billable Slices Separation:** Credit released equals exact verified bytes acknowledged (a 1-byte trailing slice releases `1` byte, never `16_384`); billable units follow Invariant 3.
8. **Bounded Host Exposure & Persistent Reconnect Debt:** Host MUST actively refuse (`CreditLimitExceeded`) any `RangeRequest` whose newly transmitted bytes exceed `AimdCreditWindow::available_credit_bytes()`. Reconnecting MUST NEVER reset `unpaid_bytes_in_flight` or `highest_sent_slice`; unacked retries are capped at `MAX_UNACKED_RETRIES_PER_WINDOW = 2` until a valid `SliceAck` advances verified slices.
9. **Exact Slice-Boundary Resume & Disk Checkpoints:** `resume_start = cumulative_verified_bytes` (never `+ 1`, never `max(verified, settled)`). Partial unverified mid-slice bytes MUST be discarded cleanly on QUIC severance, and `.verq.resume` MUST verify `(quote_id, content_id, rail, ask_rate, rate_unit_slices)` and truncate unverified trailing bytes on disk.
10. **All-Counter `SliceAck` MAC & Live `x402` v2 Safety:** `session_binding_mac` MUST cover `(session_id, content_id, cumulative_verified_slices, cumulative_verified_bytes, cumulative_billable_units)` keyed by `Connection::export_keying_material()`. `X402FacilitatorAdapter` MUST offload blocking HTTP calls off Tokio worker threads, execute a single net `POST /verify` + `POST /settle` at session close, fail closed on facilitator rejection, and embed the 32-byte on-chain tx hash in `settlement_ref.reference`.

---

## 5. Mandatory Verification Suite (Run Before Every Commit)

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

Optional release performance & constant-RAM gate (`5 GiB + 1 B` on-disk fixture):

```powershell
cargo test --release -p verq-node --test bench_5gib -- --ignored --nocapture
```
