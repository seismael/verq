# VERQ Market Vocabulary Specification (`verq-market/0.2`)

**Version:** `0.2` (security-hardened wire baseline)  
**ALPN (`iroh` QUIC binding):** `verq-market/0`  
**Encoding:** Deterministic CBOR (RFC 8949 §4.2.1)  
**Conformance Reference:** `crates/verq-core`, `crates/verq-market`, `crates/verq-node`, `crates/verq-cli`, `conformance/python/verify_receipt.py`

---

## 1. Scope

This specification defines the canonical wire encoding, cryptographic signing rules, TLS peer binding, payment-voucher-gated credit invariants, host-authoritative settlement and receipt validation, overflow-free scaled billing arithmetic, and rail identifier registry for the **4 VERQ Market Vocabulary messages**:

1. `Quote`
2. `RangeRequest`
3. `SliceAck`
4. `Receipt`

Implementations are conformant if and only if they reproduce byte-identical canonical CBOR for all 5 Golden Test Vectors under `vectors/` and enforce all invariants in Sections 4–8.

---

## 2. Encoding & Primitive Types

### 2.1 Deterministic CBOR Rules (RFC 8949 §4.2.1)
* All protocol structs encode as CBOR maps with **unsigned integer keys** (`1, 2, 3, ...`) serialized in **strictly ascending numerical order**.
* Duplicate keys, out-of-order keys, unknown keys, or trailing bytes after a decoded CBOR item MUST fail closed (`InvalidCbor`).
* Optional fields whose value is `None` or equal to their omitted canonical default (`RailOffer.rate_unit_slices == 1`) MUST be omitted from the map (never encoded as `null` or explicit default). Optional byte strings (`SliceAck.payment_voucher`) MUST be non-empty (`len >= 1`) when present.
* Unsigned 128-bit integers (`u128`):
  * Values `0 ..= u64::MAX` MUST encode as minimal CBOR major type `0` unsigned integers.
  * Values exceeding `u64::MAX` MUST encode as CBOR **Tag 2 (`0xC2`)** positive bignums containing a minimal big-endian byte string with no leading `0x00` bytes.

### 2.2 Fixed Primitives
* **`SLICE_QUANTUM_BYTES`:** `16384` (16 KiB). Non-final slices MUST be exactly `16384` bytes; the final slice of a blob MUST be `1..=16384` bytes and is hashed without zero-padding.
* **`ContentId` (`bstr .size 35`):**
  ```text
  ContentId = u16_be(IntegrityProfileID) || u8(ObjectKind) || RootDigest(32 bytes)
  ```
  * `IntegrityProfileID`:
    * `0x0001` — `Blake3Bao4` (mandatory: 16 KiB BLAKE3 `bao-tree` root equal to `iroh_blobs::Hash`).
    * `0x0002` — `Sha256Merkle16k` (reserved FIPS 140-3 profile).
    * `0x0003` — `Sha384Merkle16k` (reserved CNSA 2.0 profile).
  * `ObjectKind`: `0x01` (`RawBlob`).
* **`KeyId` (`bstr .size 32`):**
  ```text
  KeyId = BLAKE3("verq-market-v1-key-id" || u16_be(SigAlgID) || RawPubKey)
  ```
  * Active `SigAlgID`: `0x0101` (`Ed25519`, 32-byte public key, 64-byte signature).
* **`SessionId`, `QuoteId`, `Nonce16`:** `bstr .size 16` (128-bit cryptographically random identifiers).
* **`Digest32`:** `bstr .size 32`.

---

## 3. Canonical Domain Separation Tags (DSTs)

All signatures, MACs, and deterministic session derivations use exact ASCII prefixes with no null terminators:

| Constant | ASCII Value | Purpose |
| :--- | :--- | :--- |
| `DST_KEY_ID` | `"verq-market-v1-key-id"` | `KeyId` derivation |
| `DST_QUOTE_SIG` | `"verq-market-v1-quote-sig"` | `Quote.host_sig` preimage prefix |
| `DST_RECEIPT_SIG` | `"verq-market-v1-receipt-sig"` | `Receipt.buyer_ack_sig` & `Receipt.host_sig` preimage prefix |
| `DST_SLICE_ACK_MAC` | `"verq-market-v1-slice-ack-mac"` | Keyed BLAKE3 `SliceAck.session_binding_mac` prefix |
| `DST_SESSION_VOUCHER` | `"verq-market-v1-session-voucher"` | Ed25519 cumulative session-voucher signature prefix |
| `DST_EIP3009_SESSION_NONCE` | `"verq-x402-eip3009-session-nonce-v1"` | Deterministic per-session 32-byte EIP-3009 nonce derivation |
| `TLS_EXPORTER_LABEL` | `"EXPORTER-verq-market-v0"` | RFC 8446 / QUIC exporter label |
| `TLS_EXPORTER_CONTEXT` | `"verq-market/0"` | RFC 8446 / QUIC exporter context |

---

## 4. Canonical Wire Messages (CDDL-Style Map Schemas)

### 4.1 Message 1 — `Quote`

```text
Quote = {
  1: QuoteBody,
  2: host_sig (bstr)               ; Ed25519 over DST_QUOTE_SIG || cbor(QuoteBody)
}

QuoteBody = {
  1: version (uint = 1 | 2),       ; 1 = per-slice only, 2 = allows RailOffer key 4
  2: quote_id (bstr .size 16),
  3: content_id (bstr .size 35),
  4: slice_size (uint = 16384),
  5: offers ([* RailOffer]),
  6: credit_window ({ 1: initial_bytes (u32), 2: max_bytes (u32) }),
  7: sla ({ 1: min_throughput_bps (u64), 2: max_latency_ms (u32) }),
  8: validity ({ 1: not_before_ms (u64), 2: not_after_ms (u64) }),
  9: host_key_id (bstr .size 32),
  10: total_bytes (u64 >= 1)       ; Signed exact artifact length in bytes
}

RailOffer = {
  1: rail (tstr),
  2: ask_rate (u128),              ; 0 = free; >0 = atomic units per rate_unit_slices slices
  3: pay_to (bstr),                ; rail-specific beneficiary address / account
  ? 4: rate_unit_slices (u64 >= 2) ; OPTIONAL (version 2 only); defaults to 1 when omitted
}
```

**Schema & Validation Rules:**
* `version` MUST equal `1` or `2`; `slice_size` MUST equal `16384`; `total_bytes` MUST be `>= 1`.
* `total_slices` is derived deterministically as `ceil(total_bytes / 16384)`. No unsigned file length or slice count is trusted on the wire.
* `validity.not_after_ms` MUST be `>= validity.not_before_ms` (checked offline). Live session setup (`verify_quote_live` on the buyer and initial `RangeRequest` acceptance on the host) MUST enforce `not_before_ms <= unix_now_ms <= not_after_ms`.
* **Canonical `RailOffer` key `4` (`rate_unit_slices`) rules:**
  1. When `rate_unit_slices == 1`, key `4` MUST be omitted; decoding key `4` with value `0` or `1` MUST fail closed (`InvalidCbor`).
  2. When `ask_rate == 0` (free offer), key `4` MUST be omitted (`InvalidCbor` if present).
  3. When `QuoteBody.version == 1`, every `RailOffer` MUST omit key `4` (`InvalidField` if present).
  4. When `QuoteBody.version == 2`, paid offers (`ask_rate > 0`) MAY include key `4` with `u64 >= 2` (e.g., `65536` slices = `1 GiB` for exact `$0.01–$0.05/GiB` 6-decimal USDC quotes).
* `host_key_id` MUST equal `derive_key_id(0x0101, host_pubkey)` and `host_sig` MUST verify strictly over `DST_QUOTE_SIG || canonical_cbor(QuoteBody)`.

### 4.2 Message 2 — `RangeRequest`

```text
RangeRequest = {
  1: session_id (bstr .size 16),
  2: quote_id (bstr .size 16),
  3: content_id (bstr .size 35),
  4: start_slice (u64),
  5: slice_count (u64),            ; batched to fit active credit window; must be >= 1
  6: buyer_nonce (bstr .size 16),
  7: selected_rail (tstr),
  8: buyer_key_id (bstr .size 32)
}
```

**TLS Peer Binding & Session Lock Rules:**
* **TLS 1.3 Identity Binding:** Both host and buyer initialize their `iroh` QUIC `SecretKey` directly from their 32-byte Ed25519 identity seed. On every `RangeRequest`, the host MUST derive `expected = derive_key_id(0x0101, conn.remote_id())` and fail closed (`buyer_identity_mismatch`) if `req.buyer_key_id != expected`. Likewise, the buyer verifies `conn.remote_id() == expected_host_pubkey` before sending `GetQuote`.
* **Per-Session Nonce & Peer Lock:** On the first valid `RangeRequest` for `session_id`, the host binds `(buyer_pubkey, buyer_key_id, buyer_nonce, selected_rail)`. Any subsequent `RangeRequest`, `SliceAck`, `SettleSession`, or `FinalizeReceipt` for that `session_id` from a different TLS peer or with a mutated `buyer_nonce` MUST fail closed (`buyer_identity_mismatch` / `buyer_nonce_mismatch`).
* `quote_id` and `content_id` MUST match the active `Quote`; `selected_rail` MUST exist in `QuoteBody.offers`.
* `start_slice + slice_count` MUST NOT overflow `u64` and MUST NOT exceed `ceil(QuoteBody.total_bytes / 16384)`.
* `start_slice` MUST be `>=` the host's `cumulative_verified_slices`.

### 4.3 Message 3 — `SliceAck`

```text
SliceAck = {
  1: session_id (bstr .size 16),
  2: content_id (bstr .size 35),
  3: cumulative_verified_slices (u64),
  4: cumulative_verified_bytes (u64),
  5: cumulative_billable_units (u128),
  6: session_binding_mac (bstr .size 32),
  ? 7: payment_voucher (bstr .size >= 1)  ; Omitted when billable_units == 0; MANDATORY when > 0
}
```

**MAC Computation (`buyer_nonce` + All Cumulative Counters Covered):**
```text
session_binding_mac = BLAKE3_KEYED(
    key = tls_exporter_secret (32 bytes from Connection::export_keying_material),
    msg = DST_SLICE_ACK_MAC
       || session_id (16 B)
       || content_id (35 B)
       || buyer_nonce (16 B)
       || u64_be(cumulative_verified_slices)
       || u64_be(cumulative_verified_bytes)
       || u128_be(cumulative_billable_units)
)
```

**Payment-Voucher-Gated Credit Release:**
* When `cumulative_billable_units == 0`, key `7` (`payment_voucher`) MUST be omitted.
* When `cumulative_billable_units > 0`, key `7` MUST carry a non-empty rail-specific cumulative payment authorization paying `offer.pay_to` at least `cumulative_billable_units`.
* The host MUST validate TLS peer identity, `session_binding_mac`, a staged accounting delta, and `HostVoucherVerifier::verify_voucher` **before** committing accounting state or releasing `AimdCreditWindow` credit. Any rejection MUST return `payment_voucher_invalid` and leave host credit and accounting untouched.
* **Reference Voucher Encodings:**
  * *Ed25519 Signed Session Voucher (`112` bytes):* `payer_pubkey (32 B) || u128_be(amount) (16 B) || ed25519_sig (64 B)` signing `DST_SESSION_VOUCHER || u16_be(rail.len) || rail || u16_be(pay_to.len) || pay_to || session_id || u128_be(amount)`.
  * *x402 v2 EIP-3009 Voucher (UTF-8 JSON):* `ExactEvmPayload { signature, authorization }` signing `TransferWithAuthorization` with one deterministic per-session 32-byte nonce (`BLAKE3_KEYED(payer_key, DST_EIP3009_SESSION_NONCE || session_id)`).

### 4.4 Message 4 — `Receipt`

```text
Receipt = {
  1: ReceiptBody,
  2: buyer_ack_sig (bstr),         ; MANDATORY: Ed25519 over DST_RECEIPT_SIG || cbor(ReceiptBody)
  ? 3: host_sig (bstr)             ; OPTIONAL:  Ed25519 over DST_RECEIPT_SIG || cbor(ReceiptBody)
}

ReceiptBody = {
  1: session_id (bstr .size 16),
  2: quote_id (bstr .size 16),
  3: content_id (bstr .size 35),
  4: buyer_nonce (bstr .size 16),
  5: verified_slices (u64),
  6: verified_bytes (u64),
  7: verified_range ({ 1: start (u64), 2: end (u64) }),   ; half-open [start, end)
  8: session_binding_mac (bstr .size 32),                 ; correlation token from final SliceAck
  9: settlement_ref ({ 1: rail (tstr), 2: reference (bstr), 3: amount (u128) })
}
```

**Strict Host-Side Validation Before Countersigning (`FinalizeReceipt`):**
A host MUST NEVER blindly countersign an incoming `Receipt`. Before computing `host_sig` (key `3`), the host MUST verify against its own `PersistentHostSession` via `validate_receipt_against_session`:
1. `session_id` exists, belongs to the authenticated TLS peer (`conn.remote_id() == state.buyer_pubkey`), has `verified_slices >= 1`, and has already been settled by the host (`state.settled_ref` present).
2. `quote_id`, `content_id`, `buyer_nonce`, `verified_slices`, `verified_bytes`, `verified_range`, `session_binding_mac` (equal to the last accepted `SliceAck` MAC), and `settlement_ref` (equal to the host's settled `SettlementRef`) match field-for-field.
3. Incoming `receipt.host_sig` is `None`.
4. `verify_receipt_offline` succeeds strictly against `state.buyer_pubkey`.

**Offline Verification Rules (Must Check Both `Quote` and `Receipt`):**
1. Verify `Quote` (`version in {1, 2}`, `slice_size == 16384`, `total_bytes >= 1`, non-inverted `validity`, canonical `RailOffer` key `4` rules, `host_key_id`, and `host_sig`).
2. Confirm `ReceiptBody.quote_id == QuoteBody.quote_id` and `ReceiptBody.content_id == QuoteBody.content_id`.
3. Look up `ReceiptBody.settlement_ref.rail` in `QuoteBody.offers` (reject if absent).
4. Confirm `settlement_ref.amount == U(verified_slices, offer.ask_rate, offer.rate_unit_slices)` per Section 5.
5. Confirm `verified_range.end >= verified_range.start`, `(end - start) == verified_bytes`, and `verified_range.end <= QuoteBody.total_bytes`.
6. Confirm physical slice-to-byte bounds: if `verified_slices == 0` then `verified_bytes == 0`; otherwise `(verified_slices - 1) * 16384 + 1 <= verified_bytes <= verified_slices * 16384`.
7. Verify mandatory `buyer_ack_sig` over `DST_RECEIPT_SIG || canonical_cbor(ReceiptBody)`.
8. If key `3` (`host_sig`) is present, verify `host_sig` over `DST_RECEIPT_SIG || canonical_cbor(ReceiptBody)`.

---

## 5. Normative Scaled Billing Formula

For `s = cumulative_verified_slices` (`u64`), `R = ask_rate` (`u128`), and `D = rate_unit_slices` (`u64 >= 1`), cumulative billable atomic units MUST be computed strictly from cumulative slices using **overflow-free integer ceiling**:

```text
U(s, R, D) = 0                          if s == 0 or R == 0
           = ceil((s * R) / D)          otherwise
```

Decomposed `u128` evaluation (`#![no_std]`, zero overflow for all `u64`/`u128` inputs):
```text
d        = u128(D)
s        = u128(verified_slices)
q_r      = R / d
r_r      = R % d                        ; <= d - 1 <= 2^64 - 2
base     = s.saturating_mul(q_r)
rem_ceil = (s * r_r + (d - 1)) / d      ; <= 2^128 - 2^65 < u128::MAX
result   = base.saturating_add(rem_ceil)
```

---

## 6. Normative Accounting, Credit-Window & Host-Settlement Invariants

1. **Verify-Before-Ack:** A buyer MUST verify every 16 KiB `bao-tree` slice against `QuoteBody.content_id` and signed `QuoteBody.total_bytes` before advancing accounting, signing a payment voucher, writing to disk, or emitting `SliceAck`.
2. **Verified Bytes vs. Billable Slices:**
   * `credit_release_bytes = new_verified_bytes - prev_verified_bytes` (a 1-byte tail releases `1` byte).
   * `cumulative_billable_units = U(cumulative_verified_slices, ask_rate, rate_unit_slices)`.
3. **AIMD Credit Window & Voucher-Backed Exposure Cap:**
   * Default initial window `262144` bytes (`256 KiB`), floor `65536` bytes (`64 KiB`), ceiling `4194304` bytes (`4 MiB`), additive step `262144` bytes when `credit_release_bytes >= active_window_bytes / 2`.
   * Host enforces `unpaid_bytes_in_flight + newly_sent_bytes <= active_window_bytes` on `RangeRequest` and releases `unpaid_bytes_in_flight` **only** after `SliceAck.payment_voucher` passes cryptographic verification.
4. **Reconnect Debt Persistence:** Host persists `unpaid_bytes_in_flight`, `highest_sent_slice`, `unacked_retry_count` (hard-capped at `2`), `buyer_nonce`, `buyer_pubkey`, and latest verified voucher per `SessionId` across QUIC reconnects.
5. **Exact Slice-Boundary Resume:** `resume_start_byte = cumulative_verified_bytes`. Truncated mid-slice bytes MUST be discarded uncounted; `.verq.resume` checkpoints bind `(quote_id, content_id, rail, ask_rate, rate_unit_slices)` and require the same TLS buyer identity on resume. Vacant host sessions MUST start at `start_slice == 0` (cross-host-restart `session_id` reuse is unsupported in `v0.2`), and `SliceAck` counters MUST never exceed `highest_sent_slice`, `total_bytes_sent`, or signed `Quote` ceilings. Note: `verq-market/0.2` requires `QuoteBody` key `10` (`total_bytes >= 1`) and is a breaking schema bump relative to pre-`total_bytes` `v0.1` quotes.
6. **Host-Side `x402` v2 EIP-3009 Settlement & Ghosting Recovery:**
   * Buyer signs cumulative EIP-3009 vouchers (`ExactEvmPayload`) with one fixed per-session 32-byte nonce and attaches them to `SliceAck.payment_voucher`.
   * Host verifies secp256k1 EIP-712 signer recovery, `to == pay_to`, `value >= cumulative_billable_units`, validity window, and single-nonce consistency locally before releasing credit (and may enable `verify_on_first_voucher` to check payer balance via `POST /verify` on window 1).
   * At session close (`SettleSession`) OR unilaterally (`settle_session_unilaterally`) if the buyer disconnects mid-transfer, the host submits the highest verified voucher to `POST /verify` + `POST /settle`. Settling that single nonce marks `(from, nonce)` spent on-chain, preventing double-settlement of earlier vouchers.

---

## 7. Single-Connection QUIC Binding (`verq-market/0`)

* Control messages travel on bidirectional Stream `0` framed as `u8(Tag) || u32_be(Len) || Payload` (max `1 MiB`):
  * `0x01 GetQuote` -> `0x02 Quote(Quote)` (signed `Quote` only; no unsigned length fields).
  * `0x03 RangeRequest` -> `0x04 RangeAccepted` (followed by dedicated Data Stream `N`).
  * `0x05 SliceAck` -> `0x06 AckAccepted`.
  * `0x07 SettleSession` -> `0x08 SessionSettled(SettlementRef)`.
  * `0x09 FinalizeReceipt` -> `0x0A ReceiptCountersigned(Receipt)`.
  * `0x7F Error { code, message }`.
* Verified `bao-tree` ranges travel on dedicated Data Streams `1..N` on the **same `iroh::endpoint::Connection`**, framed as `u64_be(start_slice) || u64_be(slice_count) || u32_be(bao_len) || EncodedBao` (max `32 MiB`).
* Both endpoints derive `tls_exporter_secret` via `Connection::export_keying_material(32, "EXPORTER-verq-market-v0", "verq-market/0")`.

---

## 8. Canonical Rail Identifier Registry

| Rail Identifier Format | Semantics | Example |
| :--- | :--- | :--- |
| `none/v1` | Free verified retrieval (`ask_rate = 0`, key `4` & `payment_voucher` omitted) | `none/v1` |
| `x402:<caip2-network>:<asset>` | Host-settled x402 v2 EIP-3009 single-nonce cumulative vouchers | `x402:eip155:8453:USDC`, `x402:eip155:84532:USDC`, `x402:eip155:421614:USDC` |
| `mpp:<intent>:<method>` | Machine Payments Protocol streaming session | `mpp:session:tempo-usd`, `mpp:charge:stripe` |
| `invoice:<namespace>` | Enterprise / FinOps / internal accounting settlement | `invoice:corp-2027-q1` |

---

## 9. Conformance & Golden Test Vectors

Canonical `VerificationBundle` files under `vectors/` encode:
```text
VerificationBundle = {
  1: quote_cbor (bstr),
  2: receipt_cbor (bstr),
  3: receipt_body_cbor (bstr),
  4: host_pubkey (bstr .size 32),
  5: buyer_pubkey (bstr .size 32)
}
```

Required conformance vectors verified byte-for-byte by both `verq verify` (Rust `ciborium`) and `conformance/python/verify_receipt.py` (Python `cbor2`):

| Vector File | Quote Schema | Scenario & Key Assertions |
| :--- | :---: | :--- |
| `vectors/gate5_bundle.cbor` | `v1` | Standard USDC per-slice pricing (`total_bytes = 524289` = 32 full + 1-byte tail, rate `50/1`, amount `1650`, 1 host net tx). |
| `vectors/gate5_tag2_bundle.cbor` | `v1` | CBOR Tag 2 (`0xC2`) positive bignum parity (`total_bytes = 32769` = 3 slices, rate `u64::MAX + 42`, amount `55340232221128654971`). |
| `vectors/gate5_v02_subcent_bundle.cbor` | `v2` | Sub-cent/GB USDC pricing (`$0.02/GiB` = `20000 / 65536` slices on `total_bytes = 10485761` = 641 slices -> exact `196` atomic USDC units, 1 host net tx). |
| `vectors/gate5_live_iroh_bundle.cbor` | `v1` | Live `iroh` + `iroh-blobs` QUIC transfer with TLS-bound `buyer_key_id`, `buyer_nonce` MAC, signed `total_bytes = 1048577`, host-verified vouchers & host countersignature. |
| `vectors/gate5_x402_sepolia_bundle.cbor` | `v1` | Live `iroh` QUIC disk transfer with buyer EIP-3009 cumulative vouchers settled on host via Base Sepolia x402 v2 HTTP facilitator (`POST /verify` + `POST /settle`, 32-byte tx hash embedded in `settlement_ref.reference`). |

