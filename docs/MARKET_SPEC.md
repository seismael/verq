# VERQ Market Vocabulary Specification (`verq-market/0.1`)

**Version:** `0.1`  
**ALPN (v0.1 `iroh` QUIC binding):** `verq-market/0`  
**Encoding:** Deterministic CBOR (RFC 8949 §4.2.1)  
**Conformance Reference:** `crates/verq-market`, `crates/verq-node`, `conformance/python/verify_receipt.py`

---

## 1. Scope

This specification defines the canonical wire encoding, cryptographic signing rules, accounting invariants, and rail identifier format for the **4 VERQ Market Vocabulary messages**:

1. `Quote`
2. `RangeRequest`
3. `SliceAck`
4. `Receipt`

Implementations are conformant if and only if they reproduce identical canonical CBOR bytes for all Golden Test Vectors under `vectors/` and enforce all invariants in Sections 4–7.

---

## 2. Encoding & Primitive Types

### 2.1 Deterministic CBOR Rules (RFC 8949 §4.2.1)
* All protocol structs encode as CBOR maps with **unsigned integer keys** (`1, 2, 3, ...`) serialized in **strictly ascending numerical order**.
* Duplicate keys, out-of-order keys, unknown keys, or trailing bytes after a decoded CBOR item MUST be rejected.
* Optional fields whose value is `None` MUST be omitted from the map (never encoded as `null`).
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
    * `0x0001` — `Blake3Bao4` (v0.1 mandatory: 16 KiB BLAKE3 `bao-tree` root equal to `iroh_blobs::Hash`).
    * `0x0002` — `Sha256Merkle16k` (reserved v2 FIPS 140-3).
    * `0x0003` — `Sha384Merkle16k` (reserved v2 CNSA 2.0).
  * `ObjectKind`: `0x01` (`RawBlob`).
* **`KeyId` (`bstr .size 32`):**
  ```text
  KeyId = BLAKE3("verq-market-v1-key-id" || u16_be(SigAlgID) || RawPubKey)
  ```
  * v0.1 `SigAlgID`: `0x0101` (`Ed25519`, 32-byte public key, 64-byte signature).
* **`SessionId`, `QuoteId`, `Nonce16`:** `bstr .size 16` (128-bit cryptographically random identifiers).
* **`Digest32`:** `bstr .size 32`.

---

## 3. Canonical Domain Separation Tags (DSTs)

All signatures and MACs use exact ASCII prefixes with no null terminators:

| Constant | ASCII Value | Purpose |
| --- | --- | --- |
| `DST_KEY_ID` | `"verq-market-v1-key-id"` | `KeyId` derivation |
| `DST_QUOTE_SIG` | `"verq-market-v1-quote-sig"` | `Quote.host_sig` preimage prefix |
| `DST_RECEIPT_SIG` | `"verq-market-v1-receipt-sig"` | `Receipt.buyer_ack_sig` & `Receipt.host_sig` preimage prefix |
| `DST_SLICE_ACK_MAC` | `"verq-market-v1-slice-ack-mac"` | Keyed BLAKE3 `SliceAck.session_binding_mac` prefix |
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
  1: version (uint = 1),
  2: quote_id (bstr .size 16),
  3: content_id (bstr .size 35),
  4: slice_size (uint = 16384),
  5: offers ([* RailOffer]),
  6: credit_window ({ 1: initial_bytes (u32), 2: max_bytes (u32) }),
  7: sla ({ 1: min_throughput_bps (u64), 2: max_latency_ms (u32) }),
  8: validity ({ 1: not_before_ms (u64), 2: not_after_ms (u64) }),
  9: host_key_id (bstr .size 32)
}

RailOffer = {
  1: rail (tstr),
  2: ask_rate_per_slice (u128),    ; 0 = free, >0 = atomic units per 16 KiB slice
  3: pay_to (bstr)                 ; rail-specific beneficiary address / account
}
```
**Validation Rules:**
* `version` MUST equal `1`; `slice_size` MUST equal `16384`.
* `validity.not_after_ms` MUST be greater than or equal to `validity.not_before_ms`.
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
**Validation Rules:**
* `quote_id` and `content_id` MUST match the active `Quote`; `selected_rail` MUST exist in `QuoteBody.offers`.
* `start_slice + slice_count` MUST NOT overflow `u64` and MUST NOT exceed `total_slices`.
* `start_slice` MUST be greater than or equal to the host's `cumulative_verified_slices` (already-acked slices are rejected).

### 4.3 Message 3 — `SliceAck`
```text
SliceAck = {
  1: session_id (bstr .size 16),
  2: content_id (bstr .size 35),
  3: cumulative_verified_slices (u64),
  4: cumulative_verified_bytes (u64),
  5: cumulative_billable_units (u128),
  6: session_binding_mac (bstr .size 32)
}
```
**MAC Computation (All Cumulative Counters Covered):**
```text
session_binding_mac = BLAKE3_KEYED(
    key = tls_exporter_secret (32 bytes from Connection::export_keying_material),
    msg = DST_SLICE_ACK_MAC
       || session_id (16 B)
       || content_id (35 B)
       || u64_be(cumulative_verified_slices)
       || u64_be(cumulative_verified_bytes)
       || u128_be(cumulative_billable_units)
)
```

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
**Offline Verification Rules (Must Check Both `Quote` and `Receipt`):**
1. Verify `Quote` (`host_key_id`, `host_sig`, `validity`, `version`, `slice_size`).
2. Confirm `ReceiptBody.quote_id == QuoteBody.quote_id` and `ReceiptBody.content_id == QuoteBody.content_id`.
3. Look up `ReceiptBody.settlement_ref.rail` in `QuoteBody.offers` (reject if absent).
4. Confirm `settlement_ref.amount == verified_slices * offer.ask_rate_per_slice`.
5. Confirm `verified_range.end >= verified_range.start` and `(end - start) == verified_bytes`.
6. Confirm physical slice-to-byte bounds: if `verified_slices == 0` then `verified_bytes == 0`; otherwise `(verified_slices - 1) * 16384 + 1 <= verified_bytes <= verified_slices * 16384`.
7. Verify mandatory `buyer_ack_sig` over `DST_RECEIPT_SIG || canonical_cbor(ReceiptBody)`.
8. If key `3` (`host_sig`) is present, verify `host_sig` over `DST_RECEIPT_SIG || canonical_cbor(ReceiptBody)`.

---

## 5. Normative Accounting, Credit-Window & Resume Invariants

1. **Verify-Before-Ack:** A buyer MUST verify every 16 KiB `bao-tree` slice in a received batch against `QuoteBody.content_id` before updating `cumulative_verified_slices`, updating `cumulative_verified_bytes`, authorizing a settlement voucher, or sending `SliceAck`.
2. **Verified Bytes vs. Billable Slices:**
   * `credit_release_bytes = new_verified_bytes - prev_verified_bytes` (exact payload bytes; a 1-byte tail releases `1` byte).
   * `cumulative_billable_units = cumulative_verified_slices * ask_rate_per_slice`.
3. **AIMD Credit Window Bounds:**
   * Default initial window: `262144` bytes (`256 KiB`), floor `65536` bytes (`64 KiB`), default ceiling `4194304` bytes (`4 MiB`), additive step `262144` bytes when `credit_release_bytes >= active_window_bytes / 2`, multiplicative halving on timeout/partial ack.
   * Host MUST enforce locally on `RangeRequest` acceptance:
     ```text
     unpaid_bytes_in_flight + newly_sent_bytes <= active_window_bytes
     ```
     Exceeding this bound MUST actively return `credit_limit_exceeded`.
4. **Reconnect Debt Persistence:**
   * Host persists `unpaid_bytes_in_flight`, `highest_sent_slice`, `unacked_retry_count`, and `SessionAccounting` per `SessionId` across QUIC reconnects.
   * Re-requesting unacked slices (`start_slice < highest_sent_slice`) consumes `unacked_retry_count` (hard-capped at `2` retries until a valid `SliceAck` advances `cumulative_verified_slices`) without resetting unpaid debt.
   * Requesting new slices past `highest_sent_slice` still charges against `unpaid_bytes_in_flight`.
5. **Exact Slice-Boundary Resume:**
   * `resume_start_byte = cumulative_verified_bytes` (no `+ 1`, never `max(verified_bytes, settled_bytes)`).
   * Any truncated mid-slice bytes received before connection severance MUST be discarded uncounted.

---

## 6. Single-Connection QUIC Binding (`verq-market/0`)

* Control messages travel on bidirectional Stream `0` framed as `u8(Tag) || u32_be(Len) || Payload` (max `1 MiB`).
* Verified `bao-tree` range responses travel on dedicated bidirectional Data Streams `1..N` opened by the host on the **same `iroh::endpoint::Connection`**, framed as `u64_be(start_slice) || u64_be(slice_count) || u32_be(bao_len) || EncodedBao` (max `32 MiB`).
* Both endpoints derive `tls_exporter_secret` from `Connection::export_keying_material(32, "EXPORTER-verq-market-v0", "verq-market/0")`. Reconnecting creates a fresh QUIC handshake and fresh `tls_exporter_secret`.

---

## 7. Canonical Rail Identifier Registry (`v0.1`)

| Rail Identifier Format | Semantics | Example |
| --- | --- | --- |
| `none/v1` | Free verified retrieval (`ask_rate_per_slice = 0`) | `none/v1` |
| `x402:<caip2-network>:<asset>` | x402 v2 cumulative `upto` / session settlement | `x402:eip155:8453:USDC`, `x402:eip155:84532:USDC`, `x402:eip155:421614:USDC` |
| `mpp:<intent>:<method>` | Machine Payments Protocol streaming session | `mpp:session:tempo-usd`, `mpp:charge:stripe` |
| `invoice:<namespace>` | Enterprise / FinOps / internal accounting settlement | `invoice:corp-2027-q1` |

---

## 8. Conformance & Golden Test Vectors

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

Required conformance vectors verified by `verq verify` and `conformance/python/verify_receipt.py`:

* `vectors/gate5_bundle.cbor` — Standard USDC pricing (`524289` bytes = 32 full + 1-byte tail, 1 net tx).
* `vectors/gate5_tag2_bundle.cbor` — CBOR Tag 2 (`0xC2`) positive bignum parity (`rate = u64::MAX + 42`, `amount = 55340232221128654971`).
* `vectors/gate5_live_iroh_bundle.cbor` — Live `iroh` + `iroh-blobs` QUIC transfer with shared TLS exporter binding (`1048577` bytes = 64 full + 1-byte tail, Base Sepolia `x402:eip155:84532:USDC`).
* `vectors/gate5_x402_sepolia_bundle.cbor` — Live `iroh` QUIC disk-backed transfer settled via x402 v2 HTTP facilitator (`/verify` + `/settle`) with real EIP-3009 secp256k1 signature recovery and 32-byte tx hash embedded in `ReceiptBody.settlement_ref.reference`.
