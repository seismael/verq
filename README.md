# VERQ — Verifiable Exchange & Retrieval Market Protocol (`verq-market/0.1`)

**VERQ** defines a minimal, rail-agnostic, wire-level **market vocabulary** that sits between existing verified bulk-streaming transports (`iroh-blobs` over QUIC) and existing payment rails (`none/v1`, `x402`, `MPP`, enterprise invoices).

> **One-sentence definition:** VERQ lets any independent host and any independent buyer—who have never met and share no proprietary SDK—transact content-addressed bulk data for free (`ask = 0`) or paid (`ask > 0`) with 16 KiB verify-before-ack streaming, bounded host credit exposure, exact mid-file resume, and offline-verifiable cryptographic delivery receipts.

---

## Why VERQ Exists

Existing infrastructure already solves transport and payment independently, but leaves the **host-to-buyer commercial contract** unstandardized:

* **Transport & verified streaming (`iroh` + `iroh-blobs`):** Moves 16 KiB BLAKE3 `bao-tree` verified chunks over QUIC with NAT traversal, but has zero quoting, pricing, credit-risk control, or receipt semantics.
* **Payment rails (`x402`, `MPP`, USDC, corporate invoices):** Settle real money at machine speed, but assume a trusted HTTP server and provide no per-16 KiB verified-delivery guarantees against untrusted multi-peer hosts.
* **Siloed paid-CDN prototypes:** Couple pricing, receipts, and transport to a single blockchain, utility token, or proprietary SDK.

**VERQ does not rebuild QUIC, hashing, or payment rails.** It standardizes the **4-message canonical CBOR market layer** connecting them so independent implementations (Rust, Python, Go, TypeScript) interoperate byte-for-byte.

---

## Architecture at a Glance

```text
+-------------------------------------------------------------------------+
| LAYER 3 — APPLICATIONS (Built by you or third parties)                  |
|   AI Model & Weight Fetcher | Multi-Cloud Sync | Rights-Cleared Video   |
|   Dataset Marketplace | Internal Audited Artifact Distribution          |
+-------------------------------------------------------------------------+
| LAYER 2 — VERQ MARKET VOCABULARY (Standardized by VERQ)                 |
|   4 Canonical CBOR Messages: Quote | RangeRequest | SliceAck | Receipt  |
|   Normative Invariants: AIMD CreditWindow | Verified-Bytes Accounting   |
|   Pluggable Profiles: Rail Registry | Discovery | Reputation            |
+-------------------------------------------------------------------------+
| LAYER 1 — COMPOSABLE PLUMBING (Not Rebuilt)                             |
|   v0.1 Default: iroh QUIC + iroh-blobs (16 KiB BLAKE3 bao-tree)         |
|   Payment Rails: none/v1 (free) | x402 upto | MPP sessions | invoice:*  |
|   v2 Reserved:  Raw quinn + rustls (aws-lc-rs FIPS/CNSA) + SHA-256/384  |
+-------------------------------------------------------------------------+
```

---

## Workspace Structure

| Crate / Path | Role |
| --- | --- |
| `crates/verq-core` | `#![no_std]` domain primitives (`ContentId`, `KeyId`, `SessionId`, `QuoteId`, `ErrorCode`) and deterministic accounting state machine (`AimdCreditWindow`, `SessionAccounting`, `VerifiedAckDelta`). |
| `crates/verq-market` | Canonical RFC 8949 CBOR codec for the 4 messages (`Quote`, `RangeRequest`, `SliceAck`, `Receipt`), native 16 KiB BLAKE3 `bao-tree` verification, Ed25519 signing/verification, `SliceAck` all-counter MACs, offline `Quote`+`Receipt` verifier, and `SettlementAdapter` traits. |
| `crates/verq-node` | Live `iroh` + `iroh-blobs` (`bao-tree` 16 KiB) QUIC hoster and buyer under single-connection ALPN `verq-market/0`, shared `Connection::export_keying_material()` binding, persistent reconnect debt tracking, and testnet session-voucher settlement hook. |
| `conformance/python/` | Independent Python `cbor2` + `cryptography` + `blake3` offline verifier proving cross-language canonical CBOR and cryptographic parity. |
| `vectors/` | Canonical CBOR Golden Test Vectors emitted by Rust and verified byte-for-byte by Python. |
| `docs/ARCHITECTURE.md` | Design rationale, 3-layer model, capabilities, supported user stories, and explicit non-goals. |
| `docs/MARKET_SPEC.md` | Normative `verq-market/0.1` wire specification, CBOR schema, accounting invariants, and Rail Registry. |

---

## Verification & Conformance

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

---

## License

Dual-licensed under either of:

* **Apache License, Version 2.0** (`LICENSE-APACHE`)
* **MIT License** (`LICENSE-MIT`)

at your option. Unless explicitly stated otherwise, any contribution intentionally submitted for inclusion in this repository shall be dual-licensed as above, without any additional terms or conditions.
