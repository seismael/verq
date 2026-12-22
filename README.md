# VERQ — Verifiable Exchange & Retrieval Market Protocol (`verq-market/0.1`)

**VERQ** defines a minimal, rail-agnostic, wire-level **market vocabulary** that sits between existing verified bulk-streaming transports (`iroh-blobs` over QUIC) and existing payment rails (`none/v1`, `x402`, `MPP`, enterprise invoices).

> **One-sentence definition:** VERQ lets any independent host and any independent buyer—who have never met and share no proprietary SDK—transact content-addressed bulk data for free (`ask = 0`) or paid (`ask > 0`) with 16 KiB verify-before-ack disk streaming, bounded host credit exposure, exact crash-resumable mid-file transfers, live x402 v2 USDC settlement, and offline-verifiable cryptographic delivery receipts.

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
| LAYER 3 — CLI & APPLICATIONS                                            |
|   verq CLI (verq host | verq fetch | verq verify)                       |
|   AI Model & Weight Fetcher | Multi-Cloud Sync | Rights-Cleared Video   |
+-------------------------------------------------------------------------+
| LAYER 2 — VERQ MARKET VOCABULARY (Standardized by VERQ)                 |
|   4 Canonical CBOR Messages: Quote | RangeRequest | SliceAck | Receipt  |
|   Normative Invariants: AIMD CreditWindow | Verified-Bytes Accounting   |
|   Pluggable Profiles: Rail Registry | Discovery | Reputation            |
+-------------------------------------------------------------------------+
| LAYER 1 — COMPOSABLE PLUMBING (Not Rebuilt)                             |
|   v0.1 Default: iroh 1.7 QUIC + iroh-blobs 0.105 (16 KiB bao-tree)      |
|   Disk I/O: Streaming BaoBlob::from_file + .verq.resume checkpoints     |
|   Settlement: none/v1 | x402 v2 HTTP facilitator (EIP-3009 USDC) | mpp  |
|   v2 Reserved: Raw quinn + rustls (aws-lc-rs FIPS/CNSA) + SHA-256/384   |
+-------------------------------------------------------------------------+
```

---

## Workspace Structure (4 Crates)

| Crate / Path | Role |
| --- | --- |
| `crates/verq-core` | `#![no_std]` domain primitives (`ContentId`, `KeyId`, `SessionId`, `QuoteId`, `ErrorCode`) and deterministic accounting state machine (`AimdCreditWindow`, `SessionAccounting`, `VerifiedAckDelta`). |
| `crates/verq-market` | Canonical RFC 8949 CBOR codec for the 4 messages (`Quote`, `RangeRequest`, `SliceAck`, `Receipt`), `VerificationBundle` encode/decode, native 16 KiB BLAKE3 `bao-tree` verification, Ed25519 signing/verification, `SliceAck` all-counter MACs, offline `Quote`+`Receipt` verifier, and `SettlementAdapter` traits. |
| `crates/verq-node` | Live `iroh 1.7` + `iroh-blobs 0.105` QUIC hoster and disk-streaming resumable buyer (`BaoBlob::from_file`, `fetch_verified_to_file`, `.verq.resume`) under single-connection ALPN `verq-market/0`, shared `Connection::export_keying_material()` binding, persistent reconnect debt tracking, and live x402 v2 HTTP facilitator + EIP-3009 USDC settlement (`x402.rs`). |
| `crates/verq-cli` | Standalone `verq` binary implementing `verq host`, `verq fetch` (free, local voucher, or live Base Sepolia/Mainnet x402 v2 USDC settlement), and `verq verify` (offline receipt + optional `--file` Bao root check). |
| `conformance/python/` | Independent Python `cbor2` + `cryptography` + `blake3` offline verifier proving cross-language canonical CBOR and cryptographic parity. |
| `vectors/` | Canonical CBOR Golden Test Vectors (`gate5_bundle.cbor`, `gate5_tag2_bundle.cbor`, `gate5_live_iroh_bundle.cbor`, `gate5_x402_sepolia_bundle.cbor`). |
| `docs/ARCHITECTURE.md` | Design rationale, 3-layer model, capabilities, supported user stories, and explicit non-goals. |
| `docs/MARKET_SPEC.md` | Normative `verq-market/0.1` wire specification, CBOR schema, accounting invariants, and Rail Registry. |

---

## Quick Start (`verq` CLI)

```powershell
# Host a local file (free retrieval)
cargo run -p verq-cli -- host .\model.bin --ticket-out .\ticket.json

# Fetch with 16 KiB verify-before-ack, constant-RAM disk streaming, and crash resume
cargo run -p verq-cli -- fetch --ticket .\ticket.json --out .\downloaded.bin

# Offline verification of canonical CBOR receipt + downloaded file Bao root hash
cargo run -p verq-cli -- verify .\downloaded.bin.verq.receipt.cbor --file .\downloaded.bin
```

For live **Base Sepolia x402 v2 USDC** settlement (gasless EIP-3009 via facilitator):

```powershell
# Host
cargo run --release -p verq-cli -- host .\model.bin `
  --rail x402:eip155:84532:USDC --rate 10 --pay-to 0x<HOST_EVM_ADDRESS> --ticket-out .\sepolia_ticket.json

# Buyer
$env:VERQ_X402_FACILITATOR_URL = "https://x402.org/facilitator"
$env:VERQ_EVM_PRIVATE_KEY = "0x<FUNDED_TESTNET_BUYER_PRIVATE_KEY>"
cargo run --release -p verq-cli -- fetch --ticket .\sepolia_ticket.json --out .\fetched_model.bin
```

---

## Verification & Conformance

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo check -p verq-core --no-default-features
cargo test -p verq-core --no-default-features
cargo run -p verq-market --example export_gate5_vector
cargo run -p verq-cli -- verify vectors/gate5_bundle.cbor
cargo run -p verq-cli -- verify vectors/gate5_x402_sepolia_bundle.cbor
python conformance/python/verify_receipt.py vectors/gate5_bundle.cbor
python conformance/python/verify_receipt.py vectors/gate5_tag2_bundle.cbor
python conformance/python/verify_receipt.py vectors/gate5_live_iroh_bundle.cbor
python conformance/python/verify_receipt.py vectors/gate5_x402_sepolia_bundle.cbor
```

---

## License

Dual-licensed under either of:

* **Apache License, Version 2.0** (`LICENSE-APACHE`)
* **MIT License** (`LICENSE-MIT`)

at your option. Unless explicitly stated otherwise, any contribution intentionally submitted for inclusion in this repository shall be dual-licensed as above, without any additional terms or conditions.
