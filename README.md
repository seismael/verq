# VERQ — Verifiable Exchange & Retrieval Market Protocol (`verq-market/0.2`)

**VERQ** defines a minimal, rail-agnostic, wire-level **market vocabulary** that sits between existing verified bulk-streaming transports (`iroh-blobs` over QUIC) and existing payment rails (`none/v1`, `x402`, `MPP`, enterprise invoices).

> **One-sentence definition:** VERQ lets any independent host and any independent buyer—who have never met and share no proprietary SDK—transact multi-GB content-addressed bulk data for free (`ask = 0`) or paid (`ask > 0`, including exact `$0.01–$0.05/GiB` USDC rates) with 16 KiB verify-before-ack streaming, bounded host credit exposure, exact mid-file resume, and single net settlement backed by offline-verifiable cryptographic receipts.

---

## Why VERQ Exists

Existing infrastructure solves transport and payment independently, but leaves the **host-to-buyer commercial contract** unstandardized:

* **Transport & verified streaming (`iroh` + `iroh-blobs`):** Moves 16 KiB BLAKE3 `bao-tree` verified chunks over QUIC with NAT traversal, but has zero quoting, pricing, credit-risk control, or receipt semantics.
* **Payment rails (`x402` v2, `MPP`, USDC, corporate invoices):** Settle real money at machine speed, but assume a trusted HTTP server and provide no per-16 KiB verified-delivery guarantees against untrusted multi-peer hosts.
* **Siloed paid-CDN prototypes:** Couple pricing, receipts, and transport to a single blockchain, utility token, or proprietary SDK.

**VERQ does not rebuild QUIC, hashing, or payment rails.** It standardizes the **4-message canonical CBOR market layer** (`verq-market/0.2`, backwards-compatible with `v0.1`) connecting them so independent implementations (Rust, Python, Go, TypeScript) interoperate byte-for-byte.

---

## Architecture at a Glance

```text
+-------------------------------------------------------------------------+
| LAYER 3 — APPLICATIONS & CLI (Built by you or third parties)            |
|   verq CLI (host / fetch / verify) | AI Model & Weight Fetchers         |
|   Multi-Cloud Audited Sync | Rights-Cleared Metered Media               |
+-------------------------------------------------------------------------+
| LAYER 2 — VERQ MARKET VOCABULARY (Standardized by VERQ, v0.2)           |
|   4 Canonical CBOR Messages: Quote | RangeRequest | SliceAck | Receipt  |
|   Scaled Billing: ceil(slices * ask_rate / rate_unit_slices)            |
|   Normative Invariants: AIMD CreditWindow | Verified-Bytes Accounting   |
|   Pluggable Profiles: Rail Registry | Discovery | Reputation            |
+-------------------------------------------------------------------------+
| LAYER 1 — COMPOSABLE PLUMBING (Not Rebuilt)                             |
|   Transport: iroh 1.7 QUIC (single-connection ALPN "verq-market/0")     |
|   Integrity: iroh-blobs 0.105 (16 KiB BLAKE3 bao-tree, disk-streamed)   |
|   Settlement: none/v1 | x402 v2 EIP-3009 facilitator | MPP | invoice:*  |
|   v2+ Reserved Seam: Raw quinn + rustls (aws-lc-rs FIPS/CNSA) + SHA-2/3 |
+-------------------------------------------------------------------------+
```

---

## Workspace Structure

| Crate / Path | Role |
| :--- | :--- |
| `crates/verq-core` | `#![no_std]` domain primitives (`ContentId`, `KeyId`, `SessionId`, `QuoteId`, `ErrorCode`), overflow-free `v0.2` cumulative ceiling billing (`compute_scaled_cumulative_units`), and deterministic accounting (`AimdCreditWindow`, `SessionAccounting`, `VerifiedAckDelta`). |
| `crates/verq-market` | Deterministic RFC 8949 §4.2.1 CBOR codec for `Quote` (`v1`/`v2` with optional `RailOffer` key `4: rate_unit_slices`), `RangeRequest`, `SliceAck`, and `Receipt`; native 16 KiB BLAKE3 `bao-tree` verification; Ed25519 signing; `SliceAck` all-counter MACs; offline `Quote`+`Receipt` verifier; and `SettlementAdapter` traits. |
| `crates/verq-node` | Live `iroh 1.7` + `iroh-blobs 0.105` QUIC hoster (`IrohHost`) and constant-RAM disk-streaming buyer (`IrohBuyer::fetch_verified_to_file` + `.verq.resume` crash checkpoints), single-connection `Connection::export_keying_material()` binding, persistent reconnect debt tracking, live Base Sepolia / Base Mainnet `x402` v2 HTTP facilitator adapter (`X402FacilitatorAdapter`), and ignored `5 GiB + 1 B` release benchmark (`tests/bench_5gib.rs`). |
| `crates/verq-cli` | Standalone `verq` CLI (`verq host`, `verq fetch`, `verq verify`) supporting exact `--usd-per-gib` / `--rate-unit-slices` pricing, multi-GB disk streaming with automatic `.verq.resume` recovery, live `x402` facilitator settlement, and offline receipt + `--file` Bao root verification. |
| `conformance/python/` | Independent Python `cbor2` + `cryptography` + `blake3` offline verifier (`verify_receipt.py`) proving cross-language `v0.1` and `v0.2` canonical CBOR and cryptographic parity. |
| `vectors/` | Five canonical CBOR Golden Test Vectors (`gate5_bundle.cbor`, `gate5_tag2_bundle.cbor`, `gate5_v02_subcent_bundle.cbor`, `gate5_live_iroh_bundle.cbor`, `gate5_x402_sepolia_bundle.cbor`). |
| `docs/ARCHITECTURE.md` | Design rationale, 3-layer model, proven capabilities, user stories, and explicit non-goals. |
| `docs/MARKET_SPEC.md` | Normative `verq-market/0.2` wire specification, CBOR schema, scaled billing proof, accounting invariants, and Rail Registry. |

---

## Quickstart: Host, Fetch, Settle & Verify (`verq` CLI)

### 1. Build the Release Binary
```powershell
cargo build --release -p verq-cli
```

### 2. Host a Multi-GB File at `$0.02/GiB` (Base Sepolia USDC)
`--usd-per-gib 0.02` emits a `v0.2` Quote (`20000` atomic USDC units per `65536` slices = `1 GiB`) and streams ranges directly from disk without buffering the file in RAM:

```powershell
.\target\release\verq.exe host .\model_weights.gguf `
  --rail x402:eip155:84532:USDC `
  --usd-per-gib 0.02 `
  --pay-to 0x<HOST_BASE_SEPOLIA_ADDRESS> `
  --ticket-out .\ticket.json
```

*(For free verified hosting, omit `--usd-per-gib` and use `--rail none/v1 --rate 0`.)*

### 3. Fetch, Resume Automatically & Settle Once Net via Live `x402` v2 Facilitator
Buyer requires zero Base Sepolia ETH (the facilitator sponsors gas for EIP-3009 `TransferWithAuthorization`). Interrupting midway leaves `<out>.verq.resume` on disk; re-running the exact same command resumes at `cumulative_verified_bytes` with zero duplicate billing:

```powershell
$env:VERQ_X402_FACILITATOR_URL = "https://x402.org/facilitator"
$env:VERQ_EVM_PRIVATE_KEY = "0x<FUNDED_BASE_SEPOLIA_BUYER_KEY>"

.\target\release\verq.exe fetch `
  --ticket .\ticket.json `
  --out .\fetched_model.gguf
```

### 4. Offline Verification (Rust CLI & Independent Python)
```powershell
.\target\release\verq.exe verify .\fetched_model.gguf.verq.receipt.cbor --file .\fetched_model.gguf
python conformance/python/verify_receipt.py .\fetched_model.gguf.verq.receipt.cbor
```

---

## Full Verification Suite & 5 GiB Release Benchmark

### Standard CI & Cross-Language Conformance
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

### 5 GiB + 1 B Constant-RAM & Crash-Resume Release Benchmark
Measures on-disk 16 KiB Bao indexing speed, sustained QUIC throughput, peak RSS memory growth (default ceiling `256 MiB`), and cold-start crash recovery at 50% across a `5 GiB + 1 B` file (requires ~10.2 GiB free temp disk space; auto-cleaned via RAII):

```powershell
cargo test --release -p verq-node --test bench_5gib -- --ignored --nocapture
```

*(Override fixture size or scratch drive via `$env:VERQ_BENCH_BYTES = "268435457"` or `$env:VERQ_BENCH_DIR = "D:\nvme-tmp"`.)*

---

## License

Dual-licensed under MIT OR Apache-2.0.
