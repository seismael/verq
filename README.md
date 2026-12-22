# VERQ

**Verify-before-pay bulk transfer protocol & CLI (`iroh` QUIC + `x402` / MPP / invoices).** Stream multi-GB AI weights, datasets, and snapshots with 16 KiB BLAKE3 `bao-tree` proofs, payment-voucher-gated host credit windows, exact mid-file crash resume, host-side net settlement, and offline-verifiable canonical CBOR receipts (`verq-market/0.2`).

---

## Why VERQ Exists

Existing infrastructure solves verified streaming and programmatic payments independently, leaving the **host-to-buyer commercial contract** unstandardized:

* **Transport & verified streaming (`iroh` + `iroh-blobs`):** Moves 16 KiB BLAKE3 `bao-tree` verified chunks over QUIC with NAT traversal, but provides no quoting, pricing, credit-risk enforcement, or delivery receipt semantics.
* **Payment rails (`x402` v2, `MPP`, USDC, corporate invoices):** Settle machine payments cleanly, but assume a trusted HTTP server and provide no per-16 KiB verified-delivery guarantees against untrusted peers.
* **Siloed paid-CDN prototypes:** Couple transport, proofs, and billing to one blockchain, native token, or vendor SDK.

**VERQ does not rebuild QUIC, hashing, or payment rails.** It specifies a minimal, rail-agnostic **4-message canonical CBOR market vocabulary** connecting them so any independent host and any independent buyer can transact for free (`ask = 0`) or paid (`ask > 0`, including exact `$0.01–$0.05/GiB` USDC rates) with byte-identical cross-language interoperability.

---

## Architecture at a Glance

| Layer | Responsibility | Components |
| :--- | :--- | :--- |
| **Layer 3 — Applications & CLI** | End-user workflows, discovery, and routing | `verq` CLI (`host` / `fetch` / `verify`), AI model fetchers, multi-cloud audited sync, JSON `HostTicket`s |
| **Layer 2 — VERQ Market Vocabulary (`v0.2`)** | Canonical commercial contract & accounting invariants | 4 Deterministic CBOR messages (`Quote`, `RangeRequest`, `SliceAck`, `Receipt`), scaled billing `ceil(slices * ask_rate / rate_unit_slices)`, `AimdCreditWindow`, `HostVoucherVerifier`, offline verifier, Rail Registry |
| **Layer 1 — Composable Plumbing** | Verified bulk transport & external settlement | `iroh 1.7` QUIC (single-connection ALPN `verq-market/0`), `iroh-blobs 0.105` (disk-streamed 16 KiB BLAKE3 `bao-tree`), `none/v1` / host-settled `x402` v2 EIP-3009 / `MPP` / `invoice:*` *(v2+ seam reserved for `quinn` + `rustls` FIPS/CNSA + SHA-2/3)* |

---

## Security & Economic Guarantees

* **Verify-before-pay (16 KiB granularity):** Buyers verify every 16 KiB `bao-tree` slice against signed `QuoteBody.content_id` and signed `QuoteBody.total_bytes` (key `10`) before writing to disk, signing a payment voucher, or emitting `SliceAck`.
* **Payment-voucher-gated host credit:** Paid `SliceAck`s MUST carry `payment_voucher` (key `7`). Hosts verify the voucher cryptographically (and bind `buyer_nonce` + all cumulative counters in the TLS-exporter `SliceAck` MAC) **before** releasing `AimdCreditWindow` credit; reconnects never reset unpaid debt.
* **TLS 1.3 peer authentication & anti-hijack resume:** Both endpoints bind `iroh::SecretKey` directly to their `Ed25519Identity`, rejecting spoofed `buyer_key_id`, mid-session `buyer_nonce` changes, expired quotes, and `.verq.resume` hijacks.
* **Host-side `x402` v2 settlement & ghosting recovery:** Buyers sign cumulative EIP-3009 `TransferWithAuthorization` vouchers sharing one deterministic 32-byte nonce per session. Hosts verify each voucher locally, settle **once net** via `POST /verify` + `POST /settle`, and can unilaterally settle the highest verified voucher if a buyer disconnects mid-transfer.
* **Zero blind countersigning:** Hosts run `validate_receipt_against_session` against their own `SessionAccounting`, final `SliceAck` MAC, host-settled `SettlementRef`, and TLS-authenticated `buyer_ack_sig` before countersigning `host_sig`.

---

## Version Taxonomy

VERQ keeps four version identifiers intentionally decoupled so protocol updates never break existing signatures or vectors:

| Identifier | Value | Role |
| :--- | :--- | :--- |
| **Specification** | `verq-market/0.2` | Hardened Market Vocabulary specification. |
| **Quote Schema** | `QuoteBody.version = 1 \| 2` | `1` = per-slice pricing only; `2` = allows optional `RailOffer` key `4: rate_unit_slices >= 2`. Both require signed key `10: total_bytes >= 1`. |
| **QUIC ALPN** | `verq-market/0` | Single-connection `iroh` QUIC binding shared across `0.1` and `0.2`. |
| **Crypto DSTs** | `verq-market-v1-*` | Frozen Domain Separation Tag family (`key-id`, `quote-sig`, `receipt-sig`, `slice-ack-mac`, `session-voucher`) and `verq-x402-eip3009-session-nonce-v1`. |

---

## Workspace Structure

| Crate / Path | Role |
| :--- | :--- |
| `crates/verq-core` | `#![no_std]` primitives (`ContentId`, `KeyId`, `SessionId`, `QuoteId`, `ErrorCode`), overflow-free `v0.2` cumulative ceiling billing, and deterministic accounting (`AimdCreditWindow`, `SessionAccounting`). |
| `crates/verq-market` | Deterministic RFC 8949 §4.2.1 CBOR codec for the 4 messages, native 16 KiB BLAKE3 `bao-tree` proofs, Ed25519 signing, `buyer_nonce`-bound `SliceAck` MACs, `SettlementAdapter` / `HostVoucherVerifier`, offline verifier, and `validate_receipt_against_session`. |
| `crates/verq-node` | Live `iroh 1.7` + `iroh-blobs 0.105` QUIC host (`IrohHost`), constant-RAM disk-streaming buyer (`IrohBuyer::fetch_verified_to_file` + `.verq.resume`), TLS identity binding, `X402BuyerVoucherAdapter`, `X402HostVerifier`, adversarial QUIC test suites, and ignored `5 GiB + 1 B` release benchmark. |
| `crates/verq-cli` | Standalone `verq` CLI (`verq host`, `verq fetch`, `verq verify`) with `--usd-per-gib`, host-side `--facilitator-url`, buyer-side `--evm-key`, auto-resume, and offline `--file` verification. |
| `conformance/python/` | Independent Python `cbor2` + `cryptography` + `blake3` offline verifier (`verify_receipt.py`) proving cross-language `v0.1` and `v0.2` canonical CBOR and cryptographic parity. |
| `vectors/` | Five canonical CBOR Golden Test Vectors (`gate5_bundle.cbor`, `gate5_tag2_bundle.cbor`, `gate5_v02_subcent_bundle.cbor`, `gate5_live_iroh_bundle.cbor`, `gate5_x402_sepolia_bundle.cbor`). |
| `docs/ARCHITECTURE.md` | Design rationale, 3-layer model, proven capabilities, user stories, and explicit non-goals. |
| `docs/MARKET_SPEC.md` | Normative `verq-market/0.2` wire specification, CBOR schema, scaled billing proof, security invariants, and Rail Registry. |

---

## Quickstart: Host, Fetch, Settle & Verify (`verq` CLI)

### 1. Build the Release Binary
```powershell
cargo build --release -p verq-cli
```

### 2. Host a Multi-GB File at `$0.02/GiB` with Host-Side `x402` v2 Settlement
`--usd-per-gib 0.02` emits a signed `v0.2` Quote (`20000` atomic USDC units per `65536` slices = `1 GiB` plus signed `total_bytes`) and streams directly from disk. The **host** verifies each incoming EIP-3009 `SliceAck` voucher locally and settles once net via the x402 v2 facilitator (`--facilitator-url` or `VERQ_X402_FACILITATOR_URL`):

```powershell
.\target\release\verq.exe host .\model_weights.gguf `
  --rail x402:eip155:84532:USDC `
  --usd-per-gib 0.02 `
  --pay-to 0x<HOST_BASE_SEPOLIA_ADDRESS> `
  --facilitator-url https://x402.org/facilitator `
  --ticket-out .\ticket.json
```

*(Optional host flags: `--facilitator-auth <TOKEN>` / `VERQ_X402_AUTH_TOKEN` for authenticated facilitators, `--verify-first-voucher` to check payer balance on window 1, or `--rail none/v1 --rate 0` for free verified hosting.)*

### 3. Fetch, Auto-Resume & Sign Cumulative EIP-3009 Vouchers
The **buyer** signs cumulative EIP-3009 vouchers (`--evm-key` or `VERQ_EVM_PRIVATE_KEY`) with zero Base Sepolia ETH required for gas. Interrupting midway leaves `<out>.verq.resume` on disk; re-running the same command with the same `--key` resumes cleanly at `cumulative_verified_bytes` with zero duplicate billing:

```powershell
$env:VERQ_EVM_PRIVATE_KEY = "0x<FUNDED_BASE_SEPOLIA_BUYER_KEY>"

.\target\release\verq.exe fetch `
  --ticket .\ticket.json `
  --key .\buyer.key `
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
Measures on-disk 16 KiB Bao indexing speed, sustained QUIC throughput, peak RSS growth (default ceiling `256 MiB`), and cold-start crash recovery at 50% across a `5 GiB + 1 B` file (requires ~10.2 GiB free scratch space; auto-cleaned via RAII):

```powershell
cargo test --release -p verq-node --test bench_5gib -- --ignored --nocapture
```

*(Override fixture size or scratch drive via `$env:VERQ_BENCH_BYTES = "268435457"` or `$env:VERQ_BENCH_DIR = "D:\nvme-tmp"`.)*

---

## License

Dual-licensed under MIT OR Apache-2.0.

