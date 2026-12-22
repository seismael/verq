# Contributing to VERQ

Thank you for your interest in contributing to **VERQ** (verify-before-pay bulk transfer protocol & CLI, `verq-market/0.2`).

Please read [`AGENTS.md`](./AGENTS.md), [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md), and [`docs/MARKET_SPEC.md`](./docs/MARKET_SPEC.md) before submitting code or specification proposals.

## Documentation Alignment & Canonical Policy

`docs/ARCHITECTURE.md`, `docs/MARKET_SPEC.md`, and `AGENTS.md` are the **canonical sources of truth**.

- Keep documentation, architecture, `README.md`, `CHANGELOG.md`, and CI **strictly aligned** with every approved change—never leave stale crate lists, outdated commands, or conflicting specs behind.
- Any breaking or normative change to `docs/` or `AGENTS.md` requires explicit maintainer approval first.

## Code of Conduct

All contributors and maintainers are expected to follow [`CODE_OF_CONDUCT.md`](./CODE_OF_CONDUCT.md).

## Licensing

This repository is dual-licensed under either of:

- **Apache License, Version 2.0** ([`LICENSE-APACHE`](./LICENSE-APACHE))
- **MIT License** ([`LICENSE-MIT`](./LICENSE-MIT))

at your option. Unless explicitly stated otherwise, any contribution intentionally submitted for inclusion in this project shall be dual-licensed as above, without any additional terms or conditions.

## Development Setup

### Prerequisites

- **Rust:** Stable toolchain `>= 1.91` (edition `2024`, see [`rust-toolchain.toml`](./rust-toolchain.toml))
- **Components:** `rustfmt` and `clippy`
- **Python (for Gate 5 cross-language conformance):** Python `3.12+` with `pip install cbor2 cryptography blake3`

### Workspace Layout (4 Crates)

- `crates/verq-core` — `#![no_std]` domain primitives, `ContentId`, `ErrorCode`, overflow-free scaled billing (`compute_scaled_cumulative_units`), `AimdCreditWindow`, and `SessionAccounting` (`#![forbid(unsafe_code)]`)
- `crates/verq-market` — 4-message canonical CBOR codec (`Quote` v1/v2 with signed key `10: total_bytes` and optional `RailOffer` key `4: rate_unit_slices`, `RangeRequest`, `SliceAck` with optional key `7: payment_voucher`, `Receipt`), `VerificationBundle`, native 16 KiB BLAKE3 `bao-tree` verification, Ed25519 signing/verification, `buyer_nonce`-bound `SliceAck` all-counter MACs, `SettlementAdapter` / `HostVoucherVerifier`, live/offline verifiers, and `validate_receipt_against_session` (`#![forbid(unsafe_code)]`)
- `crates/verq-node` — Live `iroh 1.7` + `iroh-blobs 0.105` QUIC hoster (`IrohHost`), disk-streaming resumable buyer (`BaoBlob::from_file`, `fetch_verified_to_file`, `.verq.resume`), TLS 1.3 identity binding via `iroh::SecretKey`, shared `Connection::export_keying_material()`, persistent reconnect debt tracking, buyer EIP-3009 voucher signing (`X402BuyerVoucherAdapter`), host-side Base Sepolia / Base Mainnet x402 v2 HTTP facilitator verification & settlement (`X402HostVerifier` + unilateral ghosting recovery), and ignored `5 GiB + 1 B` release benchmark (`tests/bench_5gib.rs`) (`#![forbid(unsafe_code)]`)
- `crates/verq-cli` — Standalone `verq` binary (`verq host` with `--usd-per-gib`, `--rate-unit-slices`, `--facilitator-url`, `--facilitator-auth`, `--verify-first-voucher`, `--skip-verify`; `verq fetch` with `--evm-key`; `verq verify`) (`#![forbid(unsafe_code)]`)

## Mandatory Verification Suite

Before opening a pull request, all of the following checks must pass locally:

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

## Pull Request Guidelines

1. **Real implementations only:** Zero mocks or stubbed handlers in production crates/CLI. Loopback servers belong strictly inside `tests/`.
2. **Keep PRs focused & docs aligned:** One logical change per PR; update matching docs when behavior or architecture changes with approval.
3. **Preserve all 12 protocol, security & settlement invariants** listed in `AGENTS.md §4` and `docs/MARKET_SPEC.md`.
4. **Commit messages:** Follow [Conventional Commits](https://www.conventionalcommits.org/).
5. **Security issues:** Do **not** open public issues for security vulnerabilities. Follow [`SECURITY.md`](./SECURITY.md).
