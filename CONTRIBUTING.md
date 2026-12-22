# Contributing to VERQ

Thank you for your interest in contributing to **VERQ** (*Verifiable Exchange & Retrieval Market Protocol*, `verq-market/0.1`).

Please read [`AGENTS.md`](./AGENTS.md), [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md), and [`docs/MARKET_SPEC.md`](./docs/MARKET_SPEC.md) before submitting code or specification proposals.

## Canonical Documentation Policy

`docs/ARCHITECTURE.md`, `docs/MARKET_SPEC.md`, and `AGENTS.md` are the **canonical sources of truth**.

- Do **not** modify canonical documents inside unrelated pull requests.
- If you discover an ambiguity, bug, or conflict in a canonical doc, open an issue describing the exact file, section, and discrepancy, and wait for maintainer approval before submitting a documentation PR.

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

```bash
git clone https://github.com/seismael/verq.git
cd verq
```

### Workspace Layout

- `crates/verq-core` — `#![no_std]` domain primitives, `ContentId`, `ErrorCode`, `AimdCreditWindow`, and `SessionAccounting` (`#![forbid(unsafe_code)]`)
- `crates/verq-market` — 4-message canonical CBOR codec (`Quote`, `RangeRequest`, `SliceAck`, `Receipt`), native 16 KiB BLAKE3 `bao-tree` verification, Ed25519 signing/verification, `SliceAck` all-counter MACs, and `SettlementAdapter` (`#![forbid(unsafe_code)]`)
- `crates/verq-node` — Live `iroh` + `iroh-blobs` single-connection QUIC hoster & buyer (`ALPN = "verq-market/0"`), shared `Connection::export_keying_material()`, persistent reconnect debt tracking, and testnet session-voucher hook (`#![forbid(unsafe_code)]`)

## Mandatory Verification Suite

Before opening a pull request, all of the following checks must pass locally:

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

## Pull Request Guidelines

1. **Keep PRs focused:** One logical change per pull request.
2. **Preserve all 8 protocol invariants:** Canonical RFC 8949 CBOR (Tag 2 for `u128 > u64::MAX`), body-only signature preimages, mandatory `buyer_ack_sig`, 16 KiB verify-before-ack against `iroh_blobs::Hash`, exact verified-byte credit release, persistent reconnect debt tracking, exact slice-boundary resume, and all-counter `SliceAck` MACs.
3. **Add tests:** Cover new encoding, verification, credit-window, and reconnect paths with deterministic tests.
4. **Commit messages:** Follow [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `test:`, `docs:`, `refactor:`, `chore:`, `ci:`).
5. **Security issues:** Do **not** open public issues for security vulnerabilities. Follow [`SECURITY.md`](./SECURITY.md).
