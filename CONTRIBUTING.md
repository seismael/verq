# Contributing to VERQ

Thank you for your interest in contributing to **VERQ** (*Verifiable Exchange over QUIC*, ALPN `verq/1`).

Please read [`AGENTS.md`](./AGENTS.md) and [`docs/INDEX.md`](./docs/INDEX.md) before submitting code or protocol proposals.

## Canonical Documentation Policy

All files under `docs/` (`SPEC.md`, `ADRS.md`, `SECURITY_MODEL.md`, `ECONOMICS_AND_SETTLEMENT.md`, `ARCHITECTURE.md`, `VERIFICATION_PLAN.md`, `ROADMAP.md`, and `INDEX.md`) and `AGENTS.md` are **canonical sources of truth**.

- Do **not** modify canonical documents inside unrelated pull requests.
- If you discover a bug, ambiguity, typo, or conflict in a canonical doc, open an issue describing the exact file, section, and discrepancy, and wait for maintainer approval before submitting a documentation PR.
- Implementations must conform to `docs/SPEC.md` (never the reverse).

## Code of Conduct

All contributors and maintainers are expected to follow the [`CODE_OF_CONDUCT.md`](./CODE_OF_CONDUCT.md).

## Licensing

This repository is dual-licensed under either of:

- **Apache License, Version 2.0** ([`LICENSE-APACHE`](./LICENSE-APACHE))
- **MIT License** ([`LICENSE-MIT`](./LICENSE-MIT))

at your option. Unless explicitly stated otherwise, any contribution intentionally submitted for inclusion in this project shall be dual-licensed as above, without any additional terms or conditions.

## Development Setup

### Prerequisites

- **Rust:** Stable toolchain `>= 1.85` (edition `2024`, see [`rust-toolchain.toml`](./rust-toolchain.toml))
- **Components:** `rustfmt` and `clippy`

```bash
git clone https://github.com/seismael/verq.git
cd verq
```

### Workspace Architecture

VERQ follows a strict, acyclic hexagonal crate layout:

- `verq-core` — Frozen traits, 35-byte `ContentID`, error registry, DSTs (`#![forbid(unsafe_code)]`, `no_std`-compatible)
- `verq-wire` — Deterministic 11-frame binary codec, RLE `BITFIELD`, AIMD state machine (`#![forbid(unsafe_code)]`, `no_std`-compatible)

Additional crates (`verq-crypto`, `verq-transport`, `verq-node`, `verq-wasm`, `verq-cli`) follow the phased plan in [`docs/ROADMAP.md`](./docs/ROADMAP.md).

## Mandatory Verification Gates

Before opening a pull request, all of the following checks must pass locally:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo check --workspace --no-default-features
cargo check --workspace --no-default-features --features fips-strict
```

## Pull Request Guidelines

1. **Keep PRs focused:** One logical change per pull request.
2. **Respect hard protocol invariants:** No payload encryption in Layers 1–3, no classical-only fallback, no `CANCEL_RANGE` frame, no non-minimal LEB128 varints, and strict `verq-v1-*` DST usage.
3. **Add tests:** Cover new wire parsing, state transitions, and error paths with deterministic unit tests. Reject invalid or non-canonical inputs with the appropriate `ErrorCode`.
4. **Commit messages:** Follow [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `test:`, `docs:`, `refactor:`, `chore:`, `ci:`).
5. **Security issues:** Do **not** open public issues for security vulnerabilities. Follow [`SECURITY.md`](./SECURITY.md).
