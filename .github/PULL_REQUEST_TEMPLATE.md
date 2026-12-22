## Summary

<!-- Describe what this PR changes and why. -->

## Related Issue(s)

<!-- Link related issues, e.g., Closes #12 -->

## Checklist

- [ ] **Docs aligned & approved:** `docs/ARCHITECTURE.md`, `docs/MARKET_SPEC.md`, `README.md`, `CHANGELOG.md`, and `AGENTS.md` match the change (normative/breaking doc edits approved by maintainer).
- [ ] **Real implementations only:** Zero mocks, stubs, or placeholders in production crates/CLI.
- [ ] **8 protocol invariants preserved:** Canonical RFC 8949 CBOR (Tag 2 `0xC2` for `u128 > u64::MAX`), body-only signatures, mandatory `buyer_ack_sig`, 16 KiB `bao-tree` verify-before-ack, exact verified-byte credit release, persistent reconnect debt tracking, exact slice-boundary resume, and all-counter `SliceAck` MACs.
- [ ] **Honest cryptographic boundary:** No dummy `fips-strict` feature on crates linking `blake3` or `ed25519-dalek`.
- [ ] **Tests added/updated:** Deterministic tests cover new logic and failure paths.
- [ ] **License:** My contribution is licensed under `MIT OR Apache-2.0`.

## Verification Gates

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace`
- [ ] `cargo check -p verq-core --no-default-features`
- [ ] `cargo test -p verq-core --no-default-features`
- [ ] `cargo run -p verq-market --example export_gate5_vector`
- [ ] `cargo run -p verq-cli -- verify vectors/gate5_bundle.cbor`
- [ ] `cargo run -p verq-cli -- verify vectors/gate5_x402_sepolia_bundle.cbor`
- [ ] `python conformance/python/verify_receipt.py vectors/gate5_bundle.cbor`
- [ ] `python conformance/python/verify_receipt.py vectors/gate5_tag2_bundle.cbor`
- [ ] `python conformance/python/verify_receipt.py vectors/gate5_live_iroh_bundle.cbor`
- [ ] `python conformance/python/verify_receipt.py vectors/gate5_x402_sepolia_bundle.cbor`
