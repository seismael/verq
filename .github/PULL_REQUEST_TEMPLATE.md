## Summary

<!-- Describe what this PR changes and why. -->

## Related Issue(s)

<!-- Link related issues, e.g., Closes #12 -->

## Checklist

- [ ] **Canonical docs untouched:** No file under `docs/` or `AGENTS.md` was modified without explicit prior maintainer approval.
- [ ] **Protocol invariants preserved:** No payload encryption in Layers 1–3, no classical-only fallback, no `CANCEL_RANGE` frame, canonical LEB128 varints, and strict `verq-v1-*` DST usage.
- [ ] **Tests added/updated:** Deterministic unit tests cover new logic and error paths.
- [ ] **License:** My contribution is licensed under `MIT OR Apache-2.0`.

## Verification Gates

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace`
- [ ] `cargo check --workspace --no-default-features`
- [ ] `cargo check --workspace --no-default-features --features fips-strict`
