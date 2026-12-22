# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **Canonical Specification Suite (`docs/`):** Frozen `verq/1` (`1.0-draft`) normative documentation covering protocol specification (`SPEC.md`), architecture (`ARCHITECTURE.md`), security model (`SECURITY_MODEL.md`), economics & settlement (`ECONOMICS_AND_SETTLEMENT.md`), architectural decision records (`ADRS.md`), verification plan (`VERIFICATION_PLAN.md`), roadmap (`ROADMAP.md`), and master index (`INDEX.md`).
- **Governance (`AGENTS.md`):** Engineering and AI agent contract enforcing canonical documentation immutability, protocol invariants, anti-regression guardrails, and verification gates.
- **`verq-core` (`v0.1.0`):** `no_std`-compatible, `#![forbid(unsafe_code)]` crate implementing the 35-byte `ContentID`, RFC 4648 base32 encoding/decoding, `verq-v1-*` domain separation tags (DSTs), deterministic error registry, capability/revocation bounds, TLV parity rules, `fips-strict` feature gate, and core protocol traits.
- **`verq-wire` (`v0.1.0`):** `no_std`-compatible, `#![forbid(unsafe_code)]` crate implementing canonical LEB128 varints, deterministic 11-frame wire codec with GREASE TLV handling, RLE-encoded `BITFIELD` parser, and AIMD credit-window state machine with `0-RTT` and `VerifyBeforeAck` enforcement.
- **Open-Source Standards:** Dual licensing (`MIT OR Apache-2.0`), `.gitignore`, `.gitattributes`, `.editorconfig`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`, GitHub Actions CI workflow, issue templates, and PR template.
