# AGENTS.md — VERQ Engineering & Protocol Governance

This file is the mandatory operational contract for all engineers and AI coding agents working in the **VERQ** (*Verifiable Exchange over QUIC*, ALPN `verq/1`) repository.

> **CRITICAL RULE — CANONICAL DOCS ARE STRICTLY READ-ONLY:**
> All documents under `docs/` (and this `AGENTS.md` file) are **canonical source of truth**.
> **NO agent may create, edit, reformat, delete, or silently patch any canonical doc without explicit prior user approval and permission.**
> If you discover any issue, bug, error, omission, typo, ambiguity, or conflict in any doc, **STOP immediately, leave the doc untouched, report the exact file/section and issue, and ask the user for explicit approval before making any change.**

## 1. Source of Truth Hierarchy

### Canonical Documentation Immutability (MANDATORY)
- **Strict Read-Only Default:** Every file under `docs/` (`SPEC.md`, `ADRS.md`, `SECURITY_MODEL.md`, `ECONOMICS_AND_SETTLEMENT.md`, `ARCHITECTURE.md`, `VERIFICATION_PLAN.md`, `ROADMAP.md`, `INDEX.md`, and any future canonical doc) is locked as the project's canonical source of truth.
- **No Unapproved Edits:** Never modify, "clean up," reformat, rename, or update canonical docs—even to fix obvious typos, sync code changes, or resolve internal contradictions—without explicit, written user approval for that specific change.
- **Mandatory Escalation Protocol:** When an agent finds an issue, bug, error, gap, or conflict in the docs:
  1. **Do NOT edit the document.**
  2. Cite the exact file path and section(s) involved.
  3. Explain the issue, bug, error, or conflict clearly (and, if applicable, how code or another doc differs).
  4. Propose a concrete fix or options, and **wait for solid, explicit user approval** before editing.
- **Code Conforms to Docs (Never the Reverse):** Never alter a spec or ADR to match buggy, shortcut, or legacy code.

### Precedence Order
When resolving ambiguity or conflicts across files, enforce this strict precedence order:
1. `docs/SPEC.md` — **Sole normative authority** for wire framing, byte layouts, cryptographic derivations, error codes, and `verq-core` trait contracts.
2. `docs/ADRS.md` — Binding architectural decisions and explicitly **rejected** designs.
3. `docs/SECURITY_MODEL.md` & `docs/ECONOMICS_AND_SETTLEMENT.md` — Normative security and settlement bounds.
4. `docs/ARCHITECTURE.md` — 7-Layer Reference Stack and workspace module boundaries.
5. `docs/VERIFICATION_PLAN.md` & `docs/ROADMAP.md` — Verification gates and phased execution plan.

Never override `docs/SPEC.md` with assumptions, shortcuts, or legacy brainstorming concepts. If two canonical docs conflict, follow the escalation protocol above before changing either file.

---

## 2. Hard Protocol Invariants (NEVER VIOLATE)

1. **Zero Payload Encryption in Core (Layers 1–3):**
   VERQ transports opaque, integrity-verified bytes only. NEVER add payload encryption flags (`PUBLIC`/`CONDITIONAL`/`PRIVATE`), AEAD payload nonces, DRM logic, or key-release paywalls into `verq-core`, `verq-wire`, or `verq-transport`. Payload secrecy lives strictly above Layer 4.
2. **Algorithm-Agile 35-Byte `ContentID`:**
   Every object identifier is strictly `IntegrityProfileID (u16) || ObjectKind (u8) || RootDigest ([u8; 32])`.
   - `0x0001` (`BLAKE3_BAO4`, 16 KiB `.obao4`) — MTI Default.
   - `0x0002` (`SHA256_MERKLE16K`, 16 KiB Merkle tree) — MTI for FIPS 140-3 builds.
   - `ObjectKind`: `0x00` (`RAW_BLOB`), `0x01` (`HASH_SEQ`), `0x02` (`STREAM_MANIFEST`).
3. **Post-Quantum Wire Security by Default (No Classical-Only Fallback):**
   - Phase 1 (Transport): Mandatory `X25519MLKEM768` (FIPS 203 hybrid) + 32-byte zero-knowledge `RealmProof`.
   - Phase 2 (`KEY_REGISTER` on Stream 0): `ML-DSA-65` (FIPS 204) public key, offline PQ Capability Chain, `RevocationEpoch`, and `HELLO` transcript signature.
   - All subsequent frames reference keys via 32-byte `KeyID`—never embed raw 1,952-byte `ML-DSA-65` public keys inside per-window frames or envelopes.
   - In-flight `FLOW_ACK`s use 32-byte symmetric session MACs; `ML-DSA-65` signatures are emitted only on `KEY_REGISTER`, `SESSION_BIND`, audit checkpoints, and settlement folds.
   - **0-RTT Rule:** `SESSION_BIND`, `FLOW_ACK`, and `CHALLENGE_PROBE` are STRICTLY FORBIDDEN in QUIC 0-RTT early data.
4. **Domain Separation Tags (DSTs):**
   Every signature and MAC MUST prepend its exact `verq-v1-*` ASCII DST defined in `docs/SPEC.md §1.2`.
5. **QUIC-Native Independent Streams & Hard Caps:**
   - Control frames run on bidirectional `Stream 0`. Each byte-range transfer opens an independent Data Stream (`RANGE_OPEN 0x07` + range-amortized interleaved Merkle/Bao stream).
   - Range cancellation uses native QUIC `STOP_SENDING (ERR_RANGE_CANCELLED)`. NEVER add a `CANCEL_RANGE` frame.
   - Enforce normative hard caps: Control frame $\le 64\text{ KiB}$, `BITFIELD` RLE intervals $\le 64\text{ KiB}$, `ReferrerEnvelope` $\le 16\text{ KiB}$, Slice Quantum $= 16\text{ KiB}$.
   - Respect TLV/Extension parity: **Even IDs = Critical** (fail closed), **Odd IDs = Ignorable** (skip via length).
6. **Verify-Before-Ack & Atomic Settlement Bounds:**
   - A receiver MUST NEVER emit a `FLOW_ACK` incrementing `CumulativeVerifiedSlices` for any 16 KiB slice that has not passed `IntegrityProfile::verify_slice`.
   - Pricing (`AskRatePerSlice`) is strictly `u128` atomic units per 16 KiB slice (ceiling-rounded, minimum 1 slice).
   - `ReceiptPolicy` (`NONE`, `AUDIT_ONLY`, `SETTLEMENT_LINKED`) is strictly orthogonal to `SettlementProfile` (`none/v1`, `direct-escrow/v1`, `clearinghouse/v1`).
   - Legacy blockchain signatures (e.g., EVM `secp256k1`, Solana `Ed25519`) MUST remain quarantined inside their specific Layer 4A `SettlementDriver` crate and NEVER leak into `verq-core` or `verq-wire`.

---

## 3. Forbidden Legacy Concepts (Anti-Regression Guardrails)

Do NOT introduce, reference, or re-implement any of the following rejected designs:
- Legacy names: `b3x`, `Payana`, `Pinata` (always use `VERQ`, `verq/1`, `verq://`).
- Lockstep 16 KiB slice-for-signature loops (always use pipelined 256 KiB $\rightarrow$ 4 MiB AIMD credit windows).
- Pairwise $N \times M$ on-chain payment channels (always use payer-side TAP/RAV `direct-escrow/v1` or pooled `clearinghouse/v1`).
- `USDT` as the default settlement asset (default is regulated `USDC`, while contracts remain asset-agnostic).
- Ad-funded streaming, OpenRTB Ad-Brokers, browser WASM "secure enclaves"/DRM, or `CANCEL_RANGE` wire frames.
- Browser bulk data streaming over Iroh's relay-only WASM transport (browsers MUST dial Edge Seeders directly via WebTransport + AutoTLS or WSS fallback).

---

## 4. Workspace Architecture & Coding Standards

### Crate Dependency DAG (Strict Hexagonal Architecture — Zero Circular Dependencies)
```text
verq-core          (Traits, ContentID, error types, zero I/O, no_std-compatible core)
  ├── verq-crypto  (aws-lc-rs PQ primitives, BLAKE3 .obao4, FIPS SHA-256 Merkle, DSTs)
  ├── verq-wire    (Deterministic big-endian + LEB128 codec for 11 frames, AIMD state machine)
  └── verq-transport (Iroh 1.3+ QUIC, WebTransport+AutoTLS, PQ-mTLS bindings)
        └── verq-node  (Layer 4 drivers, Layer 5 swarm router, storage store, Pinning SLA probes)
              ├── verq-wasm (Browser WebTransport/WSS client SDK)
              └── verq-cli  (CLI + Layer 5.5 drop-in adapters: s3-bridge, oci-snapshotter, otel-sink)

```

### Mandatory Code Quality Rules

* `#![forbid(unsafe_code)]` in `verq-core` and `verq-wire`. Any `unsafe` required for FFI/SIMD outside those crates must be isolated, minimal, and explicitly documented.
* **Zero Hardcoding:** Never hardcode endpoints, contract addresses, token addresses, or realm secrets into core libraries. Inject all configuration via typed traits and validated config structs.
* **FIPS 140-3 Build Gate:** All cryptographic abstractions must compile cleanly under both default features (`BLAKE3_BAO4`) and `--features fips-strict` (linking exclusively against `aws-lc-rs` FIPS-validated primitives with zero unvalidated hash/AEAD calls).
* **Deterministic Wire Encoding:** Reject non-minimal LEB128 varints with `ERR_MALFORMED_FRAME`. Never use JSON on the wire; canonical DAG-CBOR is permitted only inside detached `ReferrerEnvelope` and `STREAM_MANIFEST` payloads.
* **License:** All source files and crates are dual-licensed under `MIT OR Apache-2.0`.

---

## 5. Mandatory Pre-Commit Verification Gates

Before marking any protocol or codec task complete, verify:

1. `cargo fmt --all -- --check` passes with zero diffs.
2. `cargo clippy --workspace --all-targets -- -D warnings` passes with zero warnings.
3. `cargo test --workspace` passes, including all Golden Binary Test Vectors and GREASE TLV conformance tests.
4. `cargo check --workspace --no-default-features --features fips-strict` compiles cleanly.
5. Any modification to `verq-wire` state transitions updates and re-verifies the `Stateright` / `TLA+` safety properties (`BoundedHostRisk`, `VerifyBeforeAck`, `DeadlockFreedom`).