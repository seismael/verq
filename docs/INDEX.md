# VERQ Documentation Index

**VERQ** (*Verifiable Exchange over QUIC*) is a post-quantum, algorithm-agile, verifiable bulk data-exchange protocol operating over ALPN `verq/1`. It decouples cryptographic integrity from transport trust and makes economic settlement, discovery, and metadata strictly pluggable.

* **Protocol Version:** `1.0-draft` (Wire Integer: `0x0001`)
* **ALPN / URI Scheme:** `verq/1` / `verq://<base32-content-id>[?p=<peer>&r=<router>&realm=<hex>]`
* **License:** Dual `MIT OR Apache-2.0`

---

## 1. Document Map & Normative Precedence

Documents are ordered by authority. In the event of any discrepancy, higher-precedence **Normative** documents override **Informative** documents.

| Precedence | File | Classification | Scope & Responsibility |
| :---: | :--- | :--- | :--- |
| **1** | [`docs/SPEC.md`](./SPEC.md) | **Normative** | Sole wire authority: 35-byte `ContentID`, 11 canonical binary frames, two-phase PQ handshake, AIMD state machine, deterministic error codes, and `verq-core` Rust trait contracts. |
| **2** | [`AGENTS.md`](../AGENTS.md) | **Governance** | Hard protocol invariants, forbidden legacy anti-patterns, crate dependency DAG, FIPS build gates, and mandatory pre-commit checks. |
| **3** | [`docs/ADRS.md`](./ADRS.md) | **Normative Record** | Binding Architecture Decision Records documenting why core primitives were chosen and which legacy designs are permanently rejected. |
| **4** | [`docs/SECURITY_MODEL.md`](./SECURITY_MODEL.md) | **Normative** | Threat model, mandatory PQ `X25519MLKEM768` + `ML-DSA-65`, FIPS 140-3 `0x0002` path, `RealmProof` isolation, 0-RTT bans, and explicit non-goals. |
| **5** | [`docs/ECONOMICS_AND_SETTLEMENT.md`](./ECONOMICS_AND_SETTLEMENT.md) | **Normative / Economic** | Layer 4A three-tier settlement (`none/v1`, `direct-escrow/v1`, `clearinghouse/v1`), atomic 16 KiB pricing, AIMD risk bounds, and Lane B Pinning SLAs. |
| **6** | [`docs/ARCHITECTURE.md`](./ARCHITECTURE.md) | **Informative** | The 7-Layer Reference Stack (Layers 0–6), Narrow Waist boundaries, workspace crate topology, and cross-industry vertical traces. |
| **7** | [`docs/VERIFICATION_PLAN.md`](./VERIFICATION_PLAN.md) | **Verification** | `TLA+` / `Stateright` safety properties, Golden Binary Test Vectors, GREASE conformance, adversarial chaos benchmarks, and FIPS boundary audits. |
| **8** | [`docs/ROADMAP.md`](./ROADMAP.md) | **Execution** | Phased v0.1–v1.0 build plan, Trojan-Horse adoption wedge, and Layer 5.5 drop-in adapters (`s3-bridge`, `oci-snapshotter`, `otel-audit-sink`, `x402`). |

---

## 2. Role-Based Reading Paths

### Core Protocol & Rust SDK Engineers
1. [`AGENTS.md`](../AGENTS.md) — Lock in hard invariants and forbidden regressions.
2. [`docs/SPEC.md`](./SPEC.md) — Wire framing, state machine, and `verq-core` traits.
3. [`docs/ARCHITECTURE.md`](./ARCHITECTURE.md) — Crate dependency DAG and layer seams.
4. [`docs/VERIFICATION_PLAN.md`](./VERIFICATION_PLAN.md) — Golden test vectors and formal state-machine checks.

### Security & Cryptography Auditors
1. [`docs/SECURITY_MODEL.md`](./SECURITY_MODEL.md) — Adversarial assumptions, PQ suite, and non-goals.
2. [`docs/SPEC.md`](./SPEC.md) (§1–§3, §5) — DSTs, two-phase handshake transcript binding, and error semantics.
3. [`docs/ADRS.md`](./ADRS.md) — Rationale for stripping payload encryption from core and dual FIPS profiles.

### Node Operators, Settlement & Smart Contract Engineers
1. [`docs/ECONOMICS_AND_SETTLEMENT.md`](./ECONOMICS_AND_SETTLEMENT.md) — TAP/RAV escrow, clearinghouse pooling, and Pinning SLA probes.
2. [`docs/SPEC.md`](./SPEC.md) (§4–§6) — `QUOTE`, `SESSION_BIND`, `FLOW_ACK`, `CHALLENGE_PROBE`, and `SettlementDriver` trait.
3. [`docs/ROADMAP.md`](./ROADMAP.md) — Phased rollout from `none/v1` to `direct-escrow/v1` and `x402`.

### Application & Integration Developers (Layer 5.5 / Layer 6)
1. [`docs/ARCHITECTURE.md`](./ARCHITECTURE.md) — How apps plug into Layers 4–6 without touching wire framing.
2. [`docs/ROADMAP.md`](./ROADMAP.md) — Drop-in adapters (`s3-bridge`, `oci-snapshotter`, `verq-wasm`).
3. [`docs/SPEC.md`](./SPEC.md) (§6) — Public Rust/WASM/FFI trait interfaces.

---

## 3. Quick Reference: Frozen v1.0 Baseline

* **Content Identity:** Fixed 35-byte `ContentID = IntegrityProfileID (u16) || ObjectKind (u8) || RootDigest ([u8; 32])`.
* **Mandatory-to-Implement (MTI) Interop Profile:** `IntegrityProfile 0x0001` (`BLAKE3_BAO4`, 16 KiB) — or `0x0002` (`SHA256_MERKLE16K`) for FIPS 140-3 strict builds — over `QUIC / WebTransport` + `none/v1` settlement + `URI-Hint` discovery.
* **Post-Quantum Wire Baseline:** `X25519MLKEM768` (FIPS 203 hybrid) + `RealmProof` in Phase 1; `ML-DSA-65` (FIPS 204) + 32-byte `KeyID` in Phase 2; 32-byte symmetric session MACs on in-flight `FLOW_ACK`s.
* **Payload Secrecy Boundary:** Strictly out of core scope. VERQ transports opaque, integrity-verified bytes; applications apply encryption at rest above Layer 4.
* **Hard Wire Limits:** Control Frame $\le 64\text{ KiB}$ | `BITFIELD` RLE $\le 64\text{ KiB}$ | `ReferrerEnvelope` $\le 16\text{ KiB}$ | Slice Quantum $= 16\text{ KiB}$.