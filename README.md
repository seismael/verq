# VERQ — Verifiable Exchange over QUIC

> **Post-Quantum, Algorithm-Agile, Verifiable Bulk Data Exchange (`verq/1`)**

**Protocol Version:** `1.0-draft` (`0x0001`) · **ALPN:** `verq/1` · **URI:** `verq://<base32-content-id>` · **License:** `MIT OR Apache-2.0` · **Status:** Specification Frozen (Phase 1 `v0.1` Implementation Ready)

---

## Overview

**VERQ** (*Verifiable Exchange over QUIC*) is a minimal Layer 3 **Narrow Waist** protocol for verifiable, cross-boundary bulk data movement (10 MiB to 100+ TiB).

Today, small RPCs and centralized static assets work cleanly over HTTP/3 and S3, but bulk data crossing trust boundaries forces engineering teams into fragile application-layer workarounds—whole-file checksums that fail only after 500 GiB transfers, $50K–$200K/yr proprietary WAN accelerators, unverified `x402` payment headers, and cluster-only P2P daemons that cannot cross public or multi-cloud boundaries.

VERQ collapses four previously incompatible planes—**trustless 16 KiB Merkle streaming**, **post-quantum wire and realm isolation**, **zero-cost non-repudiable delivery auditing**, and **verify-before-pay economic settlement**—into one lean, algorithm-agile QUIC wire machine.

### Explicit Scope Boundaries
* **Opaque Bytes Only (Zero Payload Encryption in Core):** VERQ secures the *wire* and *access realms* with mandatory Post-Quantum cryptography, while keeping payload encryption at rest strictly outside Layers 0–3. Applications apply `Encrypt-then-Hash` (FIPS AES-256-GCM, XChaCha20-Poly1305, MLS, or plaintext) above Layer 4 before computing a `ContentID`.
* **Not a General Web Replacement:** VERQ is engineered for bulk immutable blobs, collections, and causal segment streams—not small web assets (<1 MiB), interactive APIs, or mutable transactional databases.

---

## Core Protocol Invariants

* **Algorithm-Agile 35-Byte `ContentID`:** Fixed `IntegrityProfileID (u16) || ObjectKind (u8) || RootDigest ([u8; 32])` supporting `0x0001` (`BLAKE3_BAO4`, 16 KiB `.obao4`, **MTI Default**), `0x0002` (`SHA256_MERKLE16K`, **MTI for FIPS 140-3 strict builds** via `aws-lc-rs`), and `0x8000–0xFFFF` future profiles. Supports `RAW_BLOB (0x00)`, `HASH_SEQ (0x01)`, and multi-parent `STREAM_MANIFEST (0x02)` causal DAGs with compaction checkpoints.
* **Post-Quantum by Default (Zero Classical-Only Fallback):** Two-phase handshake avoiding QUIC's 1,200-byte initial MTU cliff:
  1. **Phase 1:** Mandatory TLS 1.3 `X25519MLKEM768` (FIPS 203 hybrid) + 32-byte zero-knowledge `RealmProof` (`verq-v1-realm-proof`) that hides private organizational realms on mismatch.
  2. **Phase 2 (`KEY_REGISTER`):** Post-validation `ML-DSA-65` (FIPS 204) public key, offline PQ Capability Chains, monotonic `RevocationEpoch`, and anti-downgrade `HELLO` transcript signature. All subsequent frames reference 32-byte `KeyID`s and authenticate in-flight `FLOW_ACK`s with 32-byte symmetric session MACs.
* **QUIC-Native 11-Frame Wire Machine:** Bidirectional Control Stream (`Stream 0`) separated from independent per-range Data Streams (`RANGE_OPEN 0x07` + range-amortized interleaved Merkle/Bao streaming at ~0.39% proof overhead). Instantaneous range cancellation uses native QUIC `STOP_SENDING (ERR_RANGE_CANCELLED)` with zero Head-of-Line stalls. `BITFIELD (0x06)` is strictly RLE-encoded and hard-capped at `64 KiB`.
* **Verify-Before-Ack & Bounded Credit Risk:** Receivers never advance `FLOW_ACK` for unverified 16 KiB slices. Paid sessions scale via pipelined AIMD credit windows (`256 KiB` initial → `4 MiB` ceiling, >300 Mbps at 100 ms RTT), atomic `u128` pricing per 16 KiB slice, and quoted `(MinThroughputBps, MaxSliceLatencyMs)` tarpit watchdogs.
* **Orthogonal Auditing & Three-Tier Settlement:** `ReceiptPolicy` (`NONE`, `AUDIT_ONLY`, `SETTLEMENT_LINKED`) is fully independent of `SettlementDriver` (`none/v1` MTI default, `direct-escrow/v1` ownerless zero-fee TAP/RAV defaulting to USDC, and `clearinghouse/v1` for `x402` v2 and Enterprise FinOps quotas). Native `CHALLENGE_PROBE (0x0A)` supports Proof-of-Custody Pinning SLAs.
* **Dual-Path Connectivity:** Native `iroh` v1.3+ QUIC (~90% direct UDP hole-punching) and `TCP + PQ-mTLS` for daemons/clusters; direct HTTP/3 **WebTransport + AutoTLS** (`*.<base36-id>.verq.direct`) with `WSS` fallback for browsers.

---

## The 7-Layer Reference Stack

| Layer | Name | Responsibility |
| :---: | :--- | :--- |
| **6** | **Domain Applications** | Payload encryption at rest (Encrypt-then-Hash), UIs, AI model loaders, catalogs, KMS/DRM. |
| **5.5** | **Drop-In Adapters** | Zero-rewrite gateways: `s3-bridge`, `oci-snapshotter` (FUSE), `otel-audit-sink`, `x402` bridge. |
| **5** | **Swarm Runtime & SDK** | Multi-peer cost/RTT scheduler, `.data`/`.obao4`/`.bitfield` store, FastCDC delta chunker, `verq-wasm`. |
| **4** | **Pluggable Control Planes** | Orthogonal seams: **4A** `SettlementDriver`, **4B** `DiscoveryProvider`, **4C** `KeyEnvelope`, **4D** signed `ReferrerEnvelopes`. |
| **3** | **Narrow Waist Wire Machine** | **Frozen Core:** 11 binary frames, independent Data Streams, Verify-Before-Ack, AIMD window, `CHALLENGE_PROBE`. |
| **2** | **Realm & Access Control** | `RealmProof` isolation, `ML-DSA-65` `KeyID` registration, offline PQ Capability Chains, `RevocationEpoch`, 0-RTT bans. |
| **1** | **Cryptographic Data Model** | 35-byte `ContentID`, algorithm-agile 16 KiB Merkle/Bao verification (`0x0001` / `0x0002`), `ObjectKind`s. |
| **0** | **Transport Substrate** | `X25519MLKEM768` over Iroh QUIC, HTTP/3 WebTransport + AutoTLS, `WSS`, or `TCP + PQ-mTLS`. |

### Orthogonal Deployment Modes (One Binary, Four Topologies)

| Deployment Archetype | Realm (`L2`) | Receipt Policy (`L3`) | Settlement (`L4A`) | Payload State (`L6`) |
| :--- | :--- | :--- | :--- | :--- |
| **Air-Gapped Corporate Intranet** | Private | `NONE` or `AUDIT_ONLY` | `none/v1` ($0) | Plaintext or Corp-Encrypted |
| **Regulated Healthcare / Defense MFT** | Consortium Private | `AUDIT_ONLY` (FIPS `0x0002`) | `none/v1` ($0) | App-Encrypted (FIPS AES-256-GCM) |
| **Multi-Cloud FinOps Burst** | Private / Public | `SETTLEMENT_LINKED` | `clearinghouse/v1` | App-Encrypted (Encrypt-then-Hash) |
| **Public AI Weights & `x402` Swarm** | Public (`0x00..00`) | `SETTLEMENT_LINKED` | `direct-escrow/v1` (USDC) / `x402` | Plaintext or Paywall-Encrypted |

---

## Repository Structure

```text
verq/
├── AGENTS.md                         # Binding engineering & AI agent governance contract
├── README.md                         # Project overview and quick navigation
├── docs/
│   ├── INDEX.md                      # Master index, normative precedence, & role-based guides
│   ├── SPEC.md                       # [NORMATIVE] Layer 1-3 wire protocol, 11 frames, & Rust traits
│   ├── ARCHITECTURE.md               # 7-Layer Reference Stack, crate DAG, & industry traces
│   ├── SECURITY_MODEL.md             # Threat model, PQ suite, FIPS 140-3 boundary, & non-goals
│   ├── ECONOMICS_AND_SETTLEMENT.md   # Three-tier settlement, AIMD risk bounds, & Pinning SLAs
│   ├── ADRS.md                       # Accepted decisions & permanently rejected legacy designs
│   ├── VERIFICATION_PLAN.md          # Stateright/TLA+ proofs, Golden Vectors, & chaos gates
│   └── ROADMAP.md                    # Phased v0.1-v1.0 execution plan & drop-in adapters
├── crates/                           # [Phase 1+] Hexagonal Rust workspace (zero circular deps)
│   ├── verq-core/                    # Frozen traits, 35B ContentID, ErrorCode (#![forbid(unsafe_code)])
│   ├── verq-crypto/                  # aws-lc-rs PQ primitives, BLAKE3 .obao4, FIPS SHA-256 Merkle
│   ├── verq-wire/                    # Deterministic 11-frame codec & AIMD state machine
│   ├── verq-transport/               # Iroh QUIC, WebTransport + AutoTLS, PQ-mTLS bindings
│   ├── verq-node/                    # Layer 4 drivers, Layer 5 swarm router, storage, SLA probes
│   ├── verq-wasm/                    # Browser WebTransport / WSS client SDK
│   └── verq-cli/                     # CLI + Layer 5.5 adapters (s3-bridge, oci-snapshotter, otel-sink)
├── contracts/                        # [Phase 3] Ownerless, zero-fee EVM & Solana TAP/RAV escrows
└── formal/                           # [Phase 1] Stateright / TLA+ models & Golden Binary Test Vectors
```

---

## Documentation Suite

Read [`docs/INDEX.md`](./docs/INDEX.md) for role-based onboarding. In any conflict, normative precedence strictly follows:

1. [`docs/SPEC.md`](./docs/SPEC.md) — **Normative Source of Truth** (wire layouts, DSTs, error registry, `verq-core` traits)
2. [`AGENTS.md`](./AGENTS.md) — **Governance** (hard invariants, forbidden regressions, CI gates)
3. [`docs/ADRS.md`](./docs/ADRS.md) — **Normative Record** (ADR-001 through ADR-012)
4. [`docs/SECURITY_MODEL.md`](./docs/SECURITY_MODEL.md) — **Normative Security** (threat model, FIPS 140-3 boundary, cryptographic quarantine)
5. [`docs/ECONOMICS_AND_SETTLEMENT.md`](./docs/ECONOMICS_AND_SETTLEMENT.md) — **Economic Spec** (TAP/RAV, `clearinghouse/v1`, Pinning SLAs)
6. [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md) — **Reference Architecture**
7. [`docs/VERIFICATION_PLAN.md`](./docs/VERIFICATION_PLAN.md) — **Formal Verification & Chaos Gates**
8. [`docs/ROADMAP.md`](./docs/ROADMAP.md) — **Phased Execution Plan**

---

## Roadmap & Verification Gates

No release candidate (`v1.0-rc1`) is tagged until all five automated verification gates in [`docs/VERIFICATION_PLAN.md`](./docs/VERIFICATION_PLAN.md) pass (`Stateright`/`TLA+` formal invariants, 6 Golden Binary Test Vector suites, `tc netem` WAN chaos benchmarks, FIPS 140-3 symbol quarantine audit, and Foundry contract invariants).

| Phase | Release | Scope |
| :--- | :---: | :--- |
| **Phase 1** | `v0.1` | `verq-core`, `verq-crypto` (`0x0001` & FIPS `0x0002`), `verq-wire`, `Stateright`/`TLA+` model, Golden Test Vectors |
| **Phase 2** | `v0.2` | `iroh` QUIC + `RealmProof`, storage engine, `AUDIT_ONLY`, `verq-cli` + `s3-bridge` / `oci-snapshotter` / `otel-audit-sink` |
| **Phase 3** | `v0.3` | Ownerless `VerqEscrow` (USDC), TAP/RAV `direct-escrow/v1`, `x402` v2 & FinOps `clearinghouse/v1`, `CHALLENGE_PROBE` SLAs |
| **Phase 4** | `v0.4` | WebTransport + AutoTLS, `verq-wasm` browser SDK, Delegated HTTP Router, `ReferrerEnvelopes`, DAG compaction |
| **Phase 5** | `v1.0` | Third-party cryptographic & contract audits, AI Model Swarm & Enterprise Sync pilots, `verq/1` freeze |

### Mandatory Workspace Verification Commands (Phase 1+)

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo check --workspace --no-default-features --features fips-strict
```

---

## License

Dual-licensed under either of:

* **Apache License, Version 2.0** (`LICENSE-APACHE`)
* **MIT License** (`LICENSE-MIT`)

at your option. Unless explicitly stated otherwise, any contribution intentionally submitted for inclusion in this repository shall be dual-licensed as above, without any additional terms or conditions.