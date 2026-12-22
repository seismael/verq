# VERQ Phased Execution Roadmap (`ROADMAP.md`)

**Protocol:** VERQ (*Verifiable Exchange over QUIC*, ALPN `verq/1`)  
**Status:** Execution Plan (Aligned with [`docs/SPEC.md`](./SPEC.md) & [`docs/VERIFICATION_PLAN.md`](./VERIFICATION_PLAN.md))  
**License:** Dual `MIT OR Apache-2.0`

---

## 1. Go-To-Market & Sequencing Strategy (The Trojan-Horse Wedge)

Protocols fail when they ask enterprises or developers to bet on an unproven universal standard before delivering day-one value. VERQ sequences adoption through a **two-stage wedge** using a single immutable Rust binary:

1. **Stage 1 — Zero-Cost Drop-In Utility (`none/v1` + `AUDIT_ONLY`):** Ship a fast, post-quantum, 16 KiB-verified bulk data engine behind existing S3, OCI, and CLI interfaces (`s3-bridge`, `oci-snapshotter`, `otel-audit-sink`). Teams adopt VERQ immediately at **$0 settlement cost** to accelerate 10–500 GB AI weights, container layers, and regulated cross-org transfers without rewriting applications.
2. **Stage 2 — Single-Config Economic Activation (`direct-escrow/v1` + `clearinghouse/v1`):** Once `verq-node` is running in developer and AI infrastructure pipelines, operators enable paid USDC settlement (`TAP/RAV` and `x402` v2) and Lane B Pinning SLAs (`CHALLENGE_PROBE`) via configuration—bootstrapping real bare-metal seeder liquidity without cold-start token speculation.

---

## 2. Phased Engineering Milestones (v0.1 → v1.0)

### Phase 1 (`v0.1`): Frozen Core, PQ Crypto & Formally Verified Wire Machine
**Objective:** Lock bit-for-bit wire determinism, algorithm-agile verification, and formal safety proofs before writing any network I/O.

* **Deliverables:**
  * `crates/verq-core`: Fixed 35-byte `ContentID`, `ObjectKind`, `ReceiptPolicy`, deterministic `ErrorCode` registry, and the 4 pluggable traits (`IntegrityProfile`, `TransportConnection`, `SettlementDriver`, `DiscoveryProvider`) with `#![forbid(unsafe_code)]`.
  * `crates/verq-crypto`: `aws-lc-rs` integration for `X25519MLKEM768` (FIPS 203), `ML-DSA-65` (FIPS 204), `KeyID` derivation, all 8 `verq-v1-*` DSTs, `IntegrityProfile 0x0001` (`BLAKE3_BAO4` 16 KiB `.obao4`), and `0x0002` (`SHA256_MERKLE16K` under `--features fips-strict`).
  * `crates/verq-wire`: Deterministic big-endian + canonical LEB128 codec for all 11 frames (`0x01–0x0B`), RLE `BITFIELD` (`<= 64 KiB`), TLV parity/GREASE parser, and AIMD credit-window state machine (`256 KiB -> 4 MiB`).
  * `formal/`: `Stateright` executable model + `TLA+` mirror (`VerqWire.tla`) and all 6 Golden Binary Test Vector files (`01` through `06`).
* **Hard Exit Criteria:**
  * Gate 1 (`INV-01` through `INV-06`) passes exhaustive `Stateright` verification.
  * Gate 2 (all 6 Golden Vector files + GREASE + non-minimal varint rejection) passes in CI.
  * Gate 4 (`--no-default-features --features fips-strict` build + symbol/dependency quarantine check) passes with zero unvalidated crypto links.

---

### Phase 2 (`v0.2`): Native Transport, Realm Isolation & Drop-In Zero-Cost Wedge
**Objective:** Deliver a production-usable, zero-cost (`none/v1`) post-quantum bulk data mover and drop-in adapters for multi-cloud AI and regulated enterprise transfers.

* **Deliverables:**
  * `crates/verq-transport`: Native **`iroh` v1.3+** QUIC binding (`verq/1` ALPN, ~90% direct UDP hole-punching), Phase-1 `RealmProof` zero-leakage validation, Phase-2 `KEY_REGISTER` transcript binding, 0-RTT mutation bans, and `TCP + PQ-mTLS` compatibility bridge for air-gapped/K8s clusters.
  * `crates/verq-node` (Core + MTI): Three-file storage engine (`.data`, `.obao4`/`.m16k`, `.bitfield`), multi-peer parallel range scheduler with endgame racing, tarpit SLA watchdog (`ERR_SLA_BREACH`), `none/v1` driver, `AUDIT_ONLY` non-repudiable `ML-DSA-65` checkpoints, offline PQ Capability Chains + `RevocationEpoch`, and `URI-Hint` + internal DNS/K8s/mDNS discovery.
  * `crates/verq-cli` & Layer 5.5 Drop-In Adapters:
    * `verq-cli`: Single-binary publish, pull, swarm sync, and `Realm` capability management.
    * `s3-bridge`: Local S3-compatible HTTP gateway backed by VERQ swarms.
    * `oci-snapshotter`: Containerd / FUSE lazy-mount driver faulting in verified 16 KiB slices on demand.
    * `otel-audit-sink`: Streams `AUDIT_ONLY` PQ delivery proofs to OpenTelemetry / SIEM collectors (with `traceparent` TLV `0x0101` gated strictly to private Realms).
* **Hard Exit Criteria:**
  * Gate 3 performance pass: **$\ge 250\text{ Mbps}$** FIPS `AUDIT_ONLY` / **$\ge 300\text{ Mbps}$** default BLAKE3 on simulated `100 ms` RTT WAN links; **$\le 200\text{ ms}$** random-access cold seek on a `100 GiB` blob.
  * Poisoned-chunk, tarpit-seeder, mid-transfer IP handoff, and revoked-capability chaos scenarios pass automatically.

---

### Phase 3 (`v0.3`): Three-Tier Settlement, `x402` Interop & Pinning SLAs
**Objective:** Activate deterministic, low-gas stablecoin and FinOps settlement to enable profitable bare-metal Cache-to-Earn hosting and verifiable AI agent commerce.

* **Deliverables:**
  * `contracts/`: Ownerless, immutable, zero-fee `VerqEscrow.sol` (Base Sepolia & Arbitrum Sepolia, USDC default, 24-hour `initiateThaw`) and Solana Anchor equivalent—strictly quarantining classical chain keys inside Layer 4A drivers.
  * `direct-escrow/v1` Driver & Stateless Aggregator: TAP/RAV receipt folding (`FLOW_ACK` symmetric MACs $\to$ periodic signed RAVs), session resumption (`IS_RESUME`), and automated threshold redemption.
  * `clearinghouse/v1` Drivers:
    * **x402 v2 Bridge:** Enables one-shot AI agent USDC payments pooled via facilitators (eliminating the 1-seeder $\times$ 1,000-tiny-payers dust trap).
    * **Enterprise FinOps Quota Driver:** Signed JWT/metered quota settlement for zero-crypto B2B and internal cloud chargebacks.
  * **Lane B Pinning SLA Engine:** Automated `CHALLENGE_PROBE (0x0A)` responder in `verq-node`, lightweight standalone Checker Node daemon, and Cache-to-Earn profitability evictor.
* **Hard Exit Criteria:**
  * Gate 5 Foundry stateful invariant and fuzzing suite ($\ge 100{,}000$ runs) passes with **$\le 0.25\%$** gas overhead per `$5.00` RAV on Base.
  * End-to-end `x402` AI agent test fetches and verifies a `10 GiB` model checkpoint across 10 competing seeders with zero unpaid griefing loss above `ActiveCreditWindow`.

---

### Phase 4 (`v0.4`): Browser Dual-Path WebTransport, AutoTLS & Rich Metadata
**Objective:** Unlock zero-install browser clients without relay/TURN taxes and complete Layer 4D provenance and collaborative DAG support.

* **Deliverables:**
  * **Edge Seeder WebTransport + AutoTLS:** HTTP/3 WebTransport + HTTPS/2 `WSS` fallback listener in `verq-node` paired with an open-source stateless ACME DNS-01 AutoTLS broker (`*.<base36-id>.verq.direct`).
  * `crates/verq-wasm`: Browser WebAssembly SDK compiling `verq-wire` + `IntegrityProfile` verifier, dialing Edge Seeders directly over WebTransport/WSS (bypassing Iroh's relay-only WASM ceiling).
  * **Layer 4B/4D Extensions:** Delegated HTTP Router reference service (`< 150 ms` peer discovery), `META_QUERY/RES (0x09)` detached `ReferrerEnvelope` engine (`core.descriptor/v1`, `core.key-envelope/v1`, `tags/v1`, Issuer Web-of-Trust filtering), and `STREAM_MANIFEST (0x02)` multi-parent `PrevRoots[]` DAG compaction (`COMPACTION_CHECKPOINT`).
* **Hard Exit Criteria:**
  * Cross-browser verification (Chrome, Firefox, Edge, Safari 26.4+) streaming verified `16 KiB` slices directly from public Edge Seeders over WebTransport and degrading cleanly to `WSS` when UDP/443 is blocked.
  * Range scrubbing cancellation completes within **$\le 1\text{ RTT}$** via native stream reset.

---

### Phase 5 (`v1.0-rc1` → `v1.0`): External Audits, Pilots & Protocol Freeze
**Objective:** Prove security, operator profitability, and enterprise reliability in live production before freezing `verq/1`.

* **Deliverables:**
  * **Independent Security Audits:** Third-party cryptographic review of `verq-crypto` (PQ handshake, DSTs, FIPS boundary), `verq-wire` (fuzzing & parser hardening), and `VerqEscrow.sol` / Anchor settlement contracts.
  * **Pilot #1 (Open AI Model Swarm):** Distribute `40–140 GiB` open-weight GGUF/Safetensors checkpoints across bare-metal Hetzner and regional edge seeders settling in native Base USDC via `direct-escrow/v1` and `x402` v2—publishing open empirical telemetry on throughput, gas overhead (<0.2%), and net seeder margins.
  * **Pilot #2 (Zero-Cost Audited Multi-Cloud / Enterprise Sync):** Deploy `s3-bridge` + `oci-snapshotter` + `otel-audit-sink` across multi-cloud clusters in a private `RealmID` with `IntegrityProfile 0x0002` (FIPS) and `AUDIT_ONLY` receipts.
  * **v1.0 Protocol Freeze:** Publish immutable `verq/1` RFC, permanent Golden Test Vectors, and crates to `crates.io` under `MIT OR Apache-2.0`.

---

## 3. Milestone Summary & Staffing Profile

Consistent with lean Rust systems-protocol execution (2–3 senior systems/crypto engineers wrapping one Rust core in WASM/FFI rather than fragmented multi-language rewrites):

| Phase | Target Release | Primary Focus | Verification Gates Cleared |
| :--- | :---: | :--- | :--- |
| **Phase 1** | `v0.1` | Core traits, PQ crypto (`0x0001`/`0x0002`), 11-frame codec, formal model | Gates 1, 2, 4 |
| **Phase 2** | `v0.2` | Iroh QUIC, `RealmProof`, storage engine, CLI + `s3-bridge`/`oci-snapshotter`/`otel-sink` | Gate 3 (Zero-Cost & Chaos) |
| **Phase 3** | `v0.3` | `VerqEscrow`, TAP/RAV, `x402` v2, FinOps quota, `CHALLENGE_PROBE` Pinning SLAs | Gate 5 + Paid Chaos |
| **Phase 4** | `v0.4` | WebTransport + AutoTLS, `verq-wasm`, Delegated Router, `ReferrerEnvelopes`, DAG compaction | Browser Interop + E2E Chaos |
| **Phase 5** | `v1.0` | Third-party audits, AI Model Swarm Pilot + Enterprise Sync Pilot, `verq/1` freeze | All 5 Gates + External Audit |

---

## 4. Explicit Scope Guardrails (Anti-Bloat Rules)

To protect delivery velocity and prevent second-system collapse, the core team MUST NOT build any of the following during `v0.1–v1.0`:
* Custom consumer media players, catalog UIs, search engines, or rating systems (Layer 6 belongs strictly to downstream applications).
* Payload DRM, browser WASM memory-secrecy schemes, or centralized decryption key servers.
* Programmatic OpenRTB ad-brokers or custodial fiat-to-crypto payment rails.
* Custom replacements for QUIC congestion control or bespoke Layer 1 blockchains.