# VERQ Formal Verification & Conformance Plan (`VERIFICATION_PLAN.md`)

**Protocol:** VERQ (*Verifiable Exchange over QUIC*, ALPN `verq/1`)  
**Status:** Normative Verification Gate Specification (Aligned with [`docs/SPEC.md`](./SPEC.md) v1.0-draft)  
**License:** Dual `MIT OR Apache-2.0`

---

## 1. Verification Philosophy: Machine-Checked Proofs Over Prose

A wire protocol carrying post-quantum security claims, FIPS 140-3 compliance paths, and automated stablecoin settlement cannot rely on ad-hoc unit tests. No release candidate (`v1.0-rc1`) may be tagged until all **five verification gates** below pass deterministically in CI:

1. **Gate 1 — Formal State-Machine Verification (`Stateright` / `TLA+`)**
2. **Gate 2 — Golden Binary Test Vectors & Parser Conformance (Cross-Language)**
3. **Gate 3 — Adversarial Chaos & WAN Performance Benchmarks**
4. **Gate 4 — FIPS 140-3 Strict Build & Symbol Quarantine Audit**
5. **Gate 5 — Layer 4A Settlement Contract Invariant & Fuzzing Suite**

All verification artifacts live under `./formal/` and `./tests/` inside the workspace.

---

## 2. Gate 1: Formal State-Machine Model (`Stateright` / `TLA+`)

The `verq-wire` state machine MUST be modeled in **Stateright** (executable Rust model checker sharing state-transition logic directly with `verq-wire`) with a mirrored **TLA+** specification under `formal/tla/VerqWire.tla`.

### 2.1 Modeled Environment & Adversary
The model explores all reachable interleavings across:
* Arbitrary packet drops, reorderings, and stream resets (`STOP_SENDING` / `RESET_STREAM`) across Control Stream `0` and up to `N` concurrent Data Streams.
* Mid-transfer QUIC connection drops followed by `SESSION_BIND (Flags |= IS_RESUME)`.
* Byzantine Seeder actions (forging slice payloads, violating `MaxSliceLatencyMs`, withholding `RANGE_OPEN`, replaying stale quotes).
* Byzantine Client actions (withholding `FLOW_ACK`, injecting `SESSION_BIND`/`FLOW_ACK` in 0-RTT, replaying non-monotonic `CumulativeVerifiedSlices`, exceeding `MaxDataStreams`).

### 2.2 Mandatory Formal Safety & Liveness Properties

| Property ID | Classification | Formal Invariant Statement |
| :--- | :--- | :--- |
| **`INV-01` (`BoundedHostRisk`)** | Safety | At every state $s$ in `SETTLEMENT_LINKED` mode: $\text{UnpaidDeliveredBytes}(s) \le \text{ActiveCreditWindow}(s) \le \text{MaxCreditWindowBytes}$. |
| **`INV-02` (`VerifyBeforeAck`)** | Safety | A client transitions `CumulativeVerifiedSlices` from $k \to k + \Delta$ **iff** all $\Delta$ slices returned `Ok(())` from `IntegrityProfile::verify_slice` against the session's `ContentID`. |
| **`INV-03` (`MonotonicAccounting`)** | Safety | Across all `FLOW_ACK`s and `IS_RESUME` reconciliations within a `SessionID`, `CumulativeVerifiedSlices` and `CumulativeUnits` are strictly monotonically non-decreasing, and $\text{CumulativeUnits} = \text{CumulativeVerifiedSlices} \times \text{AskRatePerSlice}$ (saturating `u128`). |
| **`INV-04` (`NoZeroRttMutation`)** | Safety | Any state transition receiving `SESSION_BIND (0x05)`, `FLOW_ACK (0x08)`, or `CHALLENGE_PROBE (0x0A)` while `TransportState == EarlyData0RTT` MUST immediately enter `Closed(ERR_PROTOCOL_VIOLATION)` with zero ledger mutation. |
| **`INV-05` (`ZeroLeakageRealmFail`)** | Safety | Any Phase-1 connection failing `RealmProof` verification MUST terminate prior to `HELLO` processing and MUST NEVER transition into `KEY_REGISTER` or reveal internal `RealmID` / `RevocationEpoch` values. |
| **`INV-06` (`DeadlockFreedom`)** | Liveness | Under fair message delivery between honest peers, concurrent `STOP_SENDING (ERR_RANGE_CANCELLED)` events, AIMD window reductions (down to `64 KiB` floor), and `KEY_REGISTER` root rotations never stall Control Stream `0` or prevent clean completion/termination. |

---

## 3. Gate 2: Golden Binary Test Vectors & Parser Conformance

To guarantee bit-for-bit interoperability across Rust, WASM, Go, C++, and Python implementations, `formal/vectors/` MUST contain deterministic, human-readable JSON/hex Golden Test Vectors verified on every `cargo test --workspace` run.

### 3.1 Normative Test Vector Categories

| Vector File | Coverage & Exact Assertions |
| :--- | :--- |
| `01_content_id_and_integrity.json` | 35-byte `ContentID` encoding (`IntegrityProfileID \|\| ObjectKind \|\| RootDigest`), lowercase RFC 4648 base32 `verq://` URI encoding/decoding, `0x0001` (`BLAKE3_BAO4` 16 KiB `.obao4`) and `0x0002` (`SHA256_MERKLE16K`) roots and range-amortized proofs for edge sizes: `0 B`, `1 B`, `16,383 B`, `16,384 B`, `16,385 B`, `1 MiB`, and `100 MiB`. |
| `02_varint_and_framing.json` | Canonical LEB128 varint boundary encodings (`0`, `127`, `128`, `16383`, `u64::MAX`), **mandatory rejection (`ERR_MALFORMED_FRAME 0x0002`)** of overlong/non-minimal varints (e.g., `0x80 0x00` for `0`), truncated frames, and unknown core frame IDs (`0x0C–0x7F` $\to$ `ERR_PROTOCOL_VIOLATION 0x0001`). |
| `03_tlv_grease_and_caps.json` | Even-ID unknown TLV/extension frames (`0x0400`, `0x80`) MUST fail closed with `ERR_UNSUPPORTED_CRITICAL (0x0003)`; Odd-ID unknown and GREASE TLVs (`0x0A0B`, `0x1A1B`, `0x2A2B`, `0x3A3B`) MUST skip cleanly; W3C `traceparent` (`0x0101`) rejection/suppression check when `RealmID == 0x00`. Control frames `65,537 B`, RLE `BITFIELD` `65,537 B`, and `ReferrerEnvelope` `16,385 B` MUST reject with `ERR_LIMIT_EXCEEDED (0x0004)`. |
| `04_pq_handshake_and_dst.json` | Deterministic `verq-v1-*` DST preimage byte dumps (`verq-v1-realm-proof`, `verq-v1-key-reg`, `verq-v1-cap-token`, `verq-v1-session-bind`, `verq-v1-flow-ack-mac`, `verq-v1-flow-ack-sig`, `verq-v1-referrer`, `verq-v1-manifest`), `KeyID` derivation, `HELLO` transcript binding hash, `SessionMacKey` derivation (`BLAKE3-MAC` & FIPS `HMAC-SHA256`), and `RevocationEpoch` / ±60 s TTL skew edge cases (`ERR_CAPABILITY_REVOKED 0x0011`). |
| `05_all_11_wire_frames.json` | Byte-for-byte golden hex dumps of all 11 canonical frames (`0x01` through `0x0B`), including `BITFIELD` RLE intervals representing a 10 TiB blob in 16 bytes, `SESSION_BIND` resume flags, `FLOW_ACK` with and without `HAS_PQ_CHECKPOINT`, and `CHALLENGE_PROBE` challenge/response pairs. |
| `06_referrer_and_dag.json` | Canonical DAG-CBOR deterministic serialization for `ReferrerEnvelope` (`core.descriptor/v1`, `core.key-envelope/v1`, `tags/v1`) and `STREAM_MANIFEST` multi-parent `PrevRoots[]` DAGs with `compaction_horizon`. |

### 3.2 Differential Fuzzing (`cargo-fuzz` / `libFuzzer`)
Run continuous structure-aware fuzzing (`fuzz_frame_decode`, `fuzz_bao_verify`, `fuzz_rle_bitfield`, `fuzz_dag_cbor_envelope`) with a minimum **100M executions per target** prior to release:
* **Zero panics, zero OOM allocations, zero quadratic blowups** on arbitrary adversarial byte streams.
* Round-trip determinism: `decode(encode(frame)) == frame` for every valid generated AST.

---

## 4. Gate 3: Adversarial Chaos & WAN Performance Benchmarks

To prove VERQ's real-world superiority over `rsync`, HTTP/S3, and `IPFS/Kubo`, execute an automated Linux network-namespace (`tc netem`) benchmark and chaos harness (`tests/chaos/`).

### 4.1 Hard Performance Acceptance Thresholds

| Metric | Test Condition | Normative Pass Threshold |
| :--- | :--- | :--- |
| **Sustained WAN Throughput (Paid PQ)** | Single peer, `100 ms` RTT, `0.1%` loss, `IntegrityProfile 0x0001`, `SETTLEMENT_LINKED`, `4 MiB` AIMD window | **$\ge 300\text{ Mbps}$** |
| **Sustained WAN Throughput (FIPS PQ)** | Single peer, `100 ms` RTT, `IntegrityProfile 0x0002` (`SHA256_MERKLE16K`), `AUDIT_ONLY` | **$\ge 250\text{ Mbps}$** |
| **Time-to-First-Verified-Slice (Cold Seek)** | Random-access 16 KiB read at byte offset `50 GiB` of a `100 GiB` blob (`URI-Hint` discovery, 10 ms RTT) | **$\le 200\text{ ms}$** |
| **Range Cancellation Latency** | Rapid seek scrub issuing `STOP_SENDING (ERR_RANGE_CANCELLED)` across 8 active streams | **$\le 1\text{ RTT}$**; zero Head-of-Line stall on surviving streams |
| **Multi-Peer Swarm Scaling** | `10 GiB` blob pulled across `10` heterogeneous seeders (mixed 20–120 ms RTT, 1% loss) | **$\ge 85\%$** aggregate bottleneck utilization; $< 2\%$ duplicate bytes |
| **Merkle Proof Bandwidth Overhead** | Contiguous `100 MiB` range-amortized `.obao4` streaming (`0x0001`) | **$\le 0.45\%$** of payload bytes |

### 4.2 Mandatory Adversarial Chaos Scenarios (All Must Pass)

| Scenario | Fault Injected | Required System Behavior |
| :--- | :--- | :--- |
| **Poisoned Chunk Attack** | Malicious seeder flips 1 bit inside slice `#4,096` of a `1 GiB` swarm transfer. | Client rejects slice immediately with `ERR_HASH_MISMATCH (0x0020)`, does **not** advance `FLOW_ACK`, bans malicious peer locally, and recovers the single 16 KiB slice from an honest peer without restarting the transfer. |
| **Tarpit / Slow-Loris Seeder** | Seeder advertises lowest `AskRatePerSlice` and `MaxSliceLatencyMs = 250 ms`, then stalls 4 seconds per slice. | Client watchdog fires `STOP_SENDING (ERR_SLA_BREACH 0x0021)` within `<= 300 ms`, pays `$0` for undelivered bytes, and shifts range to hedged peer. |
| **Client Credit-Exhaustion Griefing** | Malicious client downloads `256 KiB` and stops sending `FLOW_ACK`s. | Host halts Data Stream writes at exact `256 KiB` ceiling, closes with `ERR_CREDIT_EXHAUSTED (0x0031)` on timeout, and bounds unpaid loss to $\le 256\text{ KiB}$. |
| **Mid-Transfer Network Handoff** | Hard IP change / link drop after `500 MiB` of a `2 GiB` paid transfer. | Client reconnects via `SESSION_BIND (IS_RESUME)` + persisted `.bitfield`; transfer completes with `0` duplicate paid units and `0` re-downloaded verified slices. |
| **0-RTT Replay Injection** | MITM replays captured QUIC 0-RTT packet containing `SESSION_BIND` or `FLOW_ACK`. | Responder rejects immediately with `ERR_PROTOCOL_VIOLATION (0x0001)` before touching settlement state. |
| **Revoked Capability Mid-Session** | Org bumps `RevocationEpoch` after peer offboarding. | Reconnecting or refreshing peer is rejected with `ERR_CAPABILITY_REVOKED (0x0011)` regardless of ±60 s clock drift. |
| **10 TiB Sparse `BITFIELD` Flood** | Adversarial peer sends crafted `65,537 B` RLE `BITFIELD` or overlapping/overflowing intervals. | Parser rejects pre-allocation with `ERR_LIMIT_EXCEEDED (0x0004)` or `ERR_MALFORMED_FRAME (0x0002)`. |

---

## 5. Gate 4: FIPS 140-3 Strict Boundary & Cryptographic Quarantine Audit

Automated CI scripts (`scripts/audit_fips_and_quarantine.sh`) MUST verify two strict binary-level boundaries on every build:

1. **FIPS 140-3 Strict Isolation (`--no-default-features --features fips-strict`):**
   * `cargo tree --no-default-features --features fips-strict` MUST contain **zero** references to `blake3`, `chacha20poly1305`, `ed25519-dalek`, `x25519-dalek`, or `k256`.
   * Symbol inspection (`nm` / `llvm-objdump`) of compiled `verq-crypto` and `verq-cli` artifacts MUST confirm 100% of hashing, HMAC, KDF, `X25519MLKEM768`, and `ML-DSA-65` calls link exclusively into the `aws-lc-rs` FIPS module.
   * Integration test confirms a `fips-strict` node fails closed with `ERR_SUITE_UNSUPPORTED (0x0012)` when dialed by a peer advertising only `IntegrityProfile 0x0001`.
2. **Legacy Blockchain Quarantine (Default Build):**
   * `cargo tree -p verq-core -p verq-crypto -p verq-wire` MUST contain **zero** classical blockchain cryptography dependencies (`k256`, `secp256k1`, `alloy`, `solana-sdk`). Those crates are permitted *strictly* inside isolated Layer 4A driver crates.
3. **Unsafe Code Prohibition:**
   * Verify `#![forbid(unsafe_code)]` is active at crate roots for `verq-core` and `verq-wire`.

---

## 6. Gate 5: Layer 4A Settlement Contract Verification (`contracts/`)

Before any mainnet deployment of `VerqEscrow.sol` (Base / Arbitrum / Polygon) or the Solana Anchor program:

* **Foundry Stateful Invariant & Fuzz Testing ($\ge 100,000$ runs per invariant):**
  * `invariant_solvency`: Sum of all user escrow balances + pending thaws $\le$ contract's ERC-20 token balance at all times.
  * `invariant_monotonic_rav`: Replaying an equal or lower `valueAggregate` RAV ALWAYS reverts; only strictly positive `rav.valueAggregate - alreadyPaid` deltas transfer.
  * `invariant_thaw_protection`: `withdraw()` ALWAYS reverts prior to `thawInitiatedAt + 24 hours`, ensuring honest seeders can front-run withdrawals with valid RAVs.
  * `invariant_ownerless_zero_fee`: Static bytecode & ABI check verifying zero `onlyOwner`, zero `delegatecall`/`upgradeTo`, zero `pause`, and `0%` fee skimming (`transferred == delta`).
* **Gas Overhead Verification:** Automated Foundry gas report verifying single-RAV redemption cost stays **$\le 0.25\%$** of a `$5.00` USDC payout on Base and Polygon PoS.
* **External Security Audit Gate:** Mandatory independent third-party audit covering `verq-crypto`, `verq-wire`, and `VerqEscrow.sol` before removing the `v1.0-draft` status label.

---

## 7. Mandatory CI / Pre-Commit Verification Matrix

Aligned with [`AGENTS.md §5`](../AGENTS.md), every PR must pass all six automated CI jobs:

| CI Job | Command / Tool | Blocking Gate |
| :--- | :--- | :---: |
| **Formatting & Lints** | `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings` | Required |
| **Unit & Golden Vectors** | `cargo test --workspace` (includes all 6 Golden Vector files & GREASE tests) | Required |
| **FIPS Strict Check** | `cargo check --workspace --no-default-features --features fips-strict` + dependency quarantine script | Required |
| **Formal Model Check** | `cargo test -p verq-formal --release` (`Stateright` exhaustive BFS across `INV-01`..`INV-06`) | Required on `verq-wire` changes |
| **Chaos & Benchmark Regression** | `scripts/run_chaos_suite.sh` (nightly & pre-release) | Required for releases |
| **Contract Invariants** | `forge test --fuzz-runs 10000` (on `contracts/` changes) | Required on `contracts/` changes |