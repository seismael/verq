# VERQ Reference Architecture (`ARCHITECTURE.md`)

**Protocol:** VERQ (*Verifiable Exchange over QUIC*, ALPN `verq/1`)  
**Status:** Informative Architecture Guide (Normative wire rules reside in [`docs/SPEC.md`](./SPEC.md))  
**License:** Dual `MIT OR Apache-2.0`

---

## 1. Architectural Philosophy: The Hourglass ("Narrow Waist")

Universal data protocols fail when they standardize domain semantics (media codecs, folder schemas, ad networks, or specific blockchains) and succeed when they freeze a minimal **Narrow Waist** while pushing innovation strictly above and below it.

VERQ is structured around three foundational separation principles:
1. **Integrity Is Decoupled From Trust:** Every 16 KiB slice is mathematically self-verifying against its 35-byte `ContentID` before it is written to disk or acknowledged for payment. Clients never trust hosts, relays, or caches to behave honestly.
2. **Transport Integrity Is Decoupled From Payload Secrecy:** VERQ's core (Layers 0–3) secures the *wire* and *access realms* with mandatory Post-Quantum cryptography, while treating payload bytes as completely opaque. Applications apply encryption at rest (AES-256-GCM, XChaCha20-Poly1305, MLS, DRM, or plaintext) above Layer 4 before hashing.
3. **Metering Is Decoupled From Monetization:** Cryptographic delivery receipts (`ReceiptPolicy`) are independent of monetary settlement (`SettlementDriver`). An air-gapped enterprise runs at `$0` cost with non-repudiable `AUDIT_ONLY` proofs using the exact same wire machine as a commercial USDC swarm.

---

## 2. The 7-Layer Reference Stack (Layers 0–6)

```text
+=============================================================================+
| LAYER 6: DOMAIN APPLICATIONS & USER EXPERIENCE                              |
| AI Model Loaders | Enterprise Workspaces | Regulated MFT | Fleet OTA | Apps |
| (Payload Encryption at Rest, UI, Search Catalogs, Human Ratings, DRM/KMS)   |
+=============================================================================+
| LAYER 5.5: ZERO-REWRITE DROP-IN ADAPTERS                                    |
| s3-bridge (S3 API) | oci-snapshotter (FUSE) | otel-audit-sink | x402 Bridge |
+-----------------------------------------------------------------------------+
| LAYER 5: SWARM INTELLIGENCE & RUNTIME SDK                                   |
| Cost/RTT/QoS Peer Router | .data/.obao4/.bitfield Store | Cache-to-Earn     |
| FastCDC Delta Chunker | Pinning SLA Responder | Browser WASM Client         |
+=============================================================================+
| LAYER 4: PLUGGABLE CONTROL PLANES (Orthogonal Seams)                        |
| [4A SettlementDriver]  [4B DiscoveryProvider]  [4C Key Conventions]         |
| none/v1 (MTI)          URI Hints (MTI)         Opaque KeyEnvelope           |
| direct-escrow/v1       K8s / DNS / mDNS        (OIDC / MLS / PQ-Wrap / KMS) |
| clearinghouse/v1       Delegated HTTP / DHT    [4D Referrer Envelopes]      |
|                                                DAG-CBOR + ML-DSA-65 + WoT   |
+=============================================================================+
| LAYER 3: VERIFIABLE TRANSFER & METERING WIRE MACHINE  <-- THE NARROW WAIST  |
| 11 Canonical Binary Frames | Control Stream 0 + Independent Data Streams N  |
| Range-Amortized Merkle Streaming | RLE BITFIELD | AIMD Window | SLA Monitor |
+=============================================================================+
| LAYER 2: REALM ISOLATION & CAPABILITY ACCESS CONTROL                        |
| Phase-1 RealmProof (Zero-Leakage) | Phase-2 ML-DSA-65 KeyID Registration    |
| Offline PQ Capability Chains | Monotonic RevocationEpoch | 0-RTT Guardrails |
+=============================================================================+
| LAYER 1: ALGORITHM-AGILE CRYPTOGRAPHIC DATA MODEL                           |
| 35-Byte ContentID (IntegrityProfileID || ObjectKind || RootDigest)          |
| 0x0001 BLAKE3_BAO4 (MTI) | 0x0002 SHA256_MERKLE16K (FIPS 140-3 MTI)         |
| ObjectKinds: RAW_BLOB | HASH_SEQ | STREAM_MANIFEST (PrevRoots[] + Compaction)|
+=============================================================================+
| LAYER 0: SUBSTRATE & MULTIPLEXED TRANSPORT BINDING                          |
| Native: Iroh 1.3+ QUIC (UDP NAT Traversal) | TCP + PQ-mTLS (Data Center)    |
| Browser: HTTP/3 WebTransport + AutoTLS (*.verq.direct) | WSS Fallback       |
+=============================================================================+
```

### Layer Responsibilities & Strict Exclusions

| Layer | Core Responsibility | Explicitly Forbidden at This Layer |
| :--- | :--- | :--- |
| **Layer 0 (Transport)** | Moves ordered, independent multiplexed byte streams over `X25519MLKEM768`-protected channels; handles NAT traversal and address validation. | Parsing `ContentID`s, inspecting byte payloads, or executing settlement logic. |
| **Layer 1 (Data Model)** | Defines self-describing 35-byte `ContentID`s, 16 KiB Merkle/Bao verification profiles (`0x0001`, `0x0002`), and structural kinds (`RAW_BLOB`, `HASH_SEQ`, `STREAM_MANIFEST`). | Payload encryption at rest, AEAD payload nonces, MIME types, or domain file formats. |
| **Layer 2 (Realm & Auth)** | Enforces cryptographic network boundaries (`RealmID`), hides closed realms via `RealmProof`, binds `HELLO` transcripts with `ML-DSA-65`, and verifies offline Capability Chains against `RevocationEpoch`. | Central per-request auth calls on the data path or classical-only signature fallback. |
| **Layer 3 (Narrow Waist)** | Executes the 11-frame binary wire machine across Control `Stream 0` and Data `Stream N`, enforces Verify-Before-Ack, manages AIMD credit windows (`256 KiB -> 4 MiB`), and handles `CHALLENGE_PROBE`. | Blockchain RPC calls, ad creatives, content indexing, or bespoke TCP-only workarounds. |
| **Layer 4 (Control Planes)** | Plugs domain-specific settlement (`4A`), peer routing (`4B`), external KMS descriptors (`4C`), and detached signed metadata (`4D`) into Layer 3 via strict traits. | Mutating Layer 3 wire frames or breaking MTI fallback interoperability. |
| **Layer 5 / 5.5 (Runtime & Adapters)** | Provides multi-peer range scheduling, hedged racing against tarpit peers, three-file disk layout (`.data`/`.obao4`/`.bitfield`), Cache-to-Earn eviction, and drop-in S3/OCI/FUSE/OTel/x402 adapters. | Locking callers into a single application vertical or UI paradigm. |
| **Layer 6 (Applications)** | Owns payload encryption (Encrypt-then-Hash prior to ingestion), UX, catalogs, search, user reputation/ratings, and commercial billing models. | Re-implementing transport verification, custom wire framing, or ad-hoc range retries. |

---

## 3. Orthogonal Deployment Matrix

Because **Realm Isolation (Layer 2)**, **Receipt Auditing (Layer 3)**, **Economic Settlement (Layer 4A)**, and **Payload Secrecy (Layer 6)** are completely independent, a single `verq-node` binary supports radically different topologies purely through configuration:

| Deployment Archetype | Layer 2 (`RealmID`) | Layer 3 (`ReceiptPolicy`) | Layer 4A (`SettlementDriver`) | Layer 6 (Payload State) |
| :--- | :--- | :--- | :--- | :--- |
| **Air-Gapped Corporate Intranet** | Private (`Hash(OrgRoot)`) | `NONE` or `AUDIT_ONLY` | `none/v1` ($0 cost) | Plaintext or Corp-Encrypted |
| **Regulated Healthcare / Defense MFT** | Consortium Private | `AUDIT_ONLY` (PQ non-repudiable) | `none/v1` (grant/internal) | App-Encrypted (FIPS AES-256-GCM) |
| **Zero-Knowledge Multi-Cloud Burst** | Private or Public (`0x00`) | `SETTLEMENT_LINKED` | `clearinghouse/v1` (FinOps) | App-Encrypted (Encrypt-then-Hash) |
| **Public AI Weights & `x402` Swarm** | Public (`0x00..00`) | `SETTLEMENT_LINKED` | `direct-escrow/v1` (USDC) / `x402` | Plaintext or Paywall-Encrypted |
| **Open-Source / Community Mirror** | Public (`0x00..00`) | `NONE` | `none/v1` ($0 cost) | Plaintext |

---

## 4. Dual-Path Connectivity Architecture (Native vs. Browser)

Browser sandboxes forbid raw UDP sockets, making Iroh's browser WASM transport relay-only. To avoid $0.09–$0.50/GB TURN relay taxes and double-encryption relay ceilings while keeping a single wire protocol, VERQ splits Layer 0 into two interoperable paths speaking identical `verq/1` frames:

```text
  [Native Daemons / Desktop / Mobile FFI / AI Agents]
        |
        +--- Direct UDP Hole-Punching (Iroh 1.3+ QUIC, ~90% direct) ---> [Seeder / Edge Node]
        |         (Fallback: rate-limited stateless iroh-relay)                ^
        |                                                                      |
  [Browser WASM Client (verq-wasm)]                                            |
        |                                                                      |
        +--- Direct HTTP/3 WebTransport + AutoTLS (*.<id>.verq.direct) --------+
                  (Strict Firewall Fallback: HTTPS/2 WSS over same AutoTLS host)
```

* **Native Path:** Uses `iroh` v1.3+ QUIC for WAN P2P hole-punching and `TCP + PQ-mTLS` (via HTTP/2 or yamux compatibility bridge) inside locked-down Kubernetes clusters or air-gapped data centers.
* **Browser Path:** Public-IP Edge Seeders obtain automated Let's Encrypt wildcard certificates (`*.<base36-endpoint-id>.verq.direct`) via an open-source stateless ACME DNS-01 broker, allowing browsers to dial Edge Seeders directly over WebTransport with zero manual DNS setup and zero 14-day pinned-certificate expiry limits.

---

## 5. Storage Engine Layout (Layer 5 Reference Node)

To eliminate KV-store write amplification and multi-minute cold-boot re-hashing on 100 GB+ blobs (e.g., LLM weights or genomic archives), `verq-node` persists every cached `ContentID` using a separated three-file layout:

1. **`<content_id>.data`:** Contiguous raw opaque payload bytes (stored inline in the local metadata DB only when $\le 16\text{ KiB}$).
2. **`<content_id>.obao4` (or `.m16k` for FIPS `0x0002`):** Pre-computed 16 KiB chunk-group Merkle outboard tree (~0.39% of payload size), enabling instant zero-copy `RANGE_OPEN` streaming and nanosecond `CHALLENGE_PROBE` responses.
3. **`<content_id>.bitfield`:** Persisted validity mask of verified 16 KiB chunk groups. Enables immediate crash recovery, mid-transfer resumption across network handoffs, and instantaneous RLE `BITFIELD (0x06)` generation.

---

## 6. Rust Workspace & Hexagonal Dependency Topology

The reference implementation enforces strict Hexagonal Architecture with **zero circular dependencies** and `#![forbid(unsafe_code)]` across `verq-core` and `verq-wire`:

```text
verq-workspace/
├── Cargo.toml
├── crates/
│   ├── verq-core/         # Frozen Layer 1-4 traits, 35B ContentID, ErrorCode, zero I/O, no_std-friendly
│   ├── verq-crypto/       # aws-lc-rs PQ primitives (X25519MLKEM768, ML-DSA-65), BLAKE3 .obao4, FIPS SHA-256
│   ├── verq-wire/         # Deterministic Big-Endian + LEB128 codec for 11 frames, AIMD credit state machine
│   ├── verq-transport/    # TransportConnection impls: Iroh 1.3+ QUIC, WebTransport+AutoTLS, PQ-mTLS
│   ├── verq-node/         # Layer 4 drivers (none, TAP/RAV, x402, HTTP router, K8s) + Layer 5 swarm & store
│   ├── verq-wasm/         # Browser WASM client (verq-wire + IntegrityProfile verifier over WebTransport/WSS)
│   └── verq-cli/          # CLI binary + Layer 5.5 adapters (s3-bridge, oci-snapshotter, otel-audit-sink)
├── contracts/             # Ownerless, zero-fee EVM (Solidity) & Solana (Anchor) TAP/RAV escrow contracts
└── formal/                # Stateright / TLA+ state-machine models & Golden Binary Test Vectors
```

### Mandatory-to-Implement (MTI) Interoperability Floor
To prevent pluggable layers from fracturing the ecosystem into incompatible silos, **every compliant VERQ implementation MUST implement**:
* **Integrity:** `IntegrityProfile 0x0001` (`BLAKE3_BAO4`) — or `0x0002` (`SHA256_MERKLE16K`) in `--features fips-strict` builds.
* **Transport:** `QUIC` / `WebTransport` over `X25519MLKEM768` with `verq/1` ALPN.
* **Settlement:** `none/v1` (zero-cost baseline).
* **Discovery:** Embedded URI peer hints (`verq://<id>?p=<peer>`).

---

## 7. End-to-End Cross-Industry Vertical Traces

To validate that the 7-layer boundary holds across incompatible industries without violating core agnosticism, four production workloads are traced top-to-bottom:

### Trace 1: Multi-Cloud AI Model Weight Swarm (Paid Public Market)
* **Layer 6 / 5.5:** GPU cluster runs `oci-snapshotter` or AI weight loader pulling a 140 GB open-weight checkpoint (`RAW_BLOB` or `HASH_SEQ`), escaping $0.05–$0.09/GB hyperscaler egress.
* **Layer 5:** Peer Router scores bare-metal seeders by `AskRatePerSlice`, measured RTT, and SLA compliance, swarming disjoint 4 MiB ranges across 10–16 peers with endgame racing on the final 1%.
* **Layer 4:** `4B` URI Hints + Delegated HTTP Router; `4A` `direct-escrow/v1` (Base USDC TAP/RAV) or `clearinghouse/v1` (`x402` v2); `4D` lab-signed model provenance & SBOM `ReferrerEnvelopes`.
* **Layers 3 -> 0:** `RealmID = 0x00` | `IntegrityProfile 0x0001` (BLAKE3) | pipelined 4 MiB AIMD credit windows | native `Iroh QUIC`.

### Trace 2: Regulated Healthcare / Defense Cross-Org Bulk Transfer (Zero-Cost Audited)
* **Layer 6 / 5.5:** Clinical genomics portal encrypts 500 GB DICOM/DNA archives at rest using corporate FIPS AES-256-GCM *before* handing opaque ciphertext to VERQ; exports delivery proofs via `otel-audit-sink`.
* **Layer 5:** Multi-site transfer daemon resumes across WAN interruptions via persisted `.bitfield` without re-transmitting verified 16 KiB slices.
* **Layer 4:** `4A` `none/v1` ($0 cost) | `4B` internal Consortium DNS | `4D` IRB-signed certification envelopes.
* **Layers 3 -> 0:** `RealmID = Hash(ConsortiumRoot)` + 10-min PQ Capability Tokens + `RevocationEpoch` | `ReceiptPolicy = AUDIT_ONLY` (emits non-repudiable `ML-DSA-65` checkpoints) | `IntegrityProfile 0x0002` (FIPS 140-3 `SHA-256`) | `TCP + PQ-mTLS` or `QUIC`.

### Trace 3: Enterprise Distributed Workspace & Shared Folders (Zero-Cost Private)
* **Layer 6 / 5.5:** Desktop client provides OS FUSE mount, folder conflict UI, and Encrypt-then-Hash using corporate OIDC + MLS group keys (enabling GDPR cryptographic shredding by destroying group keys).
* **Layer 5:** FastCDC chunks modified files into deltas so editing 10 KB in a 2 GB CAD file appends only one new chunk to the `HASH_SEQ`; LAN peers are prioritized over WAN office servers.
* **Layer 4:** `4A` `none/v1` | `4B` mDNS + Internal DNS/K8s | `4C` opaque `core.key-envelope/v1` referencing corporate MLS/KMS.
* **Layers 3 -> 0:** Private `RealmID` | `ObjectKind 0x02` (`STREAM_MANIFEST` with multi-parent `PrevRoots[]` DAGs and `COMPACTION_CHECKPOINT` for bounded GC) | `LAN-QUIC` / `PQ-mTLS`.

### Trace 4: Regional Hybrid Media & Creator Streaming (Paywall / Sponsor-Funded)
* **Layer 6:** Cross-platform player filters content via generic `core.descriptor/v1` attributes (`media_type`, `byte_size`, custom `duration_ms`), renders app-curated ratings, decrypts publisher-encrypted segments via Layer 6 entitlement KMS, and switches bitrates dynamically.
* **Layer 5:** Cost Router prefers company-owned zero-cost nodes first, then free peers, then lowest-cost regional Edge Seeders; on user scrub, aborts old ranges instantly via QUIC `STOP_SENDING (ERR_RANGE_CANCELLED)`.
* **Layer 4:** `4A` Publisher-funded `direct-escrow/v1` (zero consumer crypto UX) + Lane B Pinning SLA bounties verified via `CHALLENGE_PROBE` | `4B` Delegated HTTP Router.
* **Layers 3 -> 0:** `IntegrityProfile 0x0001` | native `Iroh QUIC` on TV/mobile; `WebTransport + AutoTLS` (with `WSS` fallback) in browsers.