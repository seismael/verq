# VERQ Architecture Decision Records (`ADRS.md`)

**Protocol:** VERQ (*Verifiable Exchange over QUIC*, ALPN `verq/1`)  
**Status:** Normative Decision Record (Aligned with [`docs/SPEC.md`](./SPEC.md) v1.0-draft)  
**License:** Dual `MIT OR Apache-2.0`

---

## Index of Decisions

| ID | Decision | Status |
| :--- | :--- | :--- |
| [ADR-001](#adr-001) | Protocol Naming (`VERQ` / `verq/1`) Over Hash-Coupled Naming (`b3x`) | **Accepted** |
| [ADR-002](#adr-002) | Exclusion of Payload Encryption & DRM From Core Protocol (Layers 1–3) | **Accepted** |
| [ADR-003](#adr-003) | Algorithm-Agile 35-Byte `ContentID` & Dual MTI Integrity Profiles (BLAKE3 + FIPS SHA-256) | **Accepted** |
| [ADR-004](#adr-004) | Mandatory Post-Quantum Two-Phase Handshake, `KeyID` Indirection, & Symmetric In-Flight MACs | **Accepted** |
| [ADR-005](#adr-005) | QUIC-Native Independent Streams, Range-Amortized Proofs, RLE `BITFIELD`, & Native `STOP_SENDING` | **Accepted** |
| [ADR-006](#adr-006) | Pipelined AIMD Credit Windows (`256 KiB -> 4 MiB`) & Atomic 16 KiB Pricing Over Lockstep Swaps | **Accepted** |
| [ADR-007](#adr-007) | Three-Tier Pluggable Settlement, Decoupled `ReceiptPolicy`, & Cryptographic Quarantine | **Accepted** |
| [ADR-008](#adr-008) | Ownerless Asset-Agnostic Escrow With Regulated `USDC` Default Over `USDT` & Native Tokens | **Accepted** |
| [ADR-009](#adr-009) | Dual-Path Connectivity (Native Iroh QUIC + Browser WebTransport/AutoTLS) & Bare-Metal Supply | **Accepted** |
| [ADR-010](#adr-010) | Permanent Rejection of Programmatic OpenRTB Ad-Brokers & Browser WASM Enclaves | **Rejected / Closed** |
| [ADR-011](#adr-011) | Detached `ReferrerEnvelopes` & Multi-Parent `PrevRoots[]` DAGs With `COMPACTION_CHECKPOINT` | **Accepted** |
| [ADR-012](#adr-012) | Dual `MIT OR Apache-2.0` Licensing & Mandatory-to-Implement (MTI) Interoperability Floor | **Accepted** |

---

<a id="adr-001"></a>
## ADR-001: Protocol Naming (`VERQ` / `verq/1`) Over Hash-Coupled Naming (`b3x`)

* **Decision:** Standardize on **VERQ** (*Verifiable Exchange over QUIC*), ALPN `verq/1`, URI scheme `verq://`, Domain Separation Tag prefix `verq-v1-`, and Rust crate namespace `verq-*`.
* **Rejected Alternatives:** `b3x` (earlier working name), `Payana`, `Pinata`.
* **Rationale:** Hardcoding `b3` (BLAKE3) into the protocol name contradicts algorithm agility (`IntegrityProfileID 0x0002` mandates FIPS 140-3 `SHA-256`, and `0x8000+` supports future post-quantum hashes). `VERQ` accurately names the invariant (verifiable exchange over QUIC), aligns with IETF ALPN conventions (`h3`, `doq`), and carries zero hash or blockchain lock-in.

---

<a id="adr-002"></a>
## ADR-002: Exclusion of Payload Encryption & DRM From Core Protocol (Layers 1–3)

* **Decision:** Strip all payload-at-rest encryption flags (`PUBLIC`/`CONDITIONAL`/`PRIVATE`), AEAD payload nonces, AAD layouts, and key-release paywalls out of Layers 1–3. VERQ transports opaque, integrity-verified bytes only.
* **Rejected Alternatives:** Embedding `ConfidentialityMode` flags, `XChaCha20-Poly1305` payload encryption, and epoch key-gating inside Layer 1–3 wire frames.
* **Rationale:** Under Encrypt-then-Hash, the wire protocol operates identically on ciphertext and plaintext. Removing payload encryption from the core eliminates cipher lock-in, prevents FIPS payload-cipher conflicts, guarantees structural zero-knowledge handling of opaque bytes, and lets Layer 5/6 applications choose any secrecy scheme (FIPS AES-256-GCM, XChaCha20, MLS, CENC/CMAF, FHE, or plaintext) without modifying the wire standard. In-transit wire and Realm security remain mandatory in Layers 0 and 2.

---

<a id="adr-003"></a>
## ADR-003: Algorithm-Agile 35-Byte `ContentID` & Dual MTI Integrity Profiles

* **Decision:** Address every object with a fixed 35-byte `ContentID = IntegrityProfileID (u16) || ObjectKind (u8) || RootDigest ([u8; 32])`, mandating `0x0001` (`BLAKE3_BAO4`, 16 KiB `.obao4`) as the performance default and `0x0002` (`SHA256_MERKLE16K`, 16 KiB Merkle tree) for `--features fips-strict` FIPS 140-3 builds.
* **Rejected Alternatives:**
  1. *Removing chunk hashing from core entirely:* Fatal. Without core 16 KiB Merkle verification, Verify-Before-Pay collapses (clients pay for garbage), multi-peer swarms suffer whole-file poisoning, and neutral hosts cannot answer `CHALLENGE_PROBE` Pinning SLAs.
  2. *Hardcoding BLAKE3-only 32-byte hashes:* Blocks regulated banking, healthcare, and defense deployments legally required to use FIPS 140-3 validated modules (BLAKE3 is not FIPS-approved), and leaves raw blobs ambiguous against `HASH_SEQ` collections.
* **Rationale:** Algorithm-agile 16 KiB verification preserves every trustless swarm and economic invariant while guaranteeing FIPS 140-3 compliance via `aws-lc-rs` and post-2030 hash extensibility (`0x8000–0xFFFF`) without breaking wire compatibility.

---

<a id="adr-004"></a>
## ADR-004: Mandatory Post-Quantum Two-Phase Handshake, `KeyID` Indirection, & Symmetric In-Flight MACs

* **Decision:** Mandate a two-phase Post-Quantum handshake with zero classical-only fallback:
  1. **Phase 1:** TLS 1.3 `X25519MLKEM768` (FIPS 203 hybrid) + 32-byte zero-knowledge `RealmProof` (`verq-v1-realm-proof`).
  2. **Phase 2:** Post-validation `KEY_REGISTER (0x02)` on encrypted Control Stream `0` carrying the 1,952-byte `ML-DSA-65` (FIPS 204) public key, offline PQ Capability Chain, monotonic `RevocationEpoch`, and `HELLO` transcript signature (`verq-v1-key-reg`).
  3. Subsequent frames reference keys solely by 32-byte `KeyID`; in-flight `FLOW_ACK (0x08)` frames authenticate via 32-byte session-derived symmetric MACs (`BLAKE3-MAC` or FIPS `HMAC-SHA256`), reserving 3,309-byte `ML-DSA-65` signatures for `KEY_REGISTER`, `SESSION_BIND`, audit checkpoints, and settlement folds.
* **Rejected Alternatives:** Standalone Ed25519/X25519 handshakes; passing 10+ KiB `ML-DSA-65` capability chains in QUIC Initial packets; embedding 1,952-byte keys in every `ReferrerEnvelope` or `FLOW_ACK`; emitting 3,309-byte `ML-DSA-65` signatures on every sliding window.
* **Rationale:** Eliminates "Harvest Now, Decrypt Later" (HNDL) debt from v1.0 while avoiding QUIC's 1,200-byte initial packet MTU / 3x amplification cliff and sustaining >300 Mbps WAN throughput without signature bloat.

---

<a id="adr-005"></a>
## ADR-005: QUIC-Native Independent Streams, Range-Amortized Proofs, RLE `BITFIELD`, & Native `STOP_SENDING`

* **Decision:** Separate Control Stream `0` from independent per-range Data Streams (`RANGE_OPEN 0x07` followed by range-amortized interleaved Bao/Merkle stream bytes, ~0.39% proof overhead). Cap `BITFIELD (0x06)` at `64 KiB` using range-scoped Run-Length Encoded (RLE) intervals. Abort scrubbed seeks or losing hedged races using native QUIC `STOP_SENDING (ERR_RANGE_CANCELLED)`. Treat TCP/WSS strictly as a non-normative compatibility bridge.
* **Rejected Alternatives:**
  1. *Explicit `CANCEL_RANGE` control frame:* Redundant over QUIC and suffers Head-of-Line blocking and kernel-buffer lag over TCP.
  2. *Unbounded raw bitfields:* A 10 TiB blob at 16 KiB granularity requires an 80 MiB bitfield—an immediate Control Stream OOM DoS vector.
  3. *Per-slice full Merkle sibling branches:* Wastes ~5.86% bandwidth (960 B per 16 KiB slice at tree depth 30) versus ~0.39% with interleaved range streaming.
* **Rationale:** Aligns wire mechanics with QUIC's independent stream physics and eliminates memory-exhaustion vectors on multi-terabyte AI and genomics archives.

---

<a id="adr-006"></a>
## ADR-006: Pipelined AIMD Credit Windows & Atomic 16 KiB Pricing Over Lockstep Swaps

* **Decision:** Decouple 16 KiB cryptographic verification from receipt emission using a pipelined AIMD sliding credit window (unknown peers start at `256 KiB`, scaling additively to `4 MiB` ceiling, halving to `64 KiB` floor on timeout). Enforce quoted `(MinThroughputBps, MaxSliceLatencyMs)` SLA watchdogs (`ERR_SLA_BREACH 0x0021`). Price `AskRatePerSlice` strictly in `u128` atomic units per 16 KiB slice (minimum 1 slice, ceiling-rounded).
* **Rejected Alternatives:**
  1. *Lockstep 16 KiB slice-for-signature swaps:* Collapses WAN throughput to **2.61 Mbps @ 50 ms RTT** and **1.31 Mbps @ 100 ms RTT** while burning 65,536 signatures/GiB (~19.7 s single-core WASM CPU/GiB).
  2. *Per-MiB pricing with integer floor division:* Lets attackers download entire blobs free via 16 KiB random-access seeks rounding to `0` units.
* **Rationale:** Achieves up to **335.5 Mbps at 100 ms RTT** while bounding worst-case unpaid host exposure to <$0.00004 (at $0.01/GB) and defeating tarpit/slow-loris griefing and rounding fraud.

---

<a id="adr-007"></a>
## ADR-007: Three-Tier Pluggable Settlement, Decoupled `ReceiptPolicy`, & Cryptographic Quarantine

* **Decision:** Make `ReceiptPolicy` (`NONE`, `AUDIT_ONLY`, `SETTLEMENT_LINKED`) independent of `SettlementDriver` (`none/v1` MTI default, `direct-escrow/v1` TAP/RAV payer-side escrow, `clearinghouse/v1` pooled facilitators/`x402`/Enterprise FinOps). Strictly quarantine legacy blockchain keys (`secp256k1`/`Ed25519`) inside Layer 4A driver crates.
* **Rejected Alternatives:**
  1. *Pairwise $N \times M$ unidirectional payment channels:* Swarming 1.5 GB across 15 seeders burns **400%–1,067% of transfer value in gas** on Base, Polygon, and Arbitrum (and 252,000% on unstaked Tron).
  2. *TAP/RAV-only paid mode without `clearinghouse/v1`:* Fails the "1 Seeder × 1,000 Tiny Payers" dust trap where sporadic micro-buyers leave unredeemable $0.02 RAVs.
  3. *Coupling `FLOW_ACK` exclusively to paid mode:* Blocks zero-cost regulated enterprise deployments (healthcare, finance, defense) requiring non-repudiable `AUDIT_ONLY` proofs.
* **Rationale:** Compresses on-chain settlement gas to **0.032%–0.516%**, supports non-crypto enterprises natively, and prevents external classical chain keys from weakening VERQ's PQ core.

---

<a id="adr-008"></a>
## ADR-008: Ownerless Asset-Agnostic Escrow With Regulated `USDC` Default Over `USDT` & Native Tokens

* **Decision:** Deploy `VerqEscrow` as immutable, ownerless, zero-fee, asset-agnostic vaults (24-hour anti-rug thaw delay), defaulting reference SDKs to native Circle **USDC** on Base, Arbitrum One, Polygon PoS, and Solana.
* **Rejected Alternatives:**
  1. *`USDT` as default settlement asset:* Delisted from regulated EU exchanges under MiCA with ESMA's January 8, 2027 wind-down mandate for unauthorized stablecoins, plus $5.69B across 9,597 issuer-frozen addresses.
  2. *Volatile native utility token (BTT/FIL/TFUEL model):* Triggers token-crash death spirals and speculative emission distortion (as observed in Filecoin Saturn's discontinuation and Livepeer's inflation gap).
  3. *Admin-controlled treasury skimming protocol fees:* Erodes neutral-infrastructure protections under *Van Loon v. Treasury*, DMCA §512(c)(1)(B) direct-financial-benefit rules, and EU DSA safe harbors.
* **Rationale:** Satisfies EU MiCA Significant EMT and US GENIUS Act compliance for institutional buyers while preserving permissionless asset choice (EURC, DAI/USDS) and ownerless code neutrality.

---

<a id="adr-009"></a>
## ADR-009: Dual-Path Connectivity (Native Iroh QUIC + Browser WebTransport/AutoTLS) & Bare-Metal Supply

* **Decision:** Use `iroh` v1.3+ QUIC for native daemons/desktop/mobile (~90% direct UDP hole punching) and direct **HTTP/3 WebTransport + AutoTLS** (`*.<base36-id>.verq.direct`, with HTTPS/2 `WSS` fallback) from browsers to public-IP bare-metal Edge Seeders. Target commodity bare-metal/VPS operators and uncapped static-IP fiber as commercial supply.
* **Rejected Alternatives:**
  1. *Streaming bulk browser data over Iroh's browser WASM transport:* Official Iroh docs confirm WASM builds are strictly relay-only (browsers forbid raw UDP), imposing double-egress relay costs and double encryption.
  2. *Browser-to-browser WebRTC + TURN:* 5%–15% home and 30%–40% mobile TURN fallback at $0.09–$0.50/GB crushes unit economics against $0.004–$0.005/GB bulk CDNs.
  3. *Residential consumer home PCs as primary paid supply:* Blocked by widespread Carrier-Grade NAT (`100.64.0.0/10`), ISP AUP commercial-hosting bans, and $0.20/GB legacy data-cap overages.
* **Rationale:** Eliminates relay/TURN penalties, bypasses WebTransport's 14-day self-signed `serverCertificateHashes` ceiling via stateless ACME DNS-01 certs, and anchors supply on hardware with predictable 58%–88% net operator margins.

---

<a id="adr-010"></a>
## ADR-010: Permanent Rejection of Programmatic OpenRTB Ad-Brokers & Browser WASM Enclaves

* **Decision:** Permanently reject programmatic OpenRTB ad-brokering, ad-funded per-epoch key-gating, and browser WASM "secure enclaves"/DRM as protocol or reference-app features.
* **Rejected Alternatives:** Staking stablecoins in Ad-Brokers to front instant payouts against Net-60/90 programmatic ads; releasing 30-second media keys inside a browser WASM enclave.
* **Rationale:**
  1. *Cash-Flow Insolvency:* Empirical 20%–41% programmatic IVT, 25%–45% viewability losses, and Net-60/90 clawbacks drive broker margins to **-36.5% to -53.2%** (requiring 43.3%–58.4% upfront haircuts).
  2. *Botnet Drain:* Industrial residential proxy botnets (8–9M daily active endpoints) defeat ASN/subnet weighting and let colluding nodes extract **16.0x–112.4x ROI** from open ad escrows.
  3. *Regulatory & Technical Impossibility:* Custodial fiat-to-crypto Ad-Brokers trigger US FinCEN MSB and EU MiCA CASP licensing; IAB OM SDK blocks IPFS/P2P players from Tier-1 video CPMs; browser WASM linear memory has zero secrecy against memory dumping; decentralized threshold MPC adds 300 ms–seconds of quorum latency unsuitable for 30 s chunk gating.
* **Replacement Path:** Direct publisher/buyer funding (`direct-escrow/v1` or `x402` v2) paired with Lane B Pinning SLAs (`CHALLENGE_PROBE 0x0A`).

---

<a id="adr-011"></a>
## ADR-011: Detached `ReferrerEnvelopes` & Multi-Parent `PrevRoots[]` DAGs With `COMPACTION_CHECKPOINT`

* **Decision:** Support free, agnostic tagging, provenance, and key-envelope hints strictly via detached $\le 16\text{ KiB}$ `ML-DSA-65` signed `ReferrerEnvelopes` (`META_QUERY/RES 0x09`, canonical DAG-CBOR payload, `Subject == ContentID`, filtered locally via Issuer Trust Anchors). Upgrade `STREAM_MANIFEST (ObjectKind 0x02)` to multi-parent `PrevRoots[]` causal DAGs with a standardized `CompactionHorizon` / `checkpoint_root` primitive.
* **Rejected Alternatives:** Baking mutable tags into `ContentID` (breaks global caching/dedup); hardcoding media/folder/NFT schemas into Layer 3; linear-only single `PrevRoot` (breaks offline concurrent folder merges); unbounded causal histories with no GC horizon.
* **Rationale:** Keeps Layer 3 blind to domain semantics while enabling verifiable provenance (C2PA/SBOM/IRB), Web-of-Trust spam filtering, offline collaborative CRDT branching, and deterministic storage garbage collection.

---

<a id="adr-012"></a>
## ADR-012: Dual `MIT OR Apache-2.0` Licensing & MTI Interoperability Floor

* **Decision:** Dual-license the specification, test vectors, Rust workspace, and reference contracts under **`MIT OR Apache-2.0`**, and mandate a strict **Mandatory-to-Implement (MTI) Interop Profile** (`0x0001` or FIPS `0x0002` + QUIC/WebTransport + `none/v1` + URI Hints).
* **Rejected Alternatives:** GPL/AGPL or source-available licenses (blocked by enterprise/bank/automaker legal review); unconstrained "pluggable everything" without a mandatory baseline (causes ecosystem fragmentation into non-interoperable silos).
* **Rationale:** Provides the explicit Apache-2.0 patent grant required for enterprise adoption and guarantees that any two VERQ nodes on earth can always negotiate a verified, post-quantum data exchange.