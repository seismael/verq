# VERQ Security & Threat Model (`SECURITY_MODEL.md`)

**Protocol:** VERQ (*Verifiable Exchange over QUIC*, ALPN `verq/1`)  
**Status:** Normative Security Specification (Aligned with [`docs/SPEC.md`](./SPEC.md) v1.0-draft)  
**License:** Dual `MIT OR Apache-2.0`

---

## 1. Security Scope & Explicit Non-Goals

A credible security architecture states exactly what it guarantees and refuses to fabricate protections that violate physics or browser trust models.

### 1.1 Normative Protocol Guarantees (Layers 0–3)
1. **Post-Quantum Wire Confidentiality & Authenticity:** All peer-to-peer control and data traffic is protected against passive "Harvest Now, Decrypt Later" (HNDL) adversaries and active man-in-the-middle (MITM) tampering using NIST FIPS 203 (`X25519MLKEM768`) and FIPS 204 (`ML-DSA-65`).
2. **Trustless 16 KiB Data Integrity:** Every received 16 KiB slice is cryptographically verified against the 35-byte `ContentID` before delivery to upper layers, disk persistence, or receipt issuance. Corrupted or forged bytes are isolated to a single slice and peer.
3. **Cryptographic Realm Isolation:** Closed organizational or consortium Realms reject unauthorized connections with zero Realm-identity leakage and enforce offline-verifiable PQ capability permissions with monotonic revocation.
4. **Non-Repudiable Delivery & Bounded Credit Risk:** `AUDIT_ONLY` and `SETTLEMENT_LINKED` modes guarantee that no `FLOW_ACK` is emitted for unverified bytes and cap unpaid host exposure strictly to `ActiveCreditWindow`.
5. **Deterministic DoS & Replay Resistance:** Hard frame caps, post-validation key exchange, and strict QUIC 0-RTT bans bound memory, CPU, and replay surfaces.

### 1.2 Explicit Non-Goals (Out of Core Scope)
* **Payload Encryption at Rest:** VERQ transports opaque, integrity-verified bytes only. Payload confidentiality, cipher selection, and key management belong strictly to Layer 5/6 applications (see §7 for recommended Encrypt-then-Hash patterns).
* **Network-Level Anonymity & Traffic-Analysis Immunity:** Direct QUIC/WebTransport connections expose peer IP addresses, connection timing, `ContentID` access frequency, and approximate blob sizes. Workloads requiring IP or timing anonymity MUST route Layer 0 through an external MASQUE proxy or mixnet/onion transport rather than weakening Layer 3 throughput.
* **Client-Side DRM & Browser WASM Memory Secrecy:** WebAssembly linear memory offers zero secrecy against a hostile host browser, debugger, or instrumented runtime. VERQ never claims to prevent an authorized recipient from extracting bytes they have legitimately decrypted.
* **Semantic Truthfulness of `ReferrerEnvelopes`:** Layer 4D verifies *cryptographic authorship* (`IssuerKeyID` + `ML-DSA-65` signature) and *binding* (`Subject == ContentID`), never whether a tag or claim is truthful. Spam filtering relies strictly on client-side Web-of-Trust / PKI allowlists.

---

## 2. Adversary Model & Threat Matrix

| Adversary Profile | Capabilities | Primary Attack Vectors | Normative VERQ Defense |
| :--- | :--- | :--- | :--- |
| **Passive Quantum Eavesdropper (HNDL)** | Records encrypted WAN traffic today to decrypt with a future cryptanalytically relevant quantum computer (CRQC). | Breaking classical ECDH/RSA handshakes to expose Realm secrets, capability tokens, or unencrypted payloads. | Mandatory `X25519MLKEM768` (FIPS 203 hybrid) in Phase 1; 256-bit `BLAKE3` / `SHA-256` (128-bit Grover-safe). Zero classical-only fallback. |
| **Active Network MITM** | Intercepts, modifies, drops, or replays packets on the wire. | Downgrading `IntegrityProfile` (`0x0002` $\rightarrow$ unapproved), stripping `AUDIT_ONLY`, or replaying `SESSION_BIND` / `FLOW_ACK` in 0-RTT. | `HELLO` transcript hash + `TLS_Exporter` signed by `ML-DSA-65` in `KEY_REGISTER`; strict 0-RTT ban on state-mutating frames; `verq-v1-*` DSTs. |
| **External Port Scanner** | Probes public IPs to enumerate private enterprise deployments. | Identifying organization-owned `RealmID`s or probing for private `ContentID`s. | Zero-knowledge `RealmProof` in Phase 1; mismatch aborts with a generic TLS `access_denied` alert leaking zero Realm metadata. |
| **Byzantine / Malicious Seeder** | Controls edge nodes in public or hybrid swarms. | Serving poisoned chunks to break 100 GB swarms; advertising ultra-cheap quotes then drip-feeding bytes (Tarpit / Slow-Loris); faking storage for Pinning SLAs. | 16 KiB `IntegrityProfile::verify_slice` before ack (`ERR_HASH_MISMATCH 0x0020`); quoted `(MinThroughputBps, MaxSliceLatencyMs)` watchdog (`ERR_SLA_BREACH 0x0021`); random 16 KiB `CHALLENGE_PROBE (0x0A)`. |
| **Byzantine / Malicious Client** | Opens parallel connections to drain bandwidth or exhaust host RAM/CPU. | Withholding `FLOW_ACK`s; exploiting micro-range rounding to steal bytes free; flooding oversized `BITFIELD`s or unvalidated `ML-DSA-65` signatures. | AIMD credit ceiling (starts `256 KiB`, caps host risk); atomic `u128` pricing per 16 KiB slice (min 1 slice); QUIC Retry before `KEY_REGISTER`; hard `64 KiB` control/RLE caps. |
| **Compromised Insider / Revoked Peer** | Holds a recently valid offline Capability Token or attempts clock manipulation. | Accessing private Realm data after offboarding; replaying expired tokens via skewed clocks. | Short-lived leaf Capability Tokens (5–15 min TTL, ±60 s deterministic skew bound) + monotonic integer `RevocationEpoch` (`ERR_CAPABILITY_REVOKED 0x0011`). |

---

## 3. Mandatory Post-Quantum Cryptography & FIPS 140-3 Boundary

### 3.1 Cryptographic Primitives & Key-Size Engineering
Standalone classical asymmetric algorithms (RSA, ECDSA, Ed25519-only, X25519-only) are **forbidden** in Layers 0–3. All implementations MUST use **`aws-lc-rs`** (or an equivalent FIPS-capable provider) implementing:

| Function | Default Profile (`0x0001`) | FIPS 140-3 Strict Profile (`0x0002`) | Security Level & Wire Size |
| :--- | :--- | :--- | :--- |
| **Key Exchange (Phase 1)** | `X25519MLKEM768` (FIPS 203 hybrid) | `X25519MLKEM768` (FIPS 203 hybrid) | NIST Level 3 PQ + Classical Hedge (1,216 B client / 1,120 B server share) |
| **Identity & Audit Signatures** | `ML-DSA-65` (FIPS 204) | `ML-DSA-65` (FIPS 204) | NIST Level 3 PQ (1,952 B pubkey / 3,309 B sig) |
| **Content Integrity (16 KiB)** | `BLAKE3-256` (`.obao4`) | `SHA-256` (16 KiB Merkle tree) | 128-bit PQ collision/preimage resistance (Grover-safe) |
| **In-Flight `FLOW_ACK` MAC** | `BLAKE3-MAC` (keyed, 32 B) | `HMAC-SHA256` (32 B) | 256-bit symmetric session-bound authentication |

### 3.2 Two-Phase Handshake (Defeating QUIC MTU Amplification)
Because a raw `ML-DSA-65` public key (1,952 B) plus a multi-hop capability chain (~10+ KiB) exceeds QUIC's 1,200-byte initial packet MTU and 3x anti-amplification bound, VERQ strictly enforces a two-phase sequence:
1. **Phase 1 (Transport Validation):** Completes TLS 1.3 with `X25519MLKEM768` and verifies the 32-byte `RealmProof`. No `ML-DSA-65` verification or capability parsing occurs before peer IP address validation.
2. **Phase 2 (Post-Validation `KEY_REGISTER`):** Exchanges full `ML-DSA-65` public keys and capability chains once over encrypted Control Stream `0`. Both peers derive and cache the 32-byte `KeyID = Hash(SigAlgID || RawPubKey)`. All subsequent frames, `ReferrerEnvelopes`, and logs reference `KeyID` only.

### 3.3 Transcript Binding, Session MACs & Domain Separation
* **Anti-Downgrade Transcript Signature:** In `KEY_REGISTER (0x02)`, each peer signs `b"verq-v1-key-reg" || Hash(HELLO_client || HELLO_server) || TLS_Exporter`. Any MITM modification to `IntegrityProfiles`, `ReceiptPolicy`, or `SettlementProfiles` invalidates the signature and terminates the connection with `ERR_PROTOCOL_VIOLATION (0x0001)`.
* **Symmetric In-Flight `FLOW_ACK`s:** To sustain >300 Mbps WAN throughput without incurring 3,309-byte PQ signature overhead on every sliding window, both peers derive a fresh `SessionMacKey` from `TLS_Exporter` mixed with the `HELLO` transcript hash using DST `verq-v1-flow-ack-mac`. Full `ML-DSA-65` signatures (`verq-v1-flow-ack-sig`) are emitted only on `SESSION_BIND`, periodic `AUDIT_ONLY` checkpoints, and settlement RAV folds.
* **Mandatory DST Enforcement:** Every cryptographic primitive MUST prepend the exact ASCII Domain Separation Tag defined in `docs/SPEC.md §1.2`. Cross-context signature reuse is a fatal protocol error.

### 3.4 FIPS 140-3 Strict Build Guarantee
Compiling the workspace with `--no-default-features --features fips-strict` MUST:
1. Disable `IntegrityProfile 0x0001` (`BLAKE3_BAO4`) and negotiate exclusively `0x0002` (`SHA256_MERKLE16K`).
2. Route 100% of hashing, HMAC, KDF, KEM, and signature operations exclusively through a FIPS 140-3 validated cryptographic module (`aws-lc-rs` FIPS mode).
3. Fail closed with `ERR_SUITE_UNSUPPORTED (0x0012)` if a remote peer refuses `0x0002`.

---

## 4. Realm Isolation, Root Key Rotation & Revocation

### 4.1 Zero-Leakage Private Realms
* **Public Commons:** `RealmID = [0u8; 32]`, `RealmProof = [0u8; 32]`.
* **Private / Consortium Realms:** `RealmID = Hash(RealmRootPubKey)`. Peers hold a shared organizational `RealmSecret` (or derived capability secret) and compute:
  $$\text{RealmProof} = \text{MAC}(\text{RealmSecret},\; \text{b"verq-v1-realm-proof"} \parallel \text{TLS\_Exporter\_Secret})$$
* If `RealmProof` fails verification, the responder terminates immediately with a generic TLS `access_denied` alert (or `ERR_REALM_DENIED 0x0010` only if Phase 1 completed on a shared ingress), revealing neither whether a private Realm exists nor which organization operates the endpoint.
* **Telemetry Hygiene:** The ignorable W3C `traceparent` TLV (`0x0101`) in `HELLO` MUST be disabled by default and MUST NEVER be emitted when `RealmID == 0x00..00`.

### 4.2 Root Key Rotation & Offline Capability Revocation
* **Zero-Downtime Root Rotation:** Private Realm manifests carry `(ActiveRootKeyID, NextRootKeyID)`. Nodes accept capability chains anchored to either key during a configured rotation grace window before retiring the predecessor.
* **Dual-Layer Revocation (Clock-Skew Resilient):**
  1. **Short-Lived Leaf Tokens:** Offline `ML-DSA-65` Capability Tokens (`READ`, `WRITE`, `HOST`, `ROUTE`) carry a recommended **5–15 minute TTL** evaluated with a deterministic **±60-second clock-skew tolerance**.
  2. **Monotonic `RevocationEpoch`:** Realms maintain a strictly increasing 64-bit integer `RevocationEpoch` distributed via internal IAM/gossip and advertised in `KEY_REGISTER`. Any peer presenting a capability token or delegation chain tied to an epoch below the responder's floor—or referencing a revoked `KeyID`—is immediately rejected with `ERR_CAPABILITY_REVOKED (0x0011)`.

---

## 5. Wire-Level Attack Mitigations & Replay Protection

1. **QUIC 0-RTT Replay Ban:** Because QUIC 0-RTT early data is replayable by on-path adversaries, `SESSION_BIND (0x05)`, `FLOW_ACK (0x08)`, and `CHALLENGE_PROBE (0x0A)` are **strictly forbidden** in 0-RTT. A peer receiving any of these frames in 0-RTT MUST close the connection with `ERR_PROTOCOL_VIOLATION (0x0001)`. Only idempotent `QUOTE_REQ (0x03)` and `META_QUERY (0x09)` are permitted in 0-RTT.
2. **Memory & Parsing Hard Caps:** Every parser MUST validate length prefixes *before* allocating heap buffers against `SPEC.md §1.4` caps (`64 KiB` Control Frame, `64 KiB` RLE `BITFIELD`, `16 KiB` `ReferrerEnvelope`, max negotiated concurrent Data Streams $\le 256$). Non-minimal LEB128 varints MUST trigger `ERR_MALFORMED_FRAME (0x0002)` to defeat parser-differential smuggling.
3. **Stream-Isolated Cancellation & Poisoning Defense:** Each range transfer executes on an independent Data Stream (`Stream N`). A failed 16 KiB `IntegrityProfile::verify_slice` aborts the stream with `ERR_HASH_MISMATCH (0x0020)`, never advances `CumulativeVerifiedSlices`, and triggers local peer banning. A stalling tarpit peer breaching `MaxSliceLatencyMs` or `MinThroughputBps` is cut via native QUIC `STOP_SENDING (ERR_SLA_BREACH 0x0021)` with zero Head-of-Line impact on parallel streams.

---

## 6. Layer 4A Cryptographic Quarantine (External Blockchain Asymmetry)

While VERQ Layers 0–3 are post-quantum secure from v1.0, external public blockchains (such as Base, Arbitrum, Polygon, and Solana) currently execute on-chain settlement using classical `secp256k1` or `Ed25519` keys pending ecosystem PQ upgrades.

To prevent external classical keys from weakening VERQ's core security:
1. **Strict Key Domain Quarantine:** On-chain wallet/signer keys used inside `direct-escrow/v1` or `clearinghouse/v1` plugins MUST be generated independently and MUST NEVER be reused as Layer 2 `Realm` root keys, `ML-DSA-65` identity keys, `AUDIT_ONLY` compliance keys, or Layer 6 payload encryption keys.
2. **Code Boundary Isolation:** Classical signature verification libraries (e.g., `k256`, `ed25519-dalek`) are strictly confined to their respective Layer 4A `SettlementDriver` crates and MUST NOT be imported into `verq-core`, `verq-crypto`, or `verq-wire`.

---

## 7. Application-Layer Payload Secrecy Guidance (Non-Normative Layer 6)

Although payload encryption is deliberately excluded from the VERQ core, applications requiring **zero-knowledge untrusted hosting** (where external seeders cache, verify, and serve data without ever reading plaintext) SHOULD enforce the following **Encrypt-then-Hash** discipline *before* computing the 35-byte `ContentID`:

1. **Random Per-Object `ContentSalt`:** Generate a fresh 256-bit `ContentSalt` and 256-bit `ContentKey` per object so identical plaintexts uploaded by independent tenants produce uncorrelated `ContentID`s—eliminating cross-tenant *confirmation-of-a-file* leaks.
2. **Anti-Splicing & Anti-Truncation AEAD Construction:** Encrypt plaintext in 16 KiB chunks (aligned with VERQ's slice quantum, using `AES-256-GCM` for FIPS or `XChaCha20-Poly1305`) binding the chunk context into both nonce derivation and Associated Authenticated Data (AAD):
   $$\text{Nonce}_i = \text{KDF}(\text{"app-nonce-v1"},\; \text{ContentSalt} \parallel i)$$
   $$\text{AAD}_i = \text{CipherID} \parallel \text{ContentSalt} \parallel i \parallel \text{IsFinalChunkFlag}$$
   This prevents malicious relays or compromised publishers from reordering chunks, splicing ciphertext across files, or truncating streams silently.
3. **Encrypted Structural Metadata & Bucket Padding:** For `HASH_SEQ (0x01)` bundles, encrypt entry `0` (filenames, directory layout, MIME types) under the same `ContentKey`. Where exact file lengths are sensitive, pad ciphertext to power-of-2 or 16 KiB bucket boundaries prior to hashing.
4. **Cryptographic Shredding (GDPR / Right to Be Forgotten):** Because content-addressed replicas across distributed caches cannot be reliably erased from every disk, applications achieve verifiable erasure by destroying the object's `ContentKey` (or rotating MLS epoch keys) in their Layer 4C KMS—permanently reducing all distributed replicas to unrecoverable pseudorandom ciphertext.