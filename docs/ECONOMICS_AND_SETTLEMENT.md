# VERQ Economics & Settlement Architecture (`ECONOMICS_AND_SETTLEMENT.md`)

**Protocol:** VERQ (*Verifiable Exchange over QUIC*, ALPN `verq/1`)  
**Status:** Normative Economic & Layer 4A Settlement Specification (Aligned with [`docs/SPEC.md`](./SPEC.md) v1.0-draft)  
**License:** Dual `MIT OR Apache-2.0`

---

## 1. Core Architectural Principle: Orthogonal Metering vs. Payment

VERQ strictly separates **cryptographic delivery accounting** (`ReceiptPolicy` at Layer 3) from **economic settlement** (`SettlementDriver` at Layer 4A). The wire machine never assumes that a transfer involves money, tokens, or blockchains.

| `ReceiptPolicy` (Layer 3) | `SettlementProfile` (Layer 4A) | Wire Behavior (`SESSION_BIND 0x05`, `FLOW_ACK 0x08`) | Primary Use Cases |
| :--- | :--- | :--- | :--- |
| `NONE (0x00)` | `none/v1` (**MTI Default**) | `SESSION_BIND` and `FLOW_ACK` are omitted entirely; zero receipt overhead. | Internal corporate sync, open-source mirrors, personal/LAN swarms. |
| `AUDIT_ONLY (0x01)` | `none/v1` ($0 monetary cost) | Emits symmetric `FLOW_ACK`s and periodic `ML-DSA-65` checkpoints (`verq-v1-flow-ack-sig`) exported to SIEM/OTel sinks. | Regulated healthcare, defense, and financial transfers requiring non-repudiable proof of delivery. |
| `SETTLEMENT_LINKED (0x02)` | `direct-escrow/v1` or `clearinghouse/v1` | Full `QUOTE` $\rightarrow$ `SESSION_BIND` $\rightarrow$ AIMD pipelined `FLOW_ACK` credit loop. | Paid AI model swarms, regional edge offload, enterprise FinOps chargebacks, `x402` agent data. |

---

## 2. Layer 4A Three-Tier Settlement Taxonomy

All settlement backends implement the identical `SettlementDriver` trait (`docs/SPEC.md §6`) and ride inside the exact same Layer 3 `SESSION_BIND (0x05)` and `FLOW_ACK (0x08)` frames.

### Tier 1: `none/v1` (Zero-Cost MTI Baseline)
* **Requirement:** Mandatory-to-Implement (MTI) on every compliant VERQ node.
* **Semantics:** `AskRatePerSlice == 0`. Guarantees that any two VERQ nodes on earth can exchange post-quantum, 16 KiB-verified data with zero external RPC, wallet, or billing dependencies.

### Tier 2: `direct-escrow/v1` (Payer-Side TAP/RAV Escrow)
Designed for **recurring and high-volume payers** (AI labs, streaming publishers, multi-cloud orchestrators, enterprise gateways) who pull gigabytes to petabytes across many seeders.
* **Mechanism:** Replaces pairwise $N \times M$ payment channels (which incur 400%–1,067% gas overhead across 15-peer swarms) with **Timeline Aggregation Protocol (TAP / GraphTally, GIP-0054 & GIP-0066)** payer-side escrow.
* **Flow:**
  1. A payer locks stablecoins once into an immutable, ownerless on-chain vault (`deposit`) usable across unlimited seeders, and delegates an operational hot signing key (`authorizeSigner`).
  2. During transfer, the client sends a `FundingProof` in `SESSION_BIND (0x05)` referencing the escrow allocation and session cap.
  3. High-frequency `FLOW_ACK (0x08)` frames carry 32-byte symmetric `SessionMac`s (`verq-v1-flow-ack-mac`) plus compact driver accounting payloads.
  4. Periodically (or at session close), the seeder and payer's stateless aggregator fold accumulated receipts into a single monotonically increasing **Receipt Aggregate Voucher (RAV)** signed with the settlement key, redeemed on-chain once accrued earnings cross the seeder's minimum threshold (e.g., $5.00 USDC).
* **Settlement Overhead:** Compresses on-chain gas to **0.032%–0.516%** of transfer value across Solana, Base, Polygon PoS, and Arbitrum One (compared to >400% for pairwise channels and >120% on unstaked Tron).

### Tier 3: `clearinghouse/v1` (Pooled Facilitators, `x402` v2, & Enterprise FinOps)
Solves two structural gaps that direct payer-side escrow cannot address cleanly:
1. **The "1 Seeder × 1,000 Tiny Payers" Dust Trap:** TAP/RAV aggregates per `(Payer, Seeder)` pair. If 500 independent AI agents each buy $0.02 of data from one seeder, the seeder holds 500 unredeemable dust RAVs. Under `clearinghouse/v1`, sporadic buyers settle one-shot payments through a shared **x402 v2 Facilitator** or pooled clearinghouse that issues **one aggregated high-value RAV** to the seeder.
2. **Non-Crypto Enterprise Billing:** Enterprises settle bandwidth internally or across B2B partners using signed **JWT Quotas**, **Stripe metered billing**, or **AWS/GCP Marketplace** clearinghouse drivers—zero corporate stablecoin custody required.

### Mandatory Cryptographic Quarantine (External Chain Asymmetry)
Public blockchains (Base, Arbitrum, Polygon, Solana) currently settle on-chain using classical `secp256k1` or `Ed25519` signatures pending ecosystem post-quantum upgrades.
* Classical chain keys and signature libraries (`k256`, `ed25519-dalek`) MUST remain strictly quarantined inside their specific Layer 4A driver crates.
* On-chain settlement keys MUST NEVER be reused as Layer 2 `Realm` root keys, `ML-DSA-65` identity keys, `AUDIT_ONLY` compliance keys, or Layer 6 payload encryption keys.

---

## 3. Atomic Pricing, Pipelined AIMD Risk Bounds & Resilience

### 3.1 Atomic 16 KiB Pricing Quantum (Defeating Rounding Exploits)
* `AskRatePerSlice` in `QUOTE_RES (0x04)` is strictly an unsigned 128-bit integer (`u128`) denominated in the settlement asset's smallest atomic unit (e.g., `10^-6` for USDC, `10^-18` for DAI, or integer FinOps micro-credits) **per 16 KiB slice**.
* Minimum billable unit is **1 slice (16 KiB)**, ceiling-rounded for final trailing slices (`< 16 KiB`).
* Total owed amount for `N` verified slices is strictly `N.saturating_mul(AskRatePerSlice)`. This eliminates floor-division rounding exploits where an attacker issues thousands of tiny random-access seeks that round down to `0`.

### 3.2 Pipelined AIMD Credit Window (Throughput vs. Host Exposure)
Lockstep 16 KiB slice-for-signature swaps collapse WAN throughput to 1.31 Mbps at 100 ms RTT and burn ~65,536 signatures/GiB. VERQ decouples 16 KiB cryptographic verification from receipt cadence via an **Additive Increase, Multiplicative Decrease (AIMD)** sliding credit window:

| Peer Trust State | `ActiveCreditWindow` | Max Throughput @ 100 ms RTT | Host Max Unpaid Risk (@ $0.01/GB) | `FLOW_ACK` Cadence (at 50% Window) |
| :--- | :---: | :---: | :---: | :---: |
| **Floor (Post-Timeout)** | `64 KiB` (4 slices) | `5.2 Mbps` | `$0.0000006` | Every `32 KiB` |
| **Initial (Unknown Peer)** | `256 KiB` (16 slices) | `21.0 Mbps` | `$0.0000024` | Every `128 KiB` |
| **Warm (Ramping)** | `+256 KiB` / valid ACK | Linear ramp | Bounded | Dynamic |
| **Saturated Ceiling** | `4 MiB` (256 slices) | **`335.5 Mbps`** | **`$0.0000391`** | Every `2 MiB` (512 MACs/GiB) |

* **Hard Host Safety Invariant (`BoundedHostRisk`):** The host MUST pause `Stream N` writes whenever `UnpaidBytesInFlight >= ActiveCreditWindow`.
* **Hard Client Safety Invariant (`VerifyBeforeAck`):** The client MUST NEVER increment `CumulativeVerifiedSlices` in `FLOW_ACK (0x08)` for any 16 KiB slice that failed `IntegrityProfile::verify_slice`.
* **Deterministic Session Resumption:** On mid-transfer QUIC drop or network handoff, the client reconnects using `SESSION_BIND (Flags |= IS_RESUME)` carrying `(SessionID, LastKnownCumulativeUnits, LastMac)` so both peers resume cleanly from the exact last acknowledged slice without double-paying or losing credit state.
* **Tarpit / Slow-Loris Watchdog:** In `QUOTE_RES (0x04)`, the host commits to `(MinThroughputBps, MaxSliceLatencyMs)`. If a malicious host advertises a cheap quote and then drip-feeds slices to stall the swarm, the client immediately fires native QUIC `STOP_SENDING (ERR_SLA_BREACH 0x0021)` without advancing `FLOW_ACK`, capping client latency damage to milliseconds.

---

## 4. The Two-Lane Incentive Model (Solving Cache Eviction & Margin Compression)

Pure spot per-byte markets suffer two well-documented economic failure modes: **cold-content eviction** and **Bertrand price compression**.

### 4.1 Lane A: Spot Retrieval & Cache-to-Earn Arbitrage
In Lane A, seeders compete on `AskRatePerSlice`, latency, and QoS reliability. A caching seeder that buys a blob upstream at $P_{\text{up}}$, incurs NVMe write wear $C_{\text{ssd}}$ (~$0.00012/GB on 2 TB / 1,200 TBW drives) and 30-day storage $C_{\text{stor,30d}}$ (~$0.0063/GB-month on commodity bare-metal), and resells downstream at $P_{\text{down}}$ minus egress cost $C_{\text{egress}}$ breaks even after $N_{\text{be}}$ paid hits:

$$N_{\text{be}} = \frac{P_{\text{up}} + C_{\text{ssd}} + C_{\text{stor,30d}}}{P_{\text{down}} - C_{\text{egress}}}, \qquad h_{\min} = \frac{N_{\text{be}}}{N_{\text{be}} + 1}$$

* **Commodity Market Warning ($0.004/GB ceiling):** Even on low-cost bare-metal servers, breaking even on pure spot caching requires **2.82–3.59 paid hits per GB within 30 days (73.8%–78.2% cache hit ratio)**. In a permissionless market with abundant cheap VPS supply, Bertrand competition drives pure spot bandwidth toward marginal cost (~$0.001–$0.002/GB), forcing rational seeders to evict cold or long-tail blobs immediately.
* **High-Value Escape Wedge ($0.015–$0.040/GB):** Against hyperscaler egress ($0.05–$0.09/GB) or regional APAC/LatAm/MEA CDNs ($0.03–$0.06/GB), break-even drops to **<0.42–0.85 hits (<30%–46% hit ratio)**, making opportunistic caching immediately profitable.

### 4.2 Lane B: Availability & Pinning SLAs (`CHALLENGE_PROBE 0x0A`)
To guarantee durability for cold data and stabilize seeder revenue against Bertrand spot compression, VERQ embeds native Proof-of-Custody verification via **`CHALLENGE_PROBE (0x0A)`**:
1. A publisher, AI lab, or enterprise funds a standing monthly **Pinning SLA Contract** (in USDC or Enterprise FinOps) specifying target `ContentID`s, replication factor, and geographic/ASN diversity.
2. Independent, lightweight **Checker Nodes** issue periodic random `CHALLENGE_PROBE (0x0A)` frames requesting a random 16 KiB slice index + Merkle proof (`ProofNodes`) and nonce-bound response.
3. Because VERQ stores `.obao4` / `.m16k` outboard trees separately on disk, honest seeders answer probes in microseconds with negligible CPU overhead.
4. Seeders maintaining $\ge 98\%$ verified probe pass rates claim pro-rata monthly pinning payouts—covering fixed server costs independent of volatile spot traffic.

---

## 5. Reference Escrow Contract Specification (`direct-escrow/v1`)

To preserve legal neutrality and minimize attack surface, the reference on-chain contract (`VerqEscrow.sol` for EVM L2s; Anchor program for Solana) enforces **four immutable invariants**:

1. **Ownerless & Zero-Fee Core:** Zero admin keys, zero upgrade proxies, zero pause switches, and **0% protocol fee skimming**. Commercial value capture happens strictly at Layer 4–6 (managed routing, enterprise SLAs, drop-in adapters, or hosted Checkers), never by taxing permissionless Layer 3 transfers on-chain.
2. **Asset-Agnostic Vaults, Regulated USDC Default:** Vaults accept any ERC-20 / SPL token address. Reference SDKs default to **native Circle USDC** on **Base**, **Arbitrum One**, **Polygon PoS**, and **Solana** for EU MiCA EMT and US GENIUS Act compliance, while permitting EURC or non-freezable decentralized stablecoins (e.g., DAI/USDS) without contract changes.
3. **24-Hour Anti-Rug Thaw Delay:** Payers cannot front-run pending RAV settlements by draining escrow instantly. Calling `initiateThaw(amount)` locks a **24-hour thaw window** during which any seeder holding an unredeemed RAV can finalize settlement ahead of `withdraw()`.
4. **Minimal Normative Interface (`IVerqEscrow`):**

```solidity
// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

interface IVerqEscrow {
    struct ReceiptAggregateVoucher {
        bytes16 allocationId;
        address payer;
        address seeder;
        address token;
        uint128 valueAggregate; // Monotonic cumulative atomic units
        uint64  timestampNs;
        bytes32 metadataHash;   // Optional hash of session/audit manifest
    }

    function deposit(address token, uint256 amount) external;
    function authorizeSigner(address signer, uint64 expiry, bytes calldata proof) external;
    function revokeSigner(address signer) external;
    function initiateThaw(address token, uint256 amount) external;
    function withdraw(address token) external;
    function redeemRAV(ReceiptAggregateVoucher calldata rav, bytes calldata signature) external;
}

```

---

## 6. Operator Economics & Target Market Boundaries

### 6.1 Rational Supply Profile (Bare-Metal / Edge vs. Residential)

Commercial VERQ supply MUST be engineered around **dedicated bare-metal, regional VPS, and uncapped static-IP fiber operators**—not consumer laptops behind Carrier-Grade NAT (`100.64.0.0/10`) or restrictive residential ISP Acceptable Use Policies that ban commercial file serving and impose $0.20/GB overage caps.

Modeled monthly operator economics (accounting for server lease, bandwidth overage, NVMe wear at $0.00012/GB written, cache-miss upstream fetch costs, and Base USDC RAV settlement gas at ~$0.003 per $5 RAV):

| Seeder Operator Profile | Monthly Traffic & Mix | Gross Revenue | Total Cost | Net Profit / Mo | Net Margin |
| --- | --- | --- | --- | --- | --- |
| **Uncapped Static-IP Fiber PC** | 15 TB @ $0.005/GB (commodity) | $75.00 | $17.48 | $57.52 | 76.7% |
| **Hetzner 1G Unmetered ($55/mo)** | 50 TB @ $0.004/GB (commodity) | $200.00 | $65.72 | $134.28 | 67.1% |
| **Hetzner 1G Unmetered ($55/mo)** | 50 TB @ $0.015/GB (AI/`x402`) + $30 Pinning SLA | $780.00 | $93.57 | $686.43 | 88.0% |
| **Hetzner 10G Dedicated ($95/mo)** | 150 TB @ $0.004/GB + $50 Pinning SLA | $650.00 | $270.19 | $379.81 | 58.4% |
| **Hetzner 10G Dedicated ($95/mo)** | 150 TB @ $0.015/GB (AI/`x402`) + $100 Pinning SLA | $2,350.00 | $353.71 | $1,996.29 | 84.9% |
| **Regional Edge APAC/LatAm ($120/mo)** | 40 TB @ $0.025/GB (vs. $0.03–$0.045 CDN) + $80 SLA | $1,080.00 | $171.13 | $908.87 | 84.2% |

### 6.2 Viable Paid Demand Wedges vs. Structural Non-Wedges

* **High-Margin Viable Wedges:**
1. **AI Weights, Datasets & `x402` Agent Data:** Multi-cloud GPU clusters pulling 70B–400B parameter models escape $0.05–$0.09/GB hyperscaler egress while gaining Verify-Before-Pay protection missing from raw HTTP `x402`.
2. **Regional Emerging-Market Offload (APAC / LatAm / MEA):** Commercial CDN multipliers run 6x–18x above NA/EU rates ($0.03–$0.06/GB), leaving ample headroom for local Edge Seeders and WebTransport offload.
3. **Zero-Cost Enterprise & Regulated Transfers (`none/v1` + `AUDIT_ONLY`):** Replaces $50K–$200K/yr proprietary WAN accelerators (Aspera/Signiant) without touching cryptocurrency.


* **Explicit Economic Non-Wedges (Do Not Compete Here):**
* Small web assets (<1 MB) or commodity North American/European static VOD against $0.0003/GB CloudFront Flat-Rate Pro or $0/GB Cloudflare R2.
* Relayed browser-to-browser transfers (WebRTC TURN or relay-only WASM imposes a $0.015–$0.095/GB relay penalty—browsers MUST dial public Edge Seeders directly over WebTransport + AutoTLS).
* Programmatic OpenRTB ad-brokering (structurally insolvent due to 20%–41% IVT clawbacks, Net-60/90 float, and 16x–112x residential proxy botnet extraction).



---

## 7. Legal & Regulatory Guardrails

1. **Stablecoin Regulatory Alignment:** Defaulting to **USDC** (classified as an EU MiCA Significant EMT and aligned with the US GENIUS Act) avoids European exchange delistings and the ESMA January 8, 2027 wind-down mandate affecting unauthorized stablecoins such as USDT, while asset-agnostic vaults preserve open-market flexibility.
2. **Non-Custodial Boundary (Avoiding MSB / CASP Trigger):** Neither the VERQ core protocol nor its reference settlement contracts accept, custody, or convert fiat currency. Downstream Layer 6 applications needing fiat checkout MUST delegate KYC/AML and fiat-to-USDC conversion to licensed third-party on-ramps settling directly into the user's self-custodial wallet or escrow vault.
3. **Immutable Code Neutrality:** Deploying `VerqEscrow` as immutable, ownerless, zero-fee code maintains strict separation between neutral open-source infrastructure and commercial application operators. Any legal entity operating hosted Layer 4B routers, AutoTLS DNS brokers, or fallback relays MUST maintain standard DMCA/DSA notice-and-action contacts and local `ContentID` blocklists to preserve mere-conduit and caching safe harbors.