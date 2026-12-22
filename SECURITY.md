# Security Policy

**VERQ** (`verq-market/0.2`) is a security-critical verifiable data-exchange market protocol. We treat cryptographic, canonical-CBOR, accounting, credit-window, and reconnect-safety vulnerabilities with the highest priority.

## Supported Versions

VERQ is in pre-`1.0` active development (`v0.1`). Security fixes are applied directly to the default branch (`main`).

| Version | Supported |
| :--- | :---: |
| `main` (`0.1.x`) | :white_check_mark: |

## Reporting a Vulnerability

**Please do NOT report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

Instead, use **GitHub Private Vulnerability Reporting** (`Security` tab → `Advisories` → `Report a vulnerability`) on this repository.

When reporting, please include:

1. **Affected component** (`verq-core`, `verq-market`, `verq-node`, `conformance/python/verify_receipt.py`, or `docs/MARKET_SPEC.md`).
2. **Vulnerability class** (e.g., canonical CBOR mismatch, Tag 2 bignum bug, verify-before-ack bypass, credit-window/reconnect reset exploit, `SliceAck` MAC rollback, offline `Quote`/`Receipt` linkage bypass, `bao-tree` leaf/offset bug).
3. **Minimal reproduction steps** or a CBOR/hex test vector.
4. **Impact assessment** (which invariant in `docs/MARKET_SPEC.md §5` is violated).
5. **Suggested remediation** (optional).

## Response Timeline

- **Acknowledgment:** Within 48 hours of receipt.
- **Initial triage & severity assessment:** Within 5 business days.
- **Fix & coordinated disclosure:** Target 30–90 days depending on severity.

## Honest Cryptographic Scope

- **v0.1 (`verq-market` / `verq-node`):** Uses `iroh 1.7`, `iroh-blobs 0.105` (16 KiB BLAKE3 `bao-tree`), and `ed25519-dalek`. These are **not** FIPS 140-3 CMVP-validated modules and do **not** claim CNSA 2.0 compliance.
- **Out of scope:** Payload secrecy at rest (callers encrypt data before hashing), and reserved v2 compliance profiles (`0x0002` SHA-256 / `0x0003` SHA-384).

## Safe Harbor

We support good-faith security research conducted in accordance with this policy and will not pursue legal action against researchers who report vulnerabilities privately and avoid disrupting services or other users' data.
