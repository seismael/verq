# Security Policy

**VERQ** (*Verifiable Exchange over QUIC*, ALPN `verq/1`) is a security-critical, post-quantum verifiable data exchange protocol. We treat cryptographic, wire-parsing, state-machine, and boundary-isolation vulnerabilities with the highest priority.

## Supported Versions

VERQ is currently in pre-`1.0` active development (`v0.1`). Security fixes are applied directly to the default branch (`main`).

| Version | Supported |
| :--- | :---: |
| `main` (`0.1.x`) | :white_check_mark: |

## Reporting a Vulnerability

**Please do NOT report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

Instead, use **GitHub Private Vulnerability Reporting** (`Security` tab → `Advisories` → `Report a vulnerability`) on this repository.

When reporting, please include:

1. **Affected component** (e.g., `verq-core`, `verq-wire`, canonical spec section, or future crate/contract).
2. **Vulnerability class** (e.g., non-canonical varint acceptance, Verify-Before-Ack bypass, AIMD credit overflow, DST collision, FIPS boundary violation, DoS/amplification, key confusion).
3. **Minimal reproduction steps** or a proof-of-concept test vector.
4. **Impact assessment** (what security invariant in `docs/SECURITY_MODEL.md` is violated).
5. **Suggested remediation** (optional).

## Response Timeline

- **Acknowledgment:** Within 48 hours of receipt.
- **Initial triage & severity assessment:** Within 5 business days.
- **Fix & coordinated disclosure:** Target 30–90 days depending on severity and whether the wire specification is affected.

## Security Scope & Non-Goals

In scope:
- Wire codec parsing bugs, non-minimal LEB128 acceptance, or missing length/cap enforcement (`verq-wire`).
- Violations of `VerifyBeforeAck`, `BoundedHostRisk`, or 0-RTT restrictions.
- `ContentID`, DST, `CapabilityChain`, `RevocationEpoch`, or `fips-strict` gating flaws (`verq-core`).
- Deviations between the implementation and [`docs/SECURITY_MODEL.md`](./docs/SECURITY_MODEL.md) / [`docs/SPEC.md`](./docs/SPEC.md).

Out of scope:
- Payload secrecy at rest (intentionally delegated above Layer 4 via `Encrypt-then-Hash`).
- Issues in unimplemented roadmap components clearly marked as planned in [`docs/ROADMAP.md`](./docs/ROADMAP.md).

## Safe Harbor

We support good-faith security research conducted in accordance with this policy and will not pursue legal action against researchers who report vulnerabilities privately and avoid disrupting production services or other users' data.
