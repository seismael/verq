//! Normative ASCII Domain Separation Tags (`SPEC.md §1.2`).
//!
//! Every cryptographic signature and MAC MUST prepend its exact ASCII DST (without a trailing
//! null byte) to the preimage. Cross-context reuse is a fatal protocol violation.

/// Phase-1 zero-knowledge `RealmProof` MAC domain separator.
pub const DST_REALM_PROOF: &[u8] = b"verq-v1-realm-proof";

/// Phase-2 `KEY_REGISTER (0x02)` `HELLO` transcript binding signature domain separator.
pub const DST_KEY_REG: &[u8] = b"verq-v1-key-reg";

/// Offline post-quantum Capability Token signature domain separator.
pub const DST_CAP_TOKEN: &[u8] = b"verq-v1-cap-token";

/// `SESSION_BIND (0x05)` binding / resumption signature domain separator.
pub const DST_SESSION_BIND: &[u8] = b"verq-v1-session-bind";

/// In-flight `FLOW_ACK (0x08)` symmetric session MAC & KDF domain separator.
pub const DST_FLOW_ACK_MAC: &[u8] = b"verq-v1-flow-ack-mac";

/// `AUDIT_ONLY` and settlement checkpoint `ML-DSA-65` signature domain separator.
pub const DST_FLOW_ACK_SIG: &[u8] = b"verq-v1-flow-ack-sig";

/// Detached `ReferrerEnvelope` (`META_QUERY / RES 0x09`) signature domain separator.
pub const DST_REFERRER: &[u8] = b"verq-v1-referrer";

/// `STREAM_MANIFEST (ObjectKind 0x02)` and `COMPACTION_CHECKPOINT` signature domain separator.
pub const DST_MANIFEST: &[u8] = b"verq-v1-manifest";

/// All 8 normative DSTs exported as a slice for cross-context uniqueness audits.
pub const ALL_DSTS: [&[u8]; 8] = [
    DST_REALM_PROOF,
    DST_KEY_REG,
    DST_CAP_TOKEN,
    DST_SESSION_BIND,
    DST_FLOW_ACK_MAC,
    DST_FLOW_ACK_SIG,
    DST_REFERRER,
    DST_MANIFEST,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_dsts_are_unique_ascii_with_verq_v1_prefix() {
        for (i, dst) in ALL_DSTS.iter().enumerate() {
            assert!(dst.starts_with(b"verq-v1-"));
            assert!(!dst.contains(&0));
            assert!(dst.is_ascii());
            for (j, other) in ALL_DSTS.iter().enumerate() {
                if i != j {
                    assert_ne!(dst, other, "duplicate DST detected");
                }
            }
        }
    }
}
