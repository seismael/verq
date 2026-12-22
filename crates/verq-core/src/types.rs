//! Canonical identifiers, algorithm-agile profiles, TLV parity rules, and deterministic
//! accounting helpers (`SPEC.md §1–§5`).

use alloc::format;
use alloc::string::String;
use core::fmt;

use crate::constants::{
    CAPABILITY_CLOCK_SKEW_TOLERANCE_SECS, CONTENT_ID_BASE32_LEN, CONTENT_ID_BYTE_LEN,
    GREASE_TLV_IDS, PRIVATE_INTEGRITY_PROFILE_MIN, SLICE_QUANTUM_BYTES, URI_SCHEME,
};
use crate::error::{ContentIdError, ErrorCode};

/// Fixed 32-byte cryptographic digest (`BLAKE3-256` or `SHA-256`).
pub type Digest32 = [u8; 32];

/// Fixed 32-byte identity digest (`Hash(SigAlgID || RawPublicKeyBytes)`).
pub type KeyId = [u8; 32];

/// Fixed 32-byte cryptographic Realm identifier (`[0u8; 32]` = Public Commons).
pub type RealmId = [u8; 32];

/// Fixed 16-byte transfer session identifier.
pub type SessionId = [u8; 16];

/// Fixed 16-byte quote identifier.
pub type QuoteId = [u8; 16];

/// Fixed 16-byte challenge nonce (`CHALLENGE_PROBE 0x0A`).
pub type Nonce16 = [u8; 16];

const BASE32_LOWER_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// Normative `IntegrityProfileID` registry (`SPEC.md §2.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum IntegrityProfileId {
    /// `BLAKE3-256`, 16 KiB `.obao4` range-amortized proofs (MTI default).
    Blake3Bao4 = 0x0001,
    /// `SHA-256`, 16 KiB binary Merkle tree (MTI for `--features fips-strict`).
    Sha256Merkle16k = 0x0002,
}

impl IntegrityProfileId {
    /// Returns the big-endian wire ID.
    #[must_use]
    pub const fn to_u16(self) -> u16 {
        self as u16
    }

    /// Returns the Mandatory-to-Implement (MTI) default profile for the current build configuration.
    #[must_use]
    pub const fn default_mti() -> Self {
        #[cfg(feature = "fips-strict")]
        {
            Self::Sha256Merkle16k
        }
        #[cfg(not(feature = "fips-strict"))]
        {
            Self::Blake3Bao4
        }
    }

    /// Returns `true` if this profile uses FIPS 140-3 approved hash primitives exclusively.
    #[must_use]
    pub const fn is_fips_approved(self) -> bool {
        matches!(self, Self::Sha256Merkle16k)
    }

    /// Returns `true` if a raw `u16` profile ID resides in the optional private/future range (`0x8000..=0xFFFF`).
    #[must_use]
    pub const fn is_private_or_future(raw: u16) -> bool {
        raw >= PRIVATE_INTEGRITY_PROFILE_MIN
    }

    /// Returns `true` if `raw` is permitted under the active compilation profile.
    ///
    /// Under `--features fips-strict`, `0x0001` (`BLAKE3_BAO4`) is rejected unconditionally.
    #[must_use]
    pub const fn is_allowed_in_build(raw: u16) -> bool {
        #[cfg(feature = "fips-strict")]
        {
            raw == Self::Sha256Merkle16k as u16
        }
        #[cfg(not(feature = "fips-strict"))]
        {
            raw == Self::Blake3Bao4 as u16
                || raw == Self::Sha256Merkle16k as u16
                || Self::is_private_or_future(raw)
        }
    }
}

impl TryFrom<u16> for IntegrityProfileId {
    type Error = ErrorCode;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            0x0001 => Ok(Self::Blake3Bao4),
            0x0002 => Ok(Self::Sha256Merkle16k),
            _ => Err(ErrorCode::SuiteUnsupported),
        }
    }
}

/// Normative `ObjectKind` discriminator embedded inside every 35-byte `ContentID` (`SPEC.md §2.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ObjectKind {
    /// Immutable finite opaque byte sequence.
    RawBlob = 0x00,
    /// Flat packed array of 35-byte `ContentID`s (`entry[0]` = opaque manifest, `1..N` = children).
    HashSeq = 0x01,
    /// Signed canonical DAG-CBOR envelope chaining immutable segments via `prev_roots[]`.
    StreamManifest = 0x02,
}

impl TryFrom<u8> for ObjectKind {
    type Error = ContentIdError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x00 => Ok(Self::RawBlob),
            0x01 => Ok(Self::HashSeq),
            0x02 => Ok(Self::StreamManifest),
            other => Err(ContentIdError::UnknownObjectKind(other)),
        }
    }
}

/// Self-describing 35-byte content identifier (`IntegrityProfileID (u16) || ObjectKind (u8) || RootDigest ([u8; 32])`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ContentId {
    pub profile: u16,
    pub kind: ObjectKind,
    pub digest: Digest32,
}

impl ContentId {
    /// Constructs a `ContentId` from a known standard `IntegrityProfileId`.
    #[must_use]
    pub const fn new(profile: IntegrityProfileId, kind: ObjectKind, digest: Digest32) -> Self {
        Self {
            profile: profile as u16,
            kind,
            digest,
        }
    }

    /// Serializes this `ContentId` into its canonical 35-byte big-endian wire representation.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; CONTENT_ID_BYTE_LEN] {
        let mut out = [0u8; CONTENT_ID_BYTE_LEN];
        let profile_bytes = self.profile.to_be_bytes();
        out[0] = profile_bytes[0];
        out[1] = profile_bytes[1];
        out[2] = self.kind as u8;
        out[3..CONTENT_ID_BYTE_LEN].copy_from_slice(&self.digest);
        out
    }

    /// Decodes a canonical 35-byte big-endian wire array into a `ContentId`.
    pub fn from_bytes(bytes: &[u8; CONTENT_ID_BYTE_LEN]) -> Result<Self, ContentIdError> {
        let profile = u16::from_be_bytes([bytes[0], bytes[1]]);
        let kind = ObjectKind::try_from(bytes[2])?;
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&bytes[3..CONTENT_ID_BYTE_LEN]);
        Ok(Self {
            profile,
            kind,
            digest,
        })
    }

    /// Decodes a byte slice of exact length 35 into a `ContentId`.
    pub fn from_slice(slice: &[u8]) -> Result<Self, ContentIdError> {
        let bytes: &[u8; CONTENT_ID_BYTE_LEN] = slice
            .try_into()
            .map_err(|_| ContentIdError::InvalidByteLength(slice.len()))?;
        Self::from_bytes(bytes)
    }

    /// Returns the lowercase RFC 4648 Base32 (no padding) encoding (exact length 56 characters).
    #[must_use]
    pub fn to_base32(&self) -> String {
        let raw = self.to_bytes();
        let mut out = String::with_capacity(CONTENT_ID_BASE32_LEN);

        for chunk in raw.chunks_exact(5) {
            let [b0, b1, b2, b3, b4] = [chunk[0], chunk[1], chunk[2], chunk[3], chunk[4]];
            let indices = [
                (b0 >> 3) & 0x1F,
                ((b0 << 2) | (b1 >> 6)) & 0x1F,
                (b1 >> 1) & 0x1F,
                ((b1 << 4) | (b2 >> 4)) & 0x1F,
                ((b2 << 1) | (b3 >> 7)) & 0x1F,
                (b3 >> 2) & 0x1F,
                ((b3 << 3) | (b4 >> 5)) & 0x1F,
                b4 & 0x1F,
            ];
            for idx in indices {
                out.push(BASE32_LOWER_ALPHABET[usize::from(idx)] as char);
            }
        }
        out
    }

    /// Decodes a strict lowercase RFC 4648 Base32 string (56 characters, no padding).
    pub fn from_base32(encoded: &str) -> Result<Self, ContentIdError> {
        let bytes = encoded.as_bytes();
        if bytes.len() != CONTENT_ID_BASE32_LEN {
            return Err(ContentIdError::InvalidBase32Length(bytes.len()));
        }

        let mut raw = [0u8; CONTENT_ID_BYTE_LEN];
        for (block_idx, chunk) in bytes.chunks_exact(8).enumerate() {
            let mut vals = [0u8; 8];
            for (offset, &ch) in chunk.iter().enumerate() {
                vals[offset] = decode_base32_lower(ch)
                    .ok_or(ContentIdError::InvalidBase32Char(block_idx * 8 + offset))?;
            }
            let base = block_idx * 5;
            raw[base] = (vals[0] << 3) | (vals[1] >> 2);
            raw[base + 1] = (vals[1] << 6) | (vals[2] << 1) | (vals[3] >> 4);
            raw[base + 2] = (vals[3] << 4) | (vals[4] >> 1);
            raw[base + 3] = (vals[4] << 7) | (vals[5] << 2) | (vals[6] >> 3);
            raw[base + 4] = (vals[6] << 5) | vals[7];
        }

        Self::from_bytes(&raw)
    }

    /// Formats the canonical base `verq://<base32-content-id>` URI without query hints.
    #[must_use]
    pub fn to_uri(&self) -> String {
        format!("{URI_SCHEME}://{}", self.to_base32())
    }

    /// Parses the `ContentId` portion of a `verq://<base32-content-id>[?...]` URI.
    pub fn from_uri(uri: &str) -> Result<Self, ContentIdError> {
        let rest = uri
            .strip_prefix("verq://")
            .ok_or(ContentIdError::InvalidUriPrefix)?;
        let id_part = rest.split('?').next().unwrap_or(rest);
        Self::from_base32(id_part)
    }

    /// Checks whether this `ContentId`'s `IntegrityProfileID` is permitted by the active build
    /// configuration (e.g., rejects `0x0001` under `--features fips-strict`).
    #[must_use]
    pub const fn is_profile_allowed_in_build(&self) -> bool {
        IntegrityProfileId::is_allowed_in_build(self.profile)
    }
}

impl fmt::Display for ContentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_uri())
    }
}

/// Receipt policy negotiated in `HELLO (0x01)`, orthogonal to `SettlementDriver` (`SPEC.md §4.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ReceiptPolicy {
    /// No `FLOW_ACK` or `SESSION_BIND` frames emitted.
    None = 0x00,
    /// Zero-cost non-repudiable `ML-DSA-65` delivery checkpoints for compliance/SIEM auditing.
    AuditOnly = 0x01,
    /// Metering linked to a Layer 4A `SettlementDriver` with pipelined AIMD credit windows.
    SettlementLinked = 0x02,
}

impl TryFrom<u8> for ReceiptPolicy {
    type Error = ErrorCode;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x00 => Ok(Self::None),
            0x01 => Ok(Self::AuditOnly),
            0x02 => Ok(Self::SettlementLinked),
            _ => Err(ErrorCode::MalformedFrame),
        }
    }
}

/// Post-quantum signature algorithm identifier advertised in `KEY_REGISTER (0x02)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum SigAlgId {
    /// NIST FIPS 204 `ML-DSA-65` (mandatory v1.0 identity & audit signature suite).
    MlDsa65 = 0x0101,
}

impl TryFrom<u16> for SigAlgId {
    type Error = ErrorCode;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            0x0101 => Ok(Self::MlDsa65),
            _ => Err(ErrorCode::SuiteUnsupported),
        }
    }
}

/// Bitmask of offline post-quantum Capability Token permissions (`SPEC.md §3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct CapabilityScopes(u8);

impl CapabilityScopes {
    pub const NONE: Self = Self(0x00);
    pub const READ: Self = Self(0x01);
    pub const WRITE: Self = Self(0x02);
    pub const HOST: Self = Self(0x04);
    pub const ROUTE: Self = Self(0x08);
    pub const ALL: Self = Self(0x0F);

    /// Returns the raw wire bitmask.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Parses a wire bitmask, rejecting undefined high bits (`0xF0`).
    pub const fn from_bits(bits: u8) -> Result<Self, ErrorCode> {
        if bits & !Self::ALL.0 != 0 {
            Err(ErrorCode::MalformedFrame)
        } else {
            Ok(Self(bits))
        }
    }

    /// Returns `true` if `self` contains all permissions in `required`.
    #[must_use]
    pub const fn contains(self, required: Self) -> bool {
        (self.0 & required.0) == required.0
    }

    /// Combines two scope sets.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Attenuates `self` by intersecting with a delegated child scope.
    #[must_use]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }
}

/// Returns `true` if a TLV `TypeID` or Extension Frame ID is Critical (even IDs fail closed).
#[must_use]
pub const fn is_critical_id(id: u16) -> bool {
    id % 2 == 0
}

/// Returns `true` if a TLV `TypeID` or Extension Frame ID is Ignorable (odd IDs skip via length).
#[must_use]
pub const fn is_ignorable_id(id: u16) -> bool {
    id % 2 == 1
}

/// Returns `true` if `tlv_id` is one of the normative GREASE TLV values (`SPEC.md §1.1`).
#[must_use]
pub const fn is_grease_tlv(tlv_id: u16) -> bool {
    tlv_id == GREASE_TLV_IDS[0]
        || tlv_id == GREASE_TLV_IDS[1]
        || tlv_id == GREASE_TLV_IDS[2]
        || tlv_id == GREASE_TLV_IDS[3]
}

/// Computes the exact number of 16 KiB slices covering `byte_len` bytes (ceiling-rounded, overflow-safe).
#[must_use]
pub const fn slice_count_for_bytes(byte_len: u64) -> u64 {
    byte_len.div_ceil(SLICE_QUANTUM_BYTES as u64)
}

/// Computes total owed atomic units (`SPEC.md §5.1` `MonotonicAccounting` saturating arithmetic).
#[must_use]
pub const fn compute_cumulative_units(verified_slices: u64, ask_rate_per_slice: u128) -> u128 {
    (verified_slices as u128).saturating_mul(ask_rate_per_slice)
}

/// Validates a capability token's UTC validity window using the normative ±60 s clock-skew tolerance.
pub const fn validate_capability_ttl(
    now_unix_secs: u64,
    not_before_unix_secs: u64,
    expires_at_unix_secs: u64,
) -> Result<(), ErrorCode> {
    if expires_at_unix_secs < not_before_unix_secs {
        return Err(ErrorCode::CapabilityRevoked);
    }
    if now_unix_secs.saturating_add(CAPABILITY_CLOCK_SKEW_TOLERANCE_SECS) < not_before_unix_secs {
        return Err(ErrorCode::CapabilityRevoked);
    }
    if now_unix_secs > expires_at_unix_secs.saturating_add(CAPABILITY_CLOCK_SKEW_TOLERANCE_SECS) {
        return Err(ErrorCode::CapabilityRevoked);
    }
    Ok(())
}

/// Validates a token or peer `RevocationEpoch` against the responder's monotonic floor.
pub const fn validate_revocation_epoch(
    presented_epoch: u64,
    responder_floor_epoch: u64,
) -> Result<(), ErrorCode> {
    if presented_epoch < responder_floor_epoch {
        Err(ErrorCode::CapabilityRevoked)
    } else {
        Ok(())
    }
}

#[inline]
const fn decode_base32_lower(ch: u8) -> Option<u8> {
    match ch {
        b'a'..=b'z' => Some(ch - b'a'),
        b'2'..=b'7' => Some(ch - b'2' + 26),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_id_wire_and_base32_roundtrip() {
        let digest = [0xAB; 32];
        let cid = ContentId::new(IntegrityProfileId::Blake3Bao4, ObjectKind::RawBlob, digest);

        let wire = cid.to_bytes();
        assert_eq!(wire.len(), 35);
        assert_eq!(&wire[0..2], &[0x00, 0x01]);
        assert_eq!(wire[2], 0x00);
        assert_eq!(&wire[3..35], &digest);

        assert_eq!(ContentId::from_bytes(&wire), Ok(cid));
        assert_eq!(ContentId::from_slice(&wire), Ok(cid));

        let b32 = cid.to_base32();
        assert_eq!(b32.len(), 56);
        assert_eq!(ContentId::from_base32(&b32), Ok(cid));

        let uri = format!("{cid}?p=peer123&realm=00");
        assert_eq!(ContentId::from_uri(&uri), Ok(cid));
    }

    #[test]
    fn base32_matches_rfc4648_known_block() {
        // 7 repetitions of b"fooba" (35 bytes) must encode to 7 repetitions of "mzxw6ytb".
        // First 3 bytes are b"foo" -> profile=0x666f, kind=0x6f (invalid ObjectKind), so use
        // valid header bytes on block 0 and verify exact RFC 4648 bytes on blocks 1..7.
        let mut raw = [0u8; 35];
        raw[0] = 0x00;
        raw[1] = 0x02; // Sha256Merkle16k
        raw[2] = 0x01; // HashSeq
        raw[3] = 0x00;
        raw[4] = 0x00;
        for chunk in raw[5..35].chunks_exact_mut(5) {
            chunk.copy_from_slice(b"fooba");
        }
        let cid = ContentId::from_bytes(&raw).expect("valid content id");
        let b32 = cid.to_base32();
        assert_eq!(
            &b32[8..56],
            "mzxw6ytbmzxw6ytbmzxw6ytbmzxw6ytbmzxw6ytbmzxw6ytb"
        );
        assert_eq!(ContentId::from_base32(&b32), Ok(cid));
    }

    #[test]
    fn base32_rejects_uppercase_padding_and_wrong_length() {
        let cid = ContentId::new(
            IntegrityProfileId::Sha256Merkle16k,
            ObjectKind::StreamManifest,
            [0x42; 32],
        );
        let upper = cid.to_base32().to_uppercase();
        assert!(matches!(
            ContentId::from_base32(&upper),
            Err(ContentIdError::InvalidBase32Char(_))
        ));
        assert_eq!(
            ContentId::from_base32("short"),
            Err(ContentIdError::InvalidBase32Length(5))
        );
    }

    #[test]
    fn tlv_parity_and_grease_rules() {
        assert!(is_critical_id(0x0000));
        assert!(is_critical_id(0x0400));
        assert!(is_ignorable_id(0x0101));
        for grease in GREASE_TLV_IDS {
            assert!(is_ignorable_id(grease));
            assert!(is_grease_tlv(grease));
        }
    }

    #[test]
    fn slice_accounting_prevents_rounding_fraud_and_overflow() {
        assert_eq!(slice_count_for_bytes(0), 0);
        assert_eq!(slice_count_for_bytes(1), 1);
        assert_eq!(slice_count_for_bytes(16_384), 1);
        assert_eq!(slice_count_for_bytes(16_385), 2);
        assert_eq!(compute_cumulative_units(1, 50), 50);
        assert_eq!(compute_cumulative_units(u64::MAX, u128::MAX), u128::MAX);
    }

    #[test]
    fn capability_ttl_and_revocation_epoch_bounds() {
        assert_eq!(validate_capability_ttl(1000, 1060, 1500), Ok(()));
        assert_eq!(
            validate_capability_ttl(1000, 1061, 1500),
            Err(ErrorCode::CapabilityRevoked)
        );
        assert_eq!(validate_capability_ttl(1560, 1000, 1500), Ok(()));
        assert_eq!(
            validate_capability_ttl(1561, 1000, 1500),
            Err(ErrorCode::CapabilityRevoked)
        );
        assert_eq!(validate_revocation_epoch(5, 5), Ok(()));
        assert_eq!(
            validate_revocation_epoch(4, 5),
            Err(ErrorCode::CapabilityRevoked)
        );
    }

    #[test]
    fn fips_build_profile_gate_enforced() {
        #[cfg(feature = "fips-strict")]
        {
            assert_eq!(
                IntegrityProfileId::default_mti(),
                IntegrityProfileId::Sha256Merkle16k
            );
            assert!(!IntegrityProfileId::is_allowed_in_build(0x0001));
            assert!(IntegrityProfileId::is_allowed_in_build(0x0002));
        }
        #[cfg(not(feature = "fips-strict"))]
        {
            assert_eq!(
                IntegrityProfileId::default_mti(),
                IntegrityProfileId::Blake3Bao4
            );
            assert!(IntegrityProfileId::is_allowed_in_build(0x0001));
            assert!(IntegrityProfileId::is_allowed_in_build(0x0002));
            assert!(IntegrityProfileId::is_allowed_in_build(0x8000));
        }
    }
}
