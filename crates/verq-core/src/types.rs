//! Core fixed-size identity, content-addressing, and billing arithmetic primitives
//! (`docs/MARKET_SPEC.md §2.2`).

use crate::constants::SLICE_QUANTUM_BYTES;
use crate::error::ContentIdError;

/// 32-byte cryptographic digest or MAC.
pub type Digest32 = [u8; 32];

/// 32-byte canonical identity hash (`BLAKE3(DST_KEY_ID || u16_be(sig_alg_id) || raw_pub_key)`).
pub type KeyId = [u8; 32];

/// 16-byte random transfer session identifier.
pub type SessionId = [u8; 16];

/// 16-byte random quote identifier.
pub type QuoteId = [u8; 16];

/// 16-byte buyer replay-protection nonce.
pub type Nonce16 = [u8; 16];

/// Integrity profile identifier carried in the first 2 bytes of `ContentId`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum IntegrityProfileId {
    /// v0.1 mandatory: 16 KiB BLAKE3 `bao-tree` (`BlockSize::from_chunk_log(4)`, `iroh_blobs::Hash`).
    Blake3Bao4 = 0x0001,
    /// Reserved v2 commercial FIPS 140-3 profile: 16 KiB SHA-256 Merkle tree.
    Sha256Merkle16k = 0x0002,
    /// Reserved v2 CNSA 2.0 profile: 16 KiB SHA-384 Merkle tree.
    Sha384Merkle16k = 0x0003,
}

impl TryFrom<u16> for IntegrityProfileId {
    type Error = ContentIdError;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            0x0001 => Ok(Self::Blake3Bao4),
            0x0002 => Ok(Self::Sha256Merkle16k),
            0x0003 => Ok(Self::Sha384Merkle16k),
            other => Err(ContentIdError::UnknownIntegrityProfile(other)),
        }
    }
}

/// Content object kind carried in byte 2 of `ContentId`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ObjectKind {
    /// Immutable opaque byte stream / artifact blob.
    RawBlob = 0x01,
}

impl TryFrom<u8> for ObjectKind {
    type Error = ContentIdError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Self::RawBlob),
            other => Err(ContentIdError::UnknownObjectKind(other)),
        }
    }
}

/// 35-byte canonical content identifier (`IntegrityProfileID(2) || ObjectKind(1) || RootDigest(32)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ContentId {
    profile: IntegrityProfileId,
    kind: ObjectKind,
    root_digest: Digest32,
}

impl ContentId {
    #[must_use]
    pub const fn new(profile: IntegrityProfileId, kind: ObjectKind, root_digest: Digest32) -> Self {
        Self {
            profile,
            kind,
            root_digest,
        }
    }

    #[must_use]
    pub const fn profile(&self) -> IntegrityProfileId {
        self.profile
    }

    #[must_use]
    pub const fn kind(&self) -> ObjectKind {
        self.kind
    }

    #[must_use]
    pub const fn root_digest(&self) -> &Digest32 {
        &self.root_digest
    }

    /// Serializes `self` into the canonical 35-byte wire format.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 35] {
        let mut out = [0u8; 35];
        out[0..2].copy_from_slice(&(self.profile as u16).to_be_bytes());
        out[2] = self.kind as u8;
        out[3..35].copy_from_slice(&self.root_digest);
        out
    }

    /// Parses a 35-byte canonical `ContentId`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ContentIdError> {
        if bytes.len() != 35 {
            return Err(ContentIdError::InvalidLength);
        }
        let profile = IntegrityProfileId::try_from(u16::from_be_bytes([bytes[0], bytes[1]]))?;
        let kind = ObjectKind::try_from(bytes[2])?;
        let mut root_digest = [0u8; 32];
        root_digest.copy_from_slice(&bytes[3..35]);
        Ok(Self {
            profile,
            kind,
            root_digest,
        })
    }
}

/// Computes `cumulative_billable_units = verified_slices * ask_rate_per_slice` (saturating).
#[must_use]
pub const fn compute_cumulative_units(verified_slices: u64, ask_rate_per_slice: u128) -> u128 {
    (verified_slices as u128).saturating_mul(ask_rate_per_slice)
}

/// Returns the number of 16 KiB slices required to represent `total_bytes` (including a trailing partial slice).
#[must_use]
pub const fn slice_count_for_bytes(total_bytes: u64) -> u64 {
    total_bytes.div_ceil(SLICE_QUANTUM_BYTES as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_id_roundtrip_and_invalid_rejection() {
        let cid = ContentId::new(
            IntegrityProfileId::Blake3Bao4,
            ObjectKind::RawBlob,
            [0xAB; 32],
        );
        let raw = cid.to_bytes();
        assert_eq!(raw[0..2], [0x00, 0x01]);
        assert_eq!(raw[2], 0x01);
        assert_eq!(ContentId::from_bytes(&raw), Ok(cid));
        assert_eq!(*cid.root_digest(), [0xAB; 32]);

        assert_eq!(
            ContentId::from_bytes(&[0u8; 34]),
            Err(ContentIdError::InvalidLength)
        );
        let mut bad_prof = raw;
        bad_prof[1] = 0xFF;
        assert_eq!(
            ContentId::from_bytes(&bad_prof),
            Err(ContentIdError::UnknownIntegrityProfile(0x00FF))
        );
        let mut bad_kind = raw;
        bad_kind[2] = 0x09;
        assert_eq!(
            ContentId::from_bytes(&bad_kind),
            Err(ContentIdError::UnknownObjectKind(0x09))
        );
    }

    #[test]
    fn slice_count_and_cumulative_units_math() {
        assert_eq!(slice_count_for_bytes(0), 0);
        assert_eq!(slice_count_for_bytes(1), 1);
        assert_eq!(slice_count_for_bytes(16_384), 1);
        assert_eq!(slice_count_for_bytes(16_385), 2);
        assert_eq!(slice_count_for_bytes(64 * 1024 * 1024 + 1), 4097);

        let large_rate = u128::from(u64::MAX) + 42;
        assert_eq!(
            compute_cumulative_units(3, large_rate),
            55_340_232_221_128_654_971
        );
    }
}
