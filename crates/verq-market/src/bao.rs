//! Single authoritative 16 KiB BLAKE3 `bao-tree` (`BlockSize::from_chunk_log(4)`) encoder and
//! verifier with bit-for-bit root parity against `iroh_blobs::Hash`.
//!
//! Each VERQ 16 KiB slice (`SLICE_QUANTUM_BYTES = 16_384`) maps to exactly 16 BLAKE3 1 KiB chunks,
//! and trailing partial slices commit strictly to their exact unpadded byte length.

use std::io::Cursor;

use bao_tree::io::BaoContentItem;
use bao_tree::io::outboard::PostOrderMemOutboard;
use bao_tree::io::sync::{DecodeResponseIter, encode_ranges_validated};
use bao_tree::{BaoTree, BlockSize, ChunkNum, ChunkRanges};
use verq_core::{
    ContentId, Digest32, IntegrityProfileId, ObjectKind, SLICE_QUANTUM_BYTES, slice_count_for_bytes,
};

use crate::MarketError;

/// `2^4 * 1024 = 16_384` bytes — exact match to `iroh_blobs::store::IROH_BLOCK_SIZE`.
pub const BAO_BLOCK_SIZE: BlockSize = BlockSize::from_chunk_log(4);

/// Number of 1 KiB BLAKE3 chunks per 16 KiB VERQ slice.
const CHUNKS_PER_SLICE: u64 = 16;

/// In-memory blob paired with its validated 16 KiB `bao-tree` outboard.
#[derive(Debug, Clone)]
pub struct BaoContent {
    blob: Vec<u8>,
    outboard: PostOrderMemOutboard,
}

impl BaoContent {
    /// Builds a 16 KiB `bao-tree` outboard from `blob` (must be non-empty).
    pub fn from_bytes(blob: Vec<u8>) -> Result<Self, MarketError> {
        if blob.is_empty() {
            return Err(MarketError::InvalidField("blob must be non-empty"));
        }
        let outboard = PostOrderMemOutboard::create(&blob, BAO_BLOCK_SIZE);
        Ok(Self { blob, outboard })
    }

    #[must_use]
    pub fn root_bytes(&self) -> Digest32 {
        *self.outboard.root.as_bytes()
    }

    #[must_use]
    pub fn content_id(&self) -> ContentId {
        ContentId::new(
            IntegrityProfileId::Blake3Bao4,
            ObjectKind::RawBlob,
            self.root_bytes(),
        )
    }

    #[must_use]
    pub fn total_bytes(&self) -> u64 {
        self.blob.len() as u64
    }

    #[must_use]
    pub fn total_slices(&self) -> u64 {
        slice_count_for_bytes(self.total_bytes())
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.blob
    }

    /// Computes exact byte length covered by `[start_slice, start_slice + slice_count)`.
    pub fn exact_bytes_for_slice_range(
        &self,
        start_slice: u64,
        slice_count: u64,
    ) -> Result<u64, MarketError> {
        let start_byte = start_slice
            .checked_mul(SLICE_QUANTUM_BYTES as u64)
            .ok_or(MarketError::InvalidField("slice byte offset overflow"))?;
        let end_byte = start_slice
            .checked_add(slice_count)
            .and_then(|s| s.checked_mul(SLICE_QUANTUM_BYTES as u64))
            .ok_or(MarketError::InvalidField("slice byte end overflow"))?
            .min(self.total_bytes());
        Ok(end_byte.saturating_sub(start_byte))
    }

    /// Encodes a validated `bao-tree` proof+data stream for `[start_slice, start_slice + slice_count)`.
    pub fn encode_slice_range(
        &self,
        start_slice: u64,
        slice_count: u64,
    ) -> Result<Vec<u8>, MarketError> {
        encode_slice_range(&self.blob, &self.outboard, start_slice, slice_count)
    }
}

/// Converts a VERQ 16 KiB slice range into `bao-tree` 1 KiB `ChunkRanges`.
pub fn slice_range_to_chunk_ranges(
    start_slice: u64,
    slice_count: u64,
) -> Result<ChunkRanges, MarketError> {
    let start_chunk = start_slice
        .checked_mul(CHUNKS_PER_SLICE)
        .ok_or(MarketError::InvalidField("start_chunk overflow"))?;
    let end_slice = start_slice
        .checked_add(slice_count)
        .ok_or(MarketError::InvalidField("end_slice overflow"))?;
    let end_chunk = end_slice
        .checked_mul(CHUNKS_PER_SLICE)
        .ok_or(MarketError::InvalidField("end_chunk overflow"))?;
    Ok(ChunkRanges::from(
        ChunkNum(start_chunk)..ChunkNum(end_chunk),
    ))
}

/// Encodes a validated BLAKE3 Bao range stream for `[start_slice, start_slice + slice_count)`.
pub fn encode_slice_range(
    blob: &[u8],
    outboard: &PostOrderMemOutboard,
    start_slice: u64,
    slice_count: u64,
) -> Result<Vec<u8>, MarketError> {
    let ranges = slice_range_to_chunk_ranges(start_slice, slice_count)?;
    let mut encoded = Vec::new();
    encode_ranges_validated(blob, outboard, &ranges, &mut encoded)
        .map_err(|_| MarketError::InvalidField("bao encode_ranges_validated failed"))?;
    Ok(encoded)
}

/// Verifies a BLAKE3 Bao range stream against `root_bytes` (`iroh_blobs::Hash`) and returns
/// the exact verified payload bytes for `[start_slice, start_slice + slice_count)`.
///
/// Fails closed on any parent-node hash mismatch, leaf corruption (including 1-byte trailing
/// leaves), missing slices, or unexpected byte offsets.
pub fn verify_and_decode_slice_range(
    root_bytes: &Digest32,
    total_bytes: u64,
    start_slice: u64,
    slice_count: u64,
    encoded_bao: &[u8],
) -> Result<Vec<u8>, MarketError> {
    let ranges = slice_range_to_chunk_ranges(start_slice, slice_count)?;
    let tree = BaoTree::new(total_bytes, BAO_BLOCK_SIZE);
    let root = bao_tree::blake3::Hash::from_bytes(*root_bytes);

    let expected_start_byte = start_slice
        .checked_mul(SLICE_QUANTUM_BYTES as u64)
        .ok_or(MarketError::InvalidField("expected_start_byte overflow"))?;
    let expected_end_byte = start_slice
        .checked_add(slice_count)
        .and_then(|s| s.checked_mul(SLICE_QUANTUM_BYTES as u64))
        .ok_or(MarketError::InvalidField("expected_end_byte overflow"))?
        .min(total_bytes);
    let expected_len = expected_end_byte.saturating_sub(expected_start_byte);

    let mut verified = Vec::with_capacity(expected_len as usize);
    let mut cursor_offset = expected_start_byte;

    let iter = DecodeResponseIter::new(root, tree, Cursor::new(encoded_bao), &ranges);
    for item in iter {
        match item {
            Ok(BaoContentItem::Parent(_)) => {}
            Ok(BaoContentItem::Leaf(leaf)) => {
                if leaf.offset != cursor_offset {
                    return Err(MarketError::SliceVerificationFailed {
                        slice_index: cursor_offset / SLICE_QUANTUM_BYTES as u64,
                        reason: format!(
                            "unexpected leaf offset {} (expected {})",
                            leaf.offset, cursor_offset
                        ),
                    });
                }
                verified.extend_from_slice(&leaf.data);
                cursor_offset = cursor_offset.saturating_add(leaf.data.len() as u64);
            }
            Err(err) => {
                return Err(MarketError::SliceVerificationFailed {
                    slice_index: cursor_offset / SLICE_QUANTUM_BYTES as u64,
                    reason: err.to_string(),
                });
            }
        }
    }

    if verified.len() as u64 != expected_len {
        return Err(MarketError::SliceVerificationFailed {
            slice_index: cursor_offset / SLICE_QUANTUM_BYTES as u64,
            reason: format!(
                "decoded {} verified bytes, expected {}",
                verified.len(),
                expected_len
            ),
        });
    }

    Ok(verified)
}

/// Extracts the 32-byte root digest (`iroh_blobs::Hash`) from a `ContentId`.
#[must_use]
pub const fn root_bytes_from_content_id(cid: &ContentId) -> Digest32 {
    *cid.root_digest()
}
