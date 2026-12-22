//! Disk-backed and memory-backed 16 KiB BLAKE3 `bao-tree` (`iroh_blobs::Hash`) blob provider.
//!
//! - `BaoBlob::from_file(path)` streams any multi-GB file through `outboard_post_order` into a
//!   compact in-memory outboard (~4 MiB per GiB of data) and reads range bytes directly from
//!   `std::fs::File` on demand without loading the blob into RAM.
//! - `BaoBlob::from_mem_store(bytes)` ingests small test fixtures via `iroh_blobs::store::mem::MemStore`
//!   and asserts bit-for-bit root hash parity with `iroh_blobs::Hash`.

use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};

use bao_tree::BaoTree;
use bao_tree::io::outboard::PostOrderMemOutboard;
use bao_tree::io::sync::{encode_ranges_validated, outboard_post_order};
use iroh_blobs::Hash as IrohHash;
use iroh_blobs::store::mem::MemStore;
use verq_core::{
    ContentId, IntegrityProfileId, ObjectKind, SLICE_QUANTUM_BYTES, slice_count_for_bytes,
};
use verq_market::bao::{BAO_BLOCK_SIZE, BaoContent, slice_range_to_chunk_ranges};

use crate::NodeError;

#[derive(Debug, Clone)]
enum BlobBacking {
    Memory(BaoContent),
    File {
        path: PathBuf,
        total_bytes: u64,
        outboard: PostOrderMemOutboard,
    },
}

/// Verified 16 KiB `bao-tree` blob backed by either a real on-disk file or in-memory test buffer.
#[derive(Debug, Clone)]
pub struct BaoBlob {
    iroh_hash: IrohHash,
    backing: BlobBacking,
}

impl BaoBlob {
    /// Streams an arbitrarily large on-disk file through `bao-tree` (`BlockSize::from_chunk_log(4)`)
    /// without loading the file payload into RAM.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, NodeError> {
        let path = path.as_ref().to_path_buf();
        let file = File::open(&path)?;
        let total_bytes = file.metadata()?.len();
        if total_bytes == 0 {
            return Err(NodeError::Wire("hosted file must be non-empty".to_owned()));
        }

        let tree = BaoTree::new(total_bytes, BAO_BLOCK_SIZE);
        let reader = BufReader::with_capacity(1024 * 1024, file);
        let mut outboard_data = Vec::new();
        let root = outboard_post_order(reader, tree, &mut outboard_data)?;
        let outboard = PostOrderMemOutboard {
            root,
            tree,
            data: outboard_data,
        };
        let iroh_hash = IrohHash::from_bytes(*root.as_bytes());

        Ok(Self {
            iroh_hash,
            backing: BlobBacking::File {
                path,
                total_bytes,
                outboard,
            },
        })
    }

    /// Ingests `blob` into `iroh_blobs::store::mem::MemStore`, builds `BaoContent`, and asserts
    /// bit-for-bit root hash equality with `iroh_blobs::Hash`.
    pub async fn from_mem_store(blob: Vec<u8>) -> Result<Self, NodeError> {
        if blob.is_empty() {
            return Err(NodeError::Wire("blob must be non-empty".to_owned()));
        }

        let store = MemStore::new();
        let tag = store
            .add_slice(&blob)
            .await
            .map_err(|e| NodeError::Transport(format!("MemStore::add_slice failed: {e}")))?;

        let content = BaoContent::from_bytes(blob)?;
        if content.root_bytes() != *tag.hash.as_bytes() {
            return Err(NodeError::Wire(
                "bao-tree root hash diverged from iroh_blobs::Hash".to_owned(),
            ));
        }

        Ok(Self {
            iroh_hash: tag.hash,
            backing: BlobBacking::Memory(content),
        })
    }

    #[must_use]
    pub const fn iroh_hash(&self) -> IrohHash {
        self.iroh_hash
    }

    #[must_use]
    pub fn content_id(&self) -> ContentId {
        ContentId::new(
            IntegrityProfileId::Blake3Bao4,
            ObjectKind::RawBlob,
            *self.iroh_hash.as_bytes(),
        )
    }

    #[must_use]
    pub fn total_bytes(&self) -> u64 {
        match &self.backing {
            BlobBacking::Memory(c) => c.total_bytes(),
            BlobBacking::File { total_bytes, .. } => *total_bytes,
        }
    }

    #[must_use]
    pub fn total_slices(&self) -> u64 {
        slice_count_for_bytes(self.total_bytes())
    }

    /// Computes exact byte length covered by `[start_slice, start_slice + slice_count)`.
    pub fn exact_bytes_for_slice_range(
        &self,
        start_slice: u64,
        slice_count: u64,
    ) -> Result<u64, NodeError> {
        let start_byte = start_slice
            .checked_mul(SLICE_QUANTUM_BYTES as u64)
            .ok_or_else(|| NodeError::Wire("slice byte offset overflow".to_owned()))?;
        let end_byte = start_slice
            .checked_add(slice_count)
            .and_then(|s| s.checked_mul(SLICE_QUANTUM_BYTES as u64))
            .ok_or_else(|| NodeError::Wire("slice byte end overflow".to_owned()))?
            .min(self.total_bytes());
        Ok(end_byte.saturating_sub(start_byte))
    }

    /// Encodes a validated `bao-tree` range stream for `[start_slice, start_slice + slice_count)`.
    ///
    /// For disk-backed files, reads strictly the requested slice window directly from `File`
    /// without buffering the rest of the file in memory.
    pub fn encode_slice_range(
        &self,
        start_slice: u64,
        slice_count: u64,
    ) -> Result<Vec<u8>, NodeError> {
        match &self.backing {
            BlobBacking::Memory(content) => {
                Ok(content.encode_slice_range(start_slice, slice_count)?)
            }
            BlobBacking::File { path, outboard, .. } => {
                let ranges = slice_range_to_chunk_ranges(start_slice, slice_count)?;
                let file = File::open(path)?;
                let mut encoded = Vec::new();
                encode_ranges_validated(file, outboard, &ranges, &mut encoded)
                    .map_err(|e| NodeError::Wire(format!("bao file range encode failed: {e}")))?;
                Ok(encoded)
            }
        }
    }
}
