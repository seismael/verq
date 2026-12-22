//! Thin `iroh-blobs` `MemStore` bridge wrapping `verq_market::bao::BaoContent` and asserting
//! bit-for-bit root parity with `iroh_blobs::Hash`.

use iroh_blobs::Hash as IrohHash;
use iroh_blobs::store::mem::MemStore;
use verq_core::ContentId;
use verq_market::bao::BaoContent;

use crate::NodeError;

/// Blob ingested into `iroh_blobs::store::mem::MemStore` paired with its verified `BaoContent`.
#[derive(Debug, Clone)]
pub struct BaoBlob {
    iroh_hash: IrohHash,
    content: BaoContent,
}

impl BaoBlob {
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
            content,
        })
    }

    #[must_use]
    pub const fn iroh_hash(&self) -> IrohHash {
        self.iroh_hash
    }

    #[must_use]
    pub fn content_id(&self) -> ContentId {
        self.content.content_id()
    }

    #[must_use]
    pub fn total_bytes(&self) -> u64 {
        self.content.total_bytes()
    }

    #[must_use]
    pub fn total_slices(&self) -> u64 {
        self.content.total_slices()
    }

    pub fn exact_bytes_for_slice_range(
        &self,
        start_slice: u64,
        slice_count: u64,
    ) -> Result<u64, NodeError> {
        Ok(self
            .content
            .exact_bytes_for_slice_range(start_slice, slice_count)?)
    }

    pub fn encode_slice_range(
        &self,
        start_slice: u64,
        slice_count: u64,
    ) -> Result<Vec<u8>, NodeError> {
        Ok(self.content.encode_slice_range(start_slice, slice_count)?)
    }
}
