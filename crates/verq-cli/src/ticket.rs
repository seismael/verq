//! Portable JSON host connection ticket exchanged between `verq host` and `verq fetch`
//! (backwards-compatible with v0.1 tickets omitting `rate_unit_slices`).

use std::error::Error;
use std::fs;
use std::path::Path;

use iroh::EndpointAddr;
use serde::{Deserialize, Serialize};

const fn default_rate_unit_slices() -> u64 {
    1
}

/// Self-contained connection and pricing descriptor emitted by `verq host`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostTicket {
    pub version: u32,
    pub endpoint_addr: EndpointAddr,
    pub host_pubkey_hex: String,
    pub content_id_hex: String,
    pub iroh_hash: String,
    pub file_name: String,
    pub total_bytes: u64,
    pub total_slices: u64,
    pub rail: String,
    pub ask_rate_per_slice: String,
    #[serde(default = "default_rate_unit_slices")]
    pub rate_unit_slices: u64,
    pub pay_to_hex: String,
}

impl HostTicket {
    /// Parses a `HostTicket` from either a file path on disk or an inline JSON string.
    pub fn load_from_arg(arg: &str) -> Result<Self, Box<dyn Error>> {
        let trimmed = arg.trim();
        let raw_json = if trimmed.starts_with('{') {
            trimmed.to_owned()
        } else {
            let path = Path::new(trimmed);
            fs::read_to_string(path)
                .map_err(|e| format!("failed to read ticket file {}: {e}", path.display()))?
        };
        let ticket: Self =
            serde_json::from_str(&raw_json).map_err(|e| format!("invalid HostTicket JSON: {e}"))?;
        if ticket.version != 1 {
            return Err(format!("unsupported ticket version {}", ticket.version).into());
        }
        if ticket.rate_unit_slices == 0 {
            return Err("ticket rate_unit_slices must be >= 1".into());
        }
        Ok(ticket)
    }

    pub fn host_pubkey_bytes(&self) -> Result<[u8; 32], Box<dyn Error>> {
        let raw = hex::decode(self.host_pubkey_hex.trim())?;
        raw.try_into()
            .map_err(|_| "host_pubkey_hex must be 32 bytes".into())
    }

    pub fn ask_rate_u128(&self) -> Result<u128, Box<dyn Error>> {
        Ok(self.ask_rate_per_slice.parse::<u128>()?)
    }

    pub fn pay_to_bytes(&self) -> Result<Vec<u8>, Box<dyn Error>> {
        if self.pay_to_hex.is_empty() {
            Ok(Vec::new())
        } else {
            Ok(hex::decode(self.pay_to_hex.trim())?)
        }
    }
}
