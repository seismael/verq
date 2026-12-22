//! Ed25519 seed key management and cryptographic random byte generation for `verq`.

use std::error::Error;
use std::fs;
use std::path::Path;

use verq_market::Ed25519Identity;

/// Fills a fixed-size array with OS cryptographic randomness.
pub fn random_bytes<const N: usize>() -> Result<[u8; N], Box<dyn Error>> {
    let mut buf = [0u8; N];
    getrandom::getrandom(&mut buf).map_err(|e| format!("OS RNG failure: {e}"))?;
    Ok(buf)
}

/// Loads a 32-byte hex-encoded Ed25519 seed from `path`, creating and persisting a fresh seed
/// if the file does not exist. If `path` is `None`, generates an ephemeral identity.
pub fn load_or_create_identity(path: Option<&Path>) -> Result<Ed25519Identity, Box<dyn Error>> {
    let Some(key_path) = path else {
        return Ok(Ed25519Identity::from_seed(random_bytes::<32>()?));
    };

    if key_path.exists() {
        let content = fs::read_to_string(key_path)?;
        let decoded = hex::decode(content.trim())
            .map_err(|e| format!("invalid hex seed in {}: {e}", key_path.display()))?;
        let seed: [u8; 32] = decoded.try_into().map_err(|_| {
            format!(
                "key file {} must contain exactly 64 hex chars (32 bytes)",
                key_path.display()
            )
        })?;
        Ok(Ed25519Identity::from_seed(seed))
    } else {
        if let Some(parent) = key_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let seed = random_bytes::<32>()?;
        fs::write(key_path, format!("{}\n", hex::encode(seed)))?;
        Ok(Ed25519Identity::from_seed(seed))
    }
}
