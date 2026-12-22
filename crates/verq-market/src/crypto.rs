//! Cryptographic signing, `SliceAck` all-counter MACs, and offline `Quote` + `Receipt` verification
//! (supporting both v0.1 per-slice and v0.2 scaled `rate_unit_slices` offers).

use core::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use verq_core::{
    ContentId, Digest32, KeyId, SLICE_QUANTUM_BYTES, SessionId, compute_scaled_cumulative_units,
};

use crate::MarketError;
use crate::types::{Quote, QuoteBody, Receipt, ReceiptBody};

/// Algorithm ID for Ed25519 in `verq-market/0.1` & `0.2` (`iroh` alignment).
pub const ED25519_ALG_ID: u16 = 0x0101;

/// Domain Separation Tags shared verbatim with `conformance/python/verify_receipt.py`.
pub const DST_KEY_ID: &[u8] = b"verq-market-v1-key-id";
pub const DST_QUOTE_SIG: &[u8] = b"verq-market-v1-quote-sig";
pub const DST_RECEIPT_SIG: &[u8] = b"verq-market-v1-receipt-sig";
pub const DST_SLICE_ACK_MAC: &[u8] = b"verq-market-v1-slice-ack-mac";

/// Derives canonical 32-byte `KeyID = BLAKE3(DST_KEY_ID || u16_be(sig_alg_id) || raw_pub_key)`.
#[must_use]
pub fn derive_key_id(sig_alg_id: u16, raw_pub_key: &[u8]) -> KeyId {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DST_KEY_ID);
    hasher.update(&sig_alg_id.to_be_bytes());
    hasher.update(raw_pub_key);
    *hasher.finalize().as_bytes()
}

/// Computes the symmetric `SliceAck` MAC covering **all** cumulative counters:
/// `session_id || content_id || cumulative_verified_slices || cumulative_verified_bytes || cumulative_billable_units`.
#[must_use]
pub fn compute_slice_ack_mac(
    tls_exporter_secret: &[u8; 32],
    session_id: &SessionId,
    content_id: &ContentId,
    cumulative_verified_slices: u64,
    cumulative_verified_bytes: u64,
    cumulative_billable_units: u128,
) -> Digest32 {
    let mut hasher = blake3::Hasher::new_keyed(tls_exporter_secret);
    hasher.update(DST_SLICE_ACK_MAC);
    hasher.update(session_id);
    hasher.update(&content_id.to_bytes());
    hasher.update(&cumulative_verified_slices.to_be_bytes());
    hasher.update(&cumulative_verified_bytes.to_be_bytes());
    hasher.update(&cumulative_billable_units.to_be_bytes());
    *hasher.finalize().as_bytes()
}

/// Ed25519 host or buyer identity keypair (redacted `Debug` implementation).
#[derive(Clone)]
pub struct Ed25519Identity {
    signing_key: SigningKey,
}

impl fmt::Debug for Ed25519Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519Identity")
            .field("key_id", &self.key_id())
            .field("public_key", &self.public_key_bytes())
            .finish_non_exhaustive()
    }
}

impl Ed25519Identity {
    #[must_use]
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(&seed),
        }
    }

    #[must_use]
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    #[must_use]
    pub fn key_id(&self) -> KeyId {
        derive_key_id(ED25519_ALG_ID, &self.public_key_bytes())
    }

    /// Signs canonical CBOR of `QuoteBody` prefixed with `DST_QUOTE_SIG`.
    pub fn sign_quote(&self, body: QuoteBody) -> Result<Quote, MarketError> {
        let preimage = build_signed_preimage(DST_QUOTE_SIG, &body.encode_canonical()?);
        let sig = self.signing_key.sign(&preimage);
        Ok(Quote {
            body,
            host_sig: sig.to_bytes().to_vec(),
        })
    }

    /// Signs canonical CBOR of `ReceiptBody` prefixed with `DST_RECEIPT_SIG` (mandatory buyer signature).
    pub fn sign_receipt_as_buyer(&self, body: ReceiptBody) -> Result<Receipt, MarketError> {
        let preimage = build_signed_preimage(DST_RECEIPT_SIG, &body.encode_canonical()?);
        let sig = self.signing_key.sign(&preimage);
        Ok(Receipt {
            body,
            buyer_ack_sig: sig.to_bytes().to_vec(),
            host_sig: None,
        })
    }

    /// Optionally countersigns an existing `Receipt` over its canonical `ReceiptBody`.
    pub fn countersign_receipt_as_host(&self, receipt: &mut Receipt) -> Result<(), MarketError> {
        let preimage = build_signed_preimage(DST_RECEIPT_SIG, &receipt.body.encode_canonical()?);
        let sig = self.signing_key.sign(&preimage);
        receipt.host_sig = Some(sig.to_bytes().to_vec());
        Ok(())
    }
}

/// Offline verification of a host-signed `Quote` (schema invariants, validity bounds, key ID, signature).
pub fn verify_quote_offline(quote: &Quote, host_pubkey: &[u8; 32]) -> Result<(), MarketError> {
    quote.body.validate()?;
    if quote.body.validity.not_after_ms < quote.body.validity.not_before_ms {
        return Err(MarketError::InvalidField(
            "Quote validity window is inverted (not_after_ms < not_before_ms)",
        ));
    }
    let expected_key_id = derive_key_id(ED25519_ALG_ID, host_pubkey);
    if quote.body.host_key_id != expected_key_id {
        return Err(MarketError::CryptoFailed(
            "Quote.host_key_id does not match host_pubkey",
        ));
    }
    let preimage = build_signed_preimage(DST_QUOTE_SIG, &quote.body.encode_canonical()?);
    verify_ed25519_strict(host_pubkey, &preimage, &quote.host_sig)
}

/// Offline verification of a `Receipt` AND its referenced `Quote`.
pub fn verify_receipt_offline(
    quote: &Quote,
    receipt: &Receipt,
    host_pubkey: &[u8; 32],
    buyer_pubkey: &[u8; 32],
) -> Result<(), MarketError> {
    verify_quote_offline(quote, host_pubkey)?;

    if receipt.body.quote_id != quote.body.quote_id {
        return Err(MarketError::CryptoFailed(
            "Receipt.quote_id does not match Quote.quote_id",
        ));
    }
    if receipt.body.content_id != quote.body.content_id {
        return Err(MarketError::CryptoFailed(
            "Receipt.content_id does not match Quote.content_id",
        ));
    }

    let offer = quote
        .body
        .find_offer(&receipt.body.settlement_ref.rail)
        .ok_or(MarketError::CryptoFailed(
            "Receipt settlement rail not advertised in Quote.offers",
        ))?;

    let expected_amount = compute_scaled_cumulative_units(
        receipt.body.verified_slices,
        offer.ask_rate_per_slice,
        offer.rate_unit_slices,
    );
    if receipt.body.settlement_ref.amount != expected_amount {
        return Err(MarketError::CryptoFailed(
            "Receipt settlement amount does not match ceil(verified_slices * ask_rate / rate_unit_slices)",
        ));
    }

    validate_verified_counts(
        receipt.body.verified_slices,
        receipt.body.verified_bytes,
        receipt.body.verified_range.start,
        receipt.body.verified_range.end,
    )?;

    let body_cbor = receipt.body.encode_canonical()?;
    let preimage = build_signed_preimage(DST_RECEIPT_SIG, &body_cbor);
    verify_ed25519_strict(buyer_pubkey, &preimage, &receipt.buyer_ack_sig)?;

    if let Some(host_sig) = &receipt.host_sig {
        verify_ed25519_strict(host_pubkey, &preimage, host_sig)?;
    }

    Ok(())
}

fn validate_verified_counts(
    slices: u64,
    bytes: u64,
    range_start: u64,
    range_end: u64,
) -> Result<(), MarketError> {
    if range_end < range_start || (range_end - range_start) != bytes {
        return Err(MarketError::InvalidField(
            "verified_range length does not equal verified_bytes",
        ));
    }
    let quantum = SLICE_QUANTUM_BYTES as u64;
    if slices == 0 {
        if bytes != 0 {
            return Err(MarketError::InvalidField("zero slices with non-zero bytes"));
        }
        return Ok(());
    }
    let max_bytes = slices.saturating_mul(quantum);
    let min_bytes = (slices - 1).saturating_mul(quantum).saturating_add(1);
    if bytes < min_bytes || bytes > max_bytes {
        return Err(MarketError::InvalidField(
            "verified_bytes out of physical 16 KiB slice bounds",
        ));
    }
    Ok(())
}

fn build_signed_preimage(dst: &[u8], canonical_cbor: &[u8]) -> Vec<u8> {
    let mut preimage = Vec::with_capacity(dst.len() + canonical_cbor.len());
    preimage.extend_from_slice(dst);
    preimage.extend_from_slice(canonical_cbor);
    preimage
}

fn verify_ed25519_strict(
    pubkey: &[u8; 32],
    message: &[u8],
    sig_bytes: &[u8],
) -> Result<(), MarketError> {
    let vk = VerifyingKey::from_bytes(pubkey)
        .map_err(|_| MarketError::CryptoFailed("invalid Ed25519 public key"))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| MarketError::CryptoFailed("Ed25519 signature must be 64 bytes"))?;
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify_strict(message, &sig)
        .map_err(|_| MarketError::CryptoFailed("Ed25519 signature verification failed"))
}
