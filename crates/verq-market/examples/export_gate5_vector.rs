//! Generates canonical Gate 5 Golden Test Vectors (`vectors/gate5_bundle.cbor` and
//! `vectors/gate5_tag2_bundle.cbor`) using native 16 KiB BLAKE3 `bao-tree` (`iroh_blobs::Hash`)
//! for independent verification by `conformance/python/verify_receipt.py`.

use std::error::Error;
use std::fs;
use std::path::Path;

use verq_core::SLICE_QUANTUM_BYTES;
use verq_market::{
    BaoContent, BuyerSession, CreditWindowParams, Ed25519Identity, HostSession, QuoteBody,
    RailOffer, SessionVoucherAdapter, SettlementAdapter, SlaCommitment, ValidityWindow,
    VerificationBundle, types::MARKET_SCHEMA_VERSION, verify_receipt_offline,
};

fn emit_vector(
    out_path: &Path,
    blob_len: usize,
    rate_per_slice: u128,
    host_seed: [u8; 32],
    buyer_seed: [u8; 32],
    quote_id: [u8; 16],
    session_id: [u8; 16],
) -> Result<(), Box<dyn Error>> {
    const RAIL: &str = "x402:eip155:8453:USDC";

    let host_id = Ed25519Identity::from_seed(host_seed);
    let buyer_id = Ed25519Identity::from_seed(buyer_seed);

    let mut blob = vec![0u8; blob_len];
    for (i, b) in blob.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(19).wrapping_add(7)) & 0xFF) as u8;
    }

    let content = BaoContent::from_bytes(blob)?;
    let total_slices = content.total_slices();

    let quote = host_id.sign_quote(QuoteBody {
        version: MARKET_SCHEMA_VERSION,
        quote_id,
        content_id: content.content_id(),
        slice_size: SLICE_QUANTUM_BYTES as u32,
        offers: vec![RailOffer {
            rail: RAIL.to_owned(),
            ask_rate_per_slice: rate_per_slice,
            pay_to: vec![0xCA, 0xFE, 0xBA, 0xBE],
        }],
        credit_window: CreditWindowParams {
            initial_bytes: 262_144,
            max_bytes: 4_194_304,
        },
        sla: SlaCommitment {
            min_throughput_bps: 100_000_000,
            max_latency_ms: 40,
        },
        validity: ValidityWindow {
            not_before_ms: 1_766_000_000_000,
            not_after_ms: 1_766_999_999_999,
        },
        host_key_id: host_id.key_id(),
    })?;

    let exporter = [0x9A; 32];
    let mut host = HostSession::new(quote.clone(), content.clone(), RAIL, exporter)?;
    let mut buyer = BuyerSession::new(
        quote.clone(),
        content.total_bytes(),
        RAIL,
        session_id,
        [0xE2; 16],
        buyer_id.key_id(),
        exporter,
    )?;
    let mut adapter = SessionVoucherAdapter::new(RAIL, (total_slices as u128) * rate_per_slice);

    while let Some(req) = buyer.next_range_request(total_slices) {
        let batch = host.accept_range_request(&req)?;
        let ack = buyer.ingest_batch(&batch, &mut adapter)?;
        host.accept_slice_ack(&ack)?;
    }

    let mut receipt = buyer.finalize_receipt(&buyer_id, &mut adapter)?;
    host_id.countersign_receipt_as_host(&mut receipt)?;

    assert_eq!(adapter.settlement_tx_count(), 1);
    verify_receipt_offline(
        &quote,
        &receipt,
        &host_id.public_key_bytes(),
        &buyer_id.public_key_bytes(),
    )?;

    let bundle = VerificationBundle {
        quote_cbor: quote.encode_canonical()?,
        receipt_cbor: receipt.encode_canonical()?,
        receipt_body_cbor: receipt.body.encode_canonical()?,
        host_pubkey: host_id.public_key_bytes(),
        buyer_pubkey: buyer_id.public_key_bytes(),
    };

    fs::write(out_path, bundle.encode_canonical()?)?;
    println!(
        "Wrote {} ({} verified bytes, {} slices, amount={}, {} net tx)",
        out_path.display(),
        receipt.body.verified_bytes,
        receipt.body.verified_slices,
        receipt.body.settlement_ref.amount,
        adapter.settlement_tx_count()
    );
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let out_dir = Path::new("vectors");
    fs::create_dir_all(out_dir)?;

    // Standard USDC vector: 32 full slices + 1-byte trailing slice = 524,289 bytes.
    emit_vector(
        &out_dir.join("gate5_bundle.cbor"),
        32 * SLICE_QUANTUM_BYTES + 1,
        50,
        [0x21; 32],
        [0x22; 32],
        [0xA5; 16],
        [0xE1; 16],
    )?;

    // CBOR Tag 2 (u128 > u64::MAX) bignum vector: 2 full slices + 1-byte tail = 32,769 bytes.
    emit_vector(
        &out_dir.join("gate5_tag2_bundle.cbor"),
        2 * SLICE_QUANTUM_BYTES + 1,
        u128::from(u64::MAX) + 42,
        [0x23; 32],
        [0x24; 32],
        [0xA6; 16],
        [0xE3; 16],
    )?;

    Ok(())
}
