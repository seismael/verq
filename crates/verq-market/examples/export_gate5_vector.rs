//! Generates canonical Gate 5 Golden Test Vectors (with signed `QuoteBody.total_bytes` key `10`
//! and host-validated countersignatures):
//! - `vectors/gate5_bundle.cbor` (v0.1 standard USDC per-slice pricing)
//! - `vectors/gate5_tag2_bundle.cbor` (v0.1 CBOR Tag 2 `u128 > u64::MAX` bignum parity)
//! - `vectors/gate5_v02_subcent_bundle.cbor` (v0.2 `$0.02/GiB` = 20,000 units / 65,536 slices)

use std::error::Error;
use std::fs;
use std::path::Path;

use verq_core::{SLICE_QUANTUM_BYTES, compute_scaled_cumulative_units};
use verq_market::{
    BaoContent, BuyerSession, CreditWindowParams, Ed25519Identity, HostSession,
    HostVoucherVerifier, QuoteBody, RailOffer, SessionVoucherAdapter, SignedVoucherHostVerifier,
    SlaCommitment, ValidityWindow, VerificationBundle,
    types::{MARKET_SCHEMA_VERSION_V1, MARKET_SCHEMA_VERSION_V2},
    verify_receipt_offline,
};

#[allow(clippy::too_many_arguments)]
fn emit_vector(
    out_path: &Path,
    blob_len: usize,
    ask_rate: u128,
    rate_unit_slices: u64,
    host_seed: [u8; 32],
    buyer_seed: [u8; 32],
    voucher_seed: [u8; 32],
    quote_id: [u8; 16],
    session_id: [u8; 16],
) -> Result<(), Box<dyn Error>> {
    const RAIL: &str = "x402:eip155:8453:USDC";
    let pay_to = vec![0xCA, 0xFE, 0xBA, 0xBE];

    let host_id = Ed25519Identity::from_seed(host_seed);
    let buyer_id = Ed25519Identity::from_seed(buyer_seed);

    let mut blob = vec![0u8; blob_len];
    for (i, b) in blob.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(19).wrapping_add(7)) & 0xFF) as u8;
    }

    let content = BaoContent::from_bytes(blob)?;
    let total_slices = content.total_slices();
    let version = if rate_unit_slices > 1 {
        MARKET_SCHEMA_VERSION_V2
    } else {
        MARKET_SCHEMA_VERSION_V1
    };

    let quote = host_id.sign_quote(QuoteBody {
        version,
        quote_id,
        content_id: content.content_id(),
        slice_size: SLICE_QUANTUM_BYTES as u32,
        offers: vec![RailOffer::scaled(
            RAIL,
            ask_rate,
            pay_to.clone(),
            rate_unit_slices,
        )?],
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
        total_bytes: content.total_bytes(),
    })?;

    let exporter = [0x9A; 32];
    let mut host = HostSession::new(quote.clone(), content, RAIL, exporter)?;
    let mut buyer = BuyerSession::new(
        quote.clone(),
        RAIL,
        session_id,
        [0xE2; 16],
        buyer_id.key_id(),
        exporter,
    )?;
    let deposit_cap = compute_scaled_cumulative_units(total_slices, ask_rate, rate_unit_slices);
    let mut adapter = SessionVoucherAdapter::new(RAIL, pay_to, deposit_cap, voucher_seed);
    let mut verifier = SignedVoucherHostVerifier::new();

    while let Some(req) = buyer.next_range_request() {
        let batch = host.accept_range_request(&req, &buyer_id.public_key_bytes())?;
        let ack = buyer.ingest_batch(&batch, &mut adapter)?;
        host.accept_slice_ack(&ack, &mut verifier)?;
    }

    let settled = host.settle_session(&mut verifier)?;
    let mut receipt = buyer.build_signed_receipt(&buyer_id, settled)?;
    host.validate_and_countersign_receipt(&host_id, &mut receipt)?;

    assert_eq!(verifier.settlement_tx_count(), 1);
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
        "Wrote {} (v{}, total_bytes={}, {} verified bytes, {} slices, rate={}/{}, amount={}, {} net tx)",
        out_path.display(),
        version,
        quote.body.total_bytes,
        receipt.body.verified_bytes,
        receipt.body.verified_slices,
        ask_rate,
        rate_unit_slices,
        receipt.body.settlement_ref.amount,
        verifier.settlement_tx_count()
    );
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let out_dir = Path::new("vectors");
    fs::create_dir_all(out_dir)?;

    // 1. v0.1 Standard USDC vector: 32 full slices + 1-byte trailing slice = 524,289 bytes.
    emit_vector(
        &out_dir.join("gate5_bundle.cbor"),
        32 * SLICE_QUANTUM_BYTES + 1,
        50,
        1,
        [0x21; 32],
        [0x22; 32],
        [0x31; 32],
        [0xA5; 16],
        [0xE1; 16],
    )?;

    // 2. v0.1 CBOR Tag 2 (u128 > u64::MAX) bignum vector: 2 full slices + 1-byte tail = 32,769 bytes.
    emit_vector(
        &out_dir.join("gate5_tag2_bundle.cbor"),
        2 * SLICE_QUANTUM_BYTES + 1,
        u128::from(u64::MAX) + 42,
        1,
        [0x23; 32],
        [0x24; 32],
        [0x32; 32],
        [0xA6; 16],
        [0xE3; 16],
    )?;

    // 3. v0.2 Sub-cent/GB USDC vector: $0.02/GiB (20,000 units / 65,536 slices) on 10 MiB + 1 B (641 slices -> 196 units).
    emit_vector(
        &out_dir.join("gate5_v02_subcent_bundle.cbor"),
        10 * 1024 * 1024 + 1,
        20_000,
        65_536,
        [0x25; 32],
        [0x26; 32],
        [0x33; 32],
        [0xA7; 16],
        [0xE4; 16],
    )?;

    Ok(())
}
