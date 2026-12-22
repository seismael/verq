//! Adversarial host-security regression tests (Issues 1, 3, 4, 5), v0.2 scaled sub-cent/GB
//! pricing resume parity, and strict canonical CBOR rejection rules.

mod common;

use ciborium::value::Value;
use common::{
    PAY_TO_DEMO, RAIL_X402_BASE, build_signed_quote, build_signed_scaled_quote,
    make_deterministic_blob,
};
use verq_core::SLICE_QUANTUM_BYTES;
use verq_market::cbor::{cbor_u64, cbor_u128, encode_canonical_value};
use verq_market::{
    BaoContent, BuyerSession, ByteRange, Ed25519Identity, HostSession, HostVoucherVerifier,
    MarketError, Quote, RailOffer, RangeRequest, ReceiptBody, SessionVoucherAdapter,
    SettlementAdapter, SettlementRef, SignedVoucherHostVerifier, SliceAck, compute_slice_ack_mac,
    types::{MARKET_SCHEMA_VERSION_V1, MARKET_SCHEMA_VERSION_V2},
    verify_receipt_offline,
};

/// Adversarial Gate 3C:
/// - Spoofed `buyer_key_id` not matching authenticated TLS peer key is rejected.
/// - Blind countersignature oracle on zero-byte/unsettled session is rejected.
/// - Unpaid, underpaid, and forged `SliceAck` vouchers fail closed with zero credit release.
/// - Mid-session `buyer_nonce` mutation is rejected.
/// - Inflated `Receipt` after a real partial session is rejected; honest receipt passes.
#[test]
fn gate3c_adversarial_identity_nonce_voucher_and_blind_countersign_refusals() {
    let host_id = Ed25519Identity::from_seed([25u8; 32]);
    let buyer_id = Ed25519Identity::from_seed([26u8; 32]);
    let attacker_id = Ed25519Identity::from_seed([27u8; 32]);
    let blob = make_deterministic_blob(4 * SLICE_QUANTUM_BYTES);
    let content = BaoContent::from_bytes(blob).expect("build bao content");
    let quote = build_signed_quote(&host_id, &content, 100, 262_144, 4_194_304);
    let exporter = [0x39; 32];
    let session_id = [0xC1; 16];
    let buyer_nonce = [0xC2; 16];

    let mut host =
        HostSession::new(quote.clone(), content.clone(), RAIL_X402_BASE, exporter).expect("host");
    let mut verifier = SignedVoucherHostVerifier::new();

    // 1. Issue 5: Spoofed buyer_key_id not matching authenticated TLS peer identity MUST fail.
    let spoofed_req = RangeRequest {
        session_id,
        quote_id: quote.body.quote_id,
        content_id: quote.body.content_id,
        start_slice: 0,
        slice_count: 2,
        buyer_nonce,
        selected_rail: RAIL_X402_BASE.to_owned(),
        buyer_key_id: buyer_id.key_id(),
    };
    assert!(matches!(
        host.accept_range_request(&spoofed_req, &attacker_id.public_key_bytes()),
        Err(MarketError::CryptoFailed(_))
    ));

    // 2. Issue 1 (zero-byte session): Host MUST refuse blind countersigning.
    let mut forged_receipt = attacker_id
        .sign_receipt_as_buyer(ReceiptBody {
            session_id,
            quote_id: quote.body.quote_id,
            content_id: quote.body.content_id,
            buyer_nonce,
            verified_slices: 4,
            verified_bytes: content.total_bytes(),
            verified_range: ByteRange {
                start: 0,
                end: content.total_bytes(),
            },
            session_binding_mac: [0xEE; 32],
            settlement_ref: SettlementRef {
                rail: RAIL_X402_BASE.to_owned(),
                reference: vec![0x01; 32],
                amount: 400,
            },
        })
        .expect("sign forged");
    assert!(matches!(
        host.validate_and_countersign_receipt(&host_id, &mut forged_receipt),
        Err(MarketError::ReceiptValidationFailed(_))
    ));
    assert!(forged_receipt.host_sig.is_none());

    // 3. Legit partial request (2 slices = 32 KiB, 200 units owed).
    let mut buyer = BuyerSession::new(
        quote.clone(),
        RAIL_X402_BASE,
        session_id,
        buyer_nonce,
        buyer_id.key_id(),
        exporter,
    )
    .expect("buyer");
    let mut adapter =
        SessionVoucherAdapter::new(RAIL_X402_BASE, PAY_TO_DEMO.to_vec(), 10_000, [0x24; 32]);

    let req_part1 = RangeRequest {
        slice_count: 2,
        ..buyer.next_range_request().expect("req1")
    };
    let batch1 = host
        .accept_range_request(&req_part1, &buyer_id.public_key_bytes())
        .expect("serve part1");
    let ack1 = buyer
        .ingest_batch(&batch1, &mut adapter)
        .expect("verify part1");
    assert_eq!(host.credit_window().unpaid_bytes_in_flight(), 32_768);

    // 4. Issue 3: Unpaid, underpaid, and forged vouchers MUST fail closed with zero credit release.
    let unpaid_ack = SliceAck {
        payment_voucher: None,
        ..ack1.clone()
    };
    assert!(matches!(
        host.accept_slice_ack(&unpaid_ack, &mut verifier),
        Err(MarketError::PaymentVoucherInvalid(_))
    ));
    assert_eq!(host.credit_window().unpaid_bytes_in_flight(), 32_768);
    assert_eq!(host.accounting().cumulative_verified_slices(), 0);

    let mut underpay_adapter =
        SessionVoucherAdapter::new(RAIL_X402_BASE, PAY_TO_DEMO.to_vec(), 10_000, [0x24; 32]);
    let underpaid_voucher = underpay_adapter
        .authorize_voucher(session_id, 199)
        .expect("sign 199");
    let underpaid_ack = SliceAck {
        payment_voucher: underpaid_voucher,
        ..ack1.clone()
    };
    assert!(matches!(
        host.accept_slice_ack(&underpaid_ack, &mut verifier),
        Err(MarketError::PaymentVoucherInvalid(_))
    ));
    assert_eq!(host.credit_window().unpaid_bytes_in_flight(), 32_768);

    let mut forged_voucher = ack1.payment_voucher.clone().expect("voucher present");
    *forged_voucher.last_mut().expect("non-empty") ^= 0x01;
    let forged_voucher_ack = SliceAck {
        payment_voucher: Some(forged_voucher),
        ..ack1.clone()
    };
    assert!(matches!(
        host.accept_slice_ack(&forged_voucher_ack, &mut verifier),
        Err(MarketError::PaymentVoucherInvalid(_))
    ));
    assert_eq!(host.credit_window().unpaid_bytes_in_flight(), 32_768);

    // Valid voucher + valid MAC advances accounting and releases exact 32 KiB credit.
    host.accept_slice_ack(&ack1, &mut verifier)
        .expect("host accepts valid paid ack1");
    assert_eq!(host.credit_window().unpaid_bytes_in_flight(), 0);
    assert_eq!(host.accounting().cumulative_verified_slices(), 2);

    // 5. Issue 4: Mid-session buyer_nonce mutation MUST fail; wrong nonce in MAC MUST fail.
    let mut mutated_nonce_req = buyer.next_range_request().expect("req2");
    mutated_nonce_req.buyer_nonce = [0x99; 16];
    assert!(matches!(
        host.accept_range_request(&mutated_nonce_req, &buyer_id.public_key_bytes()),
        Err(MarketError::InvalidField(_))
    ));

    let wrong_nonce_mac = compute_slice_ack_mac(
        &exporter,
        &session_id,
        &quote.body.content_id,
        &[0x99; 16],
        2,
        32_768,
        200,
    );
    let wrong_nonce_ack = SliceAck {
        session_binding_mac: wrong_nonce_mac,
        ..ack1.clone()
    };
    assert!(matches!(
        host.accept_slice_ack(&wrong_nonce_ack, &mut verifier),
        Err(MarketError::CryptoFailed(_))
    ));

    // 6. Issue 1 (inflated receipt after real partial session): MUST fail; honest receipt succeeds.
    let settled = host
        .settle_session(&mut verifier)
        .expect("host settle 2 slices");
    assert_eq!(settled.amount, 200);

    let mut inflated = buyer_id
        .sign_receipt_as_buyer(ReceiptBody {
            session_id,
            quote_id: quote.body.quote_id,
            content_id: quote.body.content_id,
            buyer_nonce,
            verified_slices: 4,
            verified_bytes: content.total_bytes(),
            verified_range: ByteRange {
                start: 0,
                end: content.total_bytes(),
            },
            session_binding_mac: ack1.session_binding_mac,
            settlement_ref: SettlementRef {
                amount: 400,
                ..settled.clone()
            },
        })
        .expect("sign inflated");
    assert!(matches!(
        host.validate_and_countersign_receipt(&host_id, &mut inflated),
        Err(MarketError::ReceiptValidationFailed(_))
    ));
    assert!(inflated.host_sig.is_none());

    let mut honest = buyer
        .build_signed_receipt(&buyer_id, settled)
        .expect("honest receipt");
    host.validate_and_countersign_receipt(&host_id, &mut honest)
        .expect("host countersigns honest partial receipt");
    assert!(honest.host_sig.is_some());
}

/// Gate 5C (v0.2): Sub-cent/GB USDC pricing (`$0.02/GiB` = 20,000 units / 65,536 slices) on
/// `10 MiB + 1 B` (`641` slices -> exact `196` atomic units) proves zero rounding drift across
/// a hard mid-transfer reconnect at slice `320`.
#[test]
fn gate5_v02_subcent_pricing_and_mid_transfer_resume_parity() {
    const TOTAL_BYTES: usize = 10 * 1024 * 1024 + 1;
    const ASK_RATE: u128 = 20_000;
    const DENOM: u64 = 65_536;

    let host_id = Ed25519Identity::from_seed([17u8; 32]);
    let buyer_id = Ed25519Identity::from_seed([18u8; 32]);
    let blob = make_deterministic_blob(TOTAL_BYTES);
    let content = BaoContent::from_bytes(blob.clone()).expect("build 10 MiB + 1 B bao");
    assert_eq!(content.total_slices(), 641);

    let quote = build_signed_scaled_quote(&host_id, &content, ASK_RATE, DENOM, 262_144, 4_194_304);
    assert_eq!(quote.body.version, MARKET_SCHEMA_VERSION_V2);

    let mut host =
        HostSession::new(quote.clone(), content, RAIL_X402_BASE, [0x91; 32]).expect("host");
    let mut buyer = BuyerSession::new(
        quote.clone(),
        RAIL_X402_BASE,
        [0xF1; 16],
        [0xF2; 16],
        buyer_id.key_id(),
        [0x91; 32],
    )
    .expect("buyer");
    let mut adapter =
        SessionVoucherAdapter::new(RAIL_X402_BASE, PAY_TO_DEMO.to_vec(), 196, [0x29; 32]);
    let mut verifier = SignedVoucherHostVerifier::new();

    while buyer.resume_start_slice() < 320 {
        let mut req = buyer.next_range_request().expect("req pre-drop");
        if req.start_slice + req.slice_count > 320 {
            req.slice_count = 320 - req.start_slice;
        }
        let batch = host
            .accept_range_request(&req, &buyer_id.public_key_bytes())
            .expect("serve pre-drop");
        let ack = buyer
            .ingest_batch(&batch, &mut adapter)
            .expect("verify pre-drop");
        host.accept_slice_ack(&ack, &mut verifier)
            .expect("host ack pre-drop");
    }

    assert_eq!(buyer.resume_start_slice(), 320);
    host.on_reconnect([0x92; 32]);
    buyer.on_reconnect([0x92; 32]);

    while let Some(req) = buyer.next_range_request() {
        let batch = host
            .accept_range_request(&req, &buyer_id.public_key_bytes())
            .expect("serve post-drop");
        let ack = buyer
            .ingest_batch(&batch, &mut adapter)
            .expect("verify post-drop");
        host.accept_slice_ack(&ack, &mut verifier)
            .expect("host ack post-drop");
    }

    let settled = host.settle_session(&mut verifier).expect("host settle");
    let mut receipt = buyer
        .build_signed_receipt(&buyer_id, settled)
        .expect("finalize v0.2 receipt");
    host.validate_and_countersign_receipt(&host_id, &mut receipt)
        .expect("countersign v0.2 receipt");

    assert_eq!(verifier.settlement_tx_count(), 1);
    assert_eq!(receipt.body.verified_slices, 641);
    assert_eq!(receipt.body.verified_bytes, TOTAL_BYTES as u64);
    assert_eq!(receipt.body.settlement_ref.amount, 196);
    assert_eq!(buyer.verified_output(), blob.as_slice());

    let quote_cbor = quote.encode_canonical().expect("encode v2 quote");
    let decoded_quote = Quote::decode_canonical(&quote_cbor).expect("decode v2 quote");
    assert_eq!(decoded_quote, quote);
    verify_receipt_offline(
        &decoded_quote,
        &receipt,
        &host_id.public_key_bytes(),
        &buyer_id.public_key_bytes(),
    )
    .expect("v0.2 offline verification must pass");
}

/// Gate 5D (v0.2): Canonical CBOR & schema rejection rules (`RailOffer` key 4, `QuoteBody` key 10, `SliceAck` key 7).
#[test]
fn gate5_v02_canonical_cbor_rejection_rules() {
    let host_id = Ed25519Identity::from_seed([19u8; 32]);
    let content =
        BaoContent::from_bytes(make_deterministic_blob(SLICE_QUANTUM_BYTES)).expect("content");
    let valid_v2 =
        build_signed_scaled_quote(&host_id, &content, 20_000, 65_536, 262_144, 4_194_304);

    let build_raw_quote_cbor = |version: u64, offer_val: Value, total_bytes: u64| -> Vec<u8> {
        let mut body_val = valid_v2.body.to_cbor_value();
        if let Value::Map(ref mut entries) = body_val {
            entries[0].1 = cbor_u64(version);
            entries[4].1 = Value::Array(vec![offer_val]);
            entries[9].1 = cbor_u64(total_bytes);
        }
        let quote_val = Value::Map(vec![
            (cbor_u64(1), body_val),
            (cbor_u64(2), Value::Bytes(vec![0u8; 64])),
        ]);
        encode_canonical_value(&quote_val).expect("encode raw cbor")
    };

    // 1. Key 4 == 0 -> rejected.
    let bad_zero = Value::Map(vec![
        (cbor_u64(1), Value::Text(RAIL_X402_BASE.to_owned())),
        (cbor_u64(2), cbor_u128(20_000)),
        (cbor_u64(3), Value::Bytes(vec![0xAA])),
        (cbor_u64(4), cbor_u64(0)),
    ]);
    assert!(matches!(
        Quote::decode_canonical(&build_raw_quote_cbor(
            MARKET_SCHEMA_VERSION_V2,
            bad_zero,
            16_384
        )),
        Err(MarketError::InvalidCbor(_))
    ));

    // 2. Key 4 == 1 (non-canonical default) -> rejected.
    let bad_one = Value::Map(vec![
        (cbor_u64(1), Value::Text(RAIL_X402_BASE.to_owned())),
        (cbor_u64(2), cbor_u128(20_000)),
        (cbor_u64(3), Value::Bytes(vec![0xAA])),
        (cbor_u64(4), cbor_u64(1)),
    ]);
    assert!(matches!(
        Quote::decode_canonical(&build_raw_quote_cbor(
            MARKET_SCHEMA_VERSION_V2,
            bad_one,
            16_384
        )),
        Err(MarketError::InvalidCbor(_))
    ));

    // 3. Key 4 >= 2 on version = 1 -> rejected.
    let bad_v1_scaled = Value::Map(vec![
        (cbor_u64(1), Value::Text(RAIL_X402_BASE.to_owned())),
        (cbor_u64(2), cbor_u128(20_000)),
        (cbor_u64(3), Value::Bytes(vec![0xAA])),
        (cbor_u64(4), cbor_u64(65_536)),
    ]);
    assert!(matches!(
        Quote::decode_canonical(&build_raw_quote_cbor(
            MARKET_SCHEMA_VERSION_V1,
            bad_v1_scaled,
            16_384
        )),
        Err(MarketError::InvalidField(_))
    ));

    // 4. Key 4 >= 2 on free offer (ask_rate == 0) -> rejected.
    let bad_free_scaled = Value::Map(vec![
        (cbor_u64(1), Value::Text("none/v1".to_owned())),
        (cbor_u64(2), cbor_u128(0)),
        (cbor_u64(3), Value::Bytes(vec![])),
        (cbor_u64(4), cbor_u64(65_536)),
    ]);
    assert!(matches!(
        Quote::decode_canonical(&build_raw_quote_cbor(
            MARKET_SCHEMA_VERSION_V2,
            bad_free_scaled,
            16_384
        )),
        Err(MarketError::InvalidCbor(_))
    ));

    // 5. QuoteBody key 10 (total_bytes == 0) -> rejected.
    let valid_offer = RailOffer::per_slice(RAIL_X402_BASE, 50, vec![0xAA]).to_cbor_value();
    assert!(matches!(
        Quote::decode_canonical(&build_raw_quote_cbor(
            MARKET_SCHEMA_VERSION_V1,
            valid_offer,
            0
        )),
        Err(MarketError::InvalidField(_))
    ));

    // 6. Empty SliceAck key 7 (payment_voucher: Some(vec![])) -> rejected.
    let empty_voucher_ack = SliceAck {
        session_id: [0x11; 16],
        content_id: content.content_id(),
        cumulative_verified_slices: 1,
        cumulative_verified_bytes: 16_384,
        cumulative_billable_units: 50,
        session_binding_mac: [0x22; 32],
        payment_voucher: Some(Vec::new()),
    };
    assert!(matches!(
        empty_voucher_ack.encode_canonical(),
        Err(MarketError::InvalidCbor(_))
    ));

    // Constructor & encode_canonical guards also fail closed before signing.
    assert!(RailOffer::scaled(RAIL_X402_BASE, 20_000, vec![], 0).is_err());
    assert!(RailOffer::scaled("none/v1", 0, vec![], 65_536).is_err());
    let mut bad_body = valid_v2.body.clone();
    bad_body.version = MARKET_SCHEMA_VERSION_V1;
    assert!(bad_body.encode_canonical().is_err());
}
