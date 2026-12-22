//! Automated verification of all 5 Gates, reconnect exploit defense, CBOR Tag 2 parity,
//! and v0.2 scaled sub-cent/GB `RailOffer` pricing + canonical CBOR rejection rules.

use std::sync::mpsc;

use ciborium::value::Value;
use verq_core::{MAX_UNACKED_RETRIES_PER_WINDOW, SLICE_QUANTUM_BYTES};
use verq_market::cbor::{cbor_u64, cbor_u128, encode_canonical_value};
use verq_market::{
    BaoContent, BaoRangeBatch, BuyerSession, CreditWindowParams, Ed25519Identity, HostSession,
    MarketError, Quote, QuoteBody, RailOffer, RangeRequest, Receipt, SessionVoucherAdapter,
    SettlementAdapter, SlaCommitment, SliceAck, ValidityWindow, compute_slice_ack_mac,
    types::{MARKET_SCHEMA_VERSION_V1, MARKET_SCHEMA_VERSION_V2},
    verify_quote_offline, verify_receipt_offline,
};

const RAIL_X402_BASE: &str = "x402:eip155:8453:USDC";

fn make_deterministic_blob(len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    for (i, b) in out.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(31).wrapping_add(17)) & 0xFF) as u8;
    }
    out
}

fn build_signed_quote(
    host_id: &Ed25519Identity,
    content: &BaoContent,
    rate_per_slice: u128,
    initial_bytes: u32,
    max_bytes: u32,
) -> Quote {
    build_signed_scaled_quote(
        host_id,
        content,
        rate_per_slice,
        1,
        initial_bytes,
        max_bytes,
    )
}

fn build_signed_scaled_quote(
    host_id: &Ed25519Identity,
    content: &BaoContent,
    ask_rate: u128,
    rate_unit_slices: u64,
    initial_bytes: u32,
    max_bytes: u32,
) -> Quote {
    let version = if rate_unit_slices > 1 {
        MARKET_SCHEMA_VERSION_V2
    } else {
        MARKET_SCHEMA_VERSION_V1
    };
    let body = QuoteBody {
        version,
        quote_id: [0xA1; 16],
        content_id: content.content_id(),
        slice_size: SLICE_QUANTUM_BYTES as u32,
        offers: vec![
            RailOffer::per_slice("none/v1", 0, vec![]),
            RailOffer::scaled(
                RAIL_X402_BASE,
                ask_rate,
                vec![0xDE, 0xAD, 0xBE, 0xEF],
                rate_unit_slices,
            )
            .expect("valid offer"),
        ],
        credit_window: CreditWindowParams {
            initial_bytes,
            max_bytes,
        },
        sla: SlaCommitment {
            min_throughput_bps: 100_000_000,
            max_latency_ms: 50,
        },
        validity: ValidityWindow {
            not_before_ms: 1_766_000_000_000,
            not_after_ms: 1_766_999_999_999,
        },
        host_key_id: host_id.key_id(),
    };
    host_id.sign_quote(body).expect("sign quote")
}

/// Gate 1 + Gate 2A: Corrupt slice 0 in a `bao-tree` batch aborts with zero acks and zero vouchers.
#[test]
fn gate1_and_gate2a_corrupt_slice_zero_aborts_with_zero_acks() {
    let host_id = Ed25519Identity::from_seed([1u8; 32]);
    let buyer_id = Ed25519Identity::from_seed([2u8; 32]);
    let blob = make_deterministic_blob(4 * SLICE_QUANTUM_BYTES);
    let content = BaoContent::from_bytes(blob).expect("build bao content");
    let quote = build_signed_quote(&host_id, &content, 10, 262_144, 4_194_304);
    let exporter = [0x11; 32];

    let mut host =
        HostSession::new(quote.clone(), content.clone(), RAIL_X402_BASE, exporter).expect("host");
    let mut buyer = BuyerSession::new(
        quote,
        content.total_bytes(),
        RAIL_X402_BASE,
        [0x55; 16],
        [0x66; 16],
        buyer_id.key_id(),
        exporter,
    )
    .expect("buyer");
    let mut adapter = SessionVoucherAdapter::new(RAIL_X402_BASE, 10_000);

    let req = buyer
        .next_range_request(content.total_slices())
        .expect("range request");
    let mut batch = host.accept_range_request(&req).expect("host serve");

    let mid = batch.encoded_bao.len() / 2;
    batch.encoded_bao[mid] ^= 0x01;

    let err = buyer
        .ingest_batch(&batch, &mut adapter)
        .expect_err("corrupt bao batch must fail");
    assert!(matches!(err, MarketError::SliceVerificationFailed { .. }));

    assert_eq!(buyer.acks_sent(), 0);
    assert_eq!(buyer.accounting().cumulative_verified_slices(), 0);
    assert_eq!(buyer.accounting().cumulative_verified_bytes(), 0);
    assert_eq!(adapter.voucher_updates(), 0);
}

/// Gate 2B: Corrupt final 1-byte trailing slice aborts cleanly without acking the corrupted tail.
#[test]
fn gate2b_corrupt_final_partial_slice_aborts_without_acking_tail() {
    let host_id = Ed25519Identity::from_seed([3u8; 32]);
    let buyer_id = Ed25519Identity::from_seed([4u8; 32]);
    let blob = make_deterministic_blob(16 * SLICE_QUANTUM_BYTES + 1);
    let content = BaoContent::from_bytes(blob).expect("build bao content");
    let quote = build_signed_quote(&host_id, &content, 25, 262_144, 4_194_304);
    let exporter = [0x22; 32];

    let mut host =
        HostSession::new(quote.clone(), content.clone(), RAIL_X402_BASE, exporter).expect("host");
    let mut buyer = BuyerSession::new(
        quote,
        content.total_bytes(),
        RAIL_X402_BASE,
        [0x77; 16],
        [0x88; 16],
        buyer_id.key_id(),
        exporter,
    )
    .expect("buyer");
    let mut adapter = SessionVoucherAdapter::new(RAIL_X402_BASE, 10_000);

    let req1 = buyer
        .next_range_request(content.total_slices())
        .expect("batch 1 req");
    assert_eq!(req1.slice_count, 16);
    let batch1 = host.accept_range_request(&req1).expect("serve batch 1");
    let ack1 = buyer
        .ingest_batch(&batch1, &mut adapter)
        .expect("batch 1 verify");
    host.accept_slice_ack(&ack1).expect("host accept ack 1");
    assert_eq!(buyer.acks_sent(), 1);

    let req2 = buyer
        .next_range_request(content.total_slices())
        .expect("batch 2 req");
    assert_eq!(req2.start_slice, 16);
    assert_eq!(req2.slice_count, 1);
    let mut batch2 = host.accept_range_request(&req2).expect("serve batch 2");
    *batch2.encoded_bao.last_mut().expect("non-empty bao") ^= 0xFF;

    let err = buyer
        .ingest_batch(&batch2, &mut adapter)
        .expect_err("corrupt final 1-byte slice must fail");
    assert!(matches!(
        err,
        MarketError::SliceVerificationFailed {
            slice_index: 16,
            ..
        }
    ));

    assert_eq!(buyer.acks_sent(), 1);
    assert_eq!(buyer.accounting().cumulative_verified_slices(), 16);
    assert_eq!(
        buyer.accounting().cumulative_verified_bytes(),
        16 * SLICE_QUANTUM_BYTES as u64
    );
}

/// Gate 3: Active credit refusal + all-counter `SliceAck` MAC rollback defense.
#[test]
fn gate3_bounded_credit_active_refusal_and_ack_counter_mac_protection() {
    let host_id = Ed25519Identity::from_seed([5u8; 32]);
    let buyer_id = Ed25519Identity::from_seed([6u8; 32]);
    let blob = make_deterministic_blob(32 * SLICE_QUANTUM_BYTES);
    let content = BaoContent::from_bytes(blob).expect("build bao content");
    let quote = build_signed_quote(&host_id, &content, 10, 262_144, 262_144);
    let exporter = [0x33; 32];

    let mut host =
        HostSession::new(quote.clone(), content, RAIL_X402_BASE, exporter).expect("host");

    let req1 = RangeRequest {
        session_id: [0x99; 16],
        quote_id: quote.body.quote_id,
        content_id: quote.body.content_id,
        start_slice: 0,
        slice_count: 16,
        buyer_nonce: [0xAA; 16],
        selected_rail: RAIL_X402_BASE.to_owned(),
        buyer_key_id: buyer_id.key_id(),
    };
    let _batch1 = host
        .accept_range_request(&req1)
        .expect("within 256 KiB cap");
    assert_eq!(host.credit_window().unpaid_bytes_in_flight(), 262_144);

    let req2 = RangeRequest {
        start_slice: 16,
        slice_count: 1,
        ..req1.clone()
    };
    assert_eq!(
        host.accept_range_request(&req2),
        Err(MarketError::CreditLimitExceeded {
            requested_bytes: 16_384,
            available_bytes: 0,
        })
    );

    let valid_mac = compute_slice_ack_mac(
        &exporter,
        &req1.session_id,
        &req1.content_id,
        16,
        262_144,
        160,
    );
    let tampered_ack = SliceAck {
        session_id: req1.session_id,
        content_id: req1.content_id,
        cumulative_verified_slices: 8,
        cumulative_verified_bytes: 262_144,
        cumulative_billable_units: 80,
        session_binding_mac: valid_mac,
    };
    assert!(matches!(
        host.accept_slice_ack(&tampered_ack),
        Err(MarketError::CryptoFailed(_))
    ));
}

/// Gate 3B: Reconnecting MUST NEVER reset unpaid credit or allow infinite unacked retries.
#[test]
fn gate3b_reconnect_cannot_reset_unpaid_credit() {
    let host_id = Ed25519Identity::from_seed([15u8; 32]);
    let buyer_id = Ed25519Identity::from_seed([16u8; 32]);
    let blob = make_deterministic_blob(32 * SLICE_QUANTUM_BYTES);
    let content = BaoContent::from_bytes(blob).expect("build bao content");
    let quote = build_signed_quote(&host_id, &content, 10, 262_144, 262_144);
    let exporter1 = [0x71; 32];
    let exporter2 = [0x72; 32];

    let mut host =
        HostSession::new(quote.clone(), content, RAIL_X402_BASE, exporter1).expect("host");

    let req1 = RangeRequest {
        session_id: [0x9A; 16],
        quote_id: quote.body.quote_id,
        content_id: quote.body.content_id,
        start_slice: 0,
        slice_count: 16,
        buyer_nonce: [0xAB; 16],
        selected_rail: RAIL_X402_BASE.to_owned(),
        buyer_key_id: buyer_id.key_id(),
    };
    host.accept_range_request(&req1).expect("initial 256 KiB");
    assert_eq!(host.credit_window().unpaid_bytes_in_flight(), 262_144);

    host.on_reconnect(exporter2);
    assert_eq!(host.credit_window().unpaid_bytes_in_flight(), 262_144);
    assert_eq!(host.highest_sent_slice(), 16);

    let req_new = RangeRequest {
        start_slice: 16,
        slice_count: 1,
        ..req1.clone()
    };
    assert_eq!(
        host.accept_range_request(&req_new),
        Err(MarketError::CreditLimitExceeded {
            requested_bytes: 16_384,
            available_bytes: 0,
        })
    );

    for _ in 0..MAX_UNACKED_RETRIES_PER_WINDOW {
        host.accept_range_request(&req1)
            .expect("bounded unacked retry allowed");
    }
    assert!(matches!(
        host.accept_range_request(&req1),
        Err(MarketError::CreditLimitExceeded { .. })
    ));

    let mac = compute_slice_ack_mac(
        &exporter2,
        &req1.session_id,
        &req1.content_id,
        16,
        262_144,
        160,
    );
    let ack = SliceAck {
        session_id: req1.session_id,
        content_id: req1.content_id,
        cumulative_verified_slices: 16,
        cumulative_verified_bytes: 262_144,
        cumulative_billable_units: 160,
        session_binding_mac: mac,
    };
    host.accept_slice_ack(&ack).expect("valid resumed ack");
    assert_eq!(host.unacked_retry_count(), 0);
    assert_eq!(host.credit_window().unpaid_bytes_in_flight(), 0);
    host.accept_range_request(&req_new)
        .expect("new slices allowed after valid ack");
}

/// Gate 4A: Real severance at 50% on `64 MiB + 1 B` blob, exact resume, and 1-byte tail release.
#[test]
fn gate4a_real_severance_and_exact_resume_64_mib_plus_1_byte() {
    const TOTAL_BYTES: usize = 64 * 1024 * 1024 + 1;
    const RATE_PER_SLICE: u128 = 50;

    let host_id = Ed25519Identity::from_seed([7u8; 32]);
    let buyer_id = Ed25519Identity::from_seed([8u8; 32]);
    let blob = make_deterministic_blob(TOTAL_BYTES);
    let content = BaoContent::from_bytes(blob.clone()).expect("build 64 MiB + 1 B bao");
    assert_eq!(content.total_slices(), 4097);

    let quote = build_signed_quote(&host_id, &content, RATE_PER_SLICE, 262_144, 4_194_304);
    let exporter_conn1 = [0x41; 32];
    let exporter_conn2 = [0x42; 32];

    let mut host = HostSession::new(
        quote.clone(),
        content.clone(),
        RAIL_X402_BASE,
        exporter_conn1,
    )
    .expect("host");
    let mut buyer = BuyerSession::new(
        quote.clone(),
        content.total_bytes(),
        RAIL_X402_BASE,
        [0xB1; 16],
        [0xB2; 16],
        buyer_id.key_id(),
        exporter_conn1,
    )
    .expect("buyer");
    let mut adapter = SessionVoucherAdapter::new(RAIL_X402_BASE, 4097 * RATE_PER_SLICE);

    let (req_tx1, req_rx1) = mpsc::channel::<RangeRequest>();
    let (batch_tx1, batch_rx1) = mpsc::channel::<BaoRangeBatch>();

    while buyer.resume_start_slice() < 2048 {
        let mut req = buyer
            .next_range_request(content.total_slices())
            .expect("req before drop");
        if req.start_slice + req.slice_count > 2048 {
            req.slice_count = 2048 - req.start_slice;
        }
        req_tx1.send(req).expect("send req conn1");
        let received_req = req_rx1.recv().expect("recv req conn1");
        let batch = host
            .accept_range_request(&received_req)
            .expect("host serve conn1");
        batch_tx1.send(batch).expect("send batch conn1");
        let received_batch = batch_rx1.recv().expect("recv batch conn1");
        let ack = buyer
            .ingest_batch(&received_batch, &mut adapter)
            .expect("buyer verify conn1");
        host.accept_slice_ack(&ack).expect("host accept ack conn1");
    }

    assert_eq!(buyer.resume_start_slice(), 2048);
    assert_eq!(buyer.resume_start_byte(), 2048 * SLICE_QUANTUM_BYTES as u64);

    drop(req_rx1);
    drop(batch_tx1);
    assert!(
        req_tx1
            .send(
                buyer
                    .next_range_request(content.total_slices())
                    .expect("req")
            )
            .is_err()
    );
    assert!(batch_rx1.recv().is_err());

    host.on_reconnect(exporter_conn2);
    buyer.on_reconnect(exporter_conn2);
    let (req_tx2, req_rx2) = mpsc::channel::<RangeRequest>();
    let (batch_tx2, batch_rx2) = mpsc::channel::<BaoRangeBatch>();

    while let Some(mut req) = buyer.next_range_request(content.total_slices()) {
        if req.start_slice < 4096 && req.start_slice + req.slice_count > 4096 {
            req.slice_count = 4096 - req.start_slice;
        }
        req_tx2.send(req).expect("send req conn2");
        let received_req = req_rx2.recv().expect("recv req conn2");
        let batch = host
            .accept_range_request(&received_req)
            .expect("host serve conn2");
        batch_tx2.send(batch).expect("send batch conn2");
        let received_batch = batch_rx2.recv().expect("recv batch conn2");
        let ack = buyer
            .ingest_batch(&received_batch, &mut adapter)
            .expect("buyer verify conn2");
        host.accept_slice_ack(&ack).expect("host accept ack conn2");
    }

    assert_eq!(
        buyer.accounting().cumulative_verified_bytes(),
        TOTAL_BYTES as u64
    );
    assert_eq!(buyer.accounting().cumulative_verified_slices(), 4097);
    assert_eq!(buyer.accounting().cumulative_units(), 4097 * RATE_PER_SLICE);
    assert_eq!(
        host.last_ack_delta()
            .expect("final ack delta")
            .credit_release_bytes,
        1
    );
    assert_eq!(buyer.verified_output(), blob.as_slice());

    let mut receipt = buyer
        .finalize_receipt(&buyer_id, &mut adapter)
        .expect("finalize receipt");
    host_id
        .countersign_receipt_as_host(&mut receipt)
        .expect("host countersign");
    assert_eq!(adapter.settlement_tx_count(), 1);

    verify_receipt_offline(
        &quote,
        &receipt,
        &host_id.public_key_bytes(),
        &buyer_id.public_key_bytes(),
    )
    .expect("offline Quote + Receipt verification must pass");
}

/// Gate 4B: Hard kill mid-slice discards partial buffer and resumes cleanly within retry cap.
#[test]
fn gate4b_hard_kill_mid_slice_discards_partial_and_resumes_cleanly() {
    let host_id = Ed25519Identity::from_seed([9u8; 32]);
    let buyer_id = Ed25519Identity::from_seed([10u8; 32]);
    let blob = make_deterministic_blob(20 * SLICE_QUANTUM_BYTES + 1);
    let content = BaoContent::from_bytes(blob.clone()).expect("build bao content");
    let quote = build_signed_quote(&host_id, &content, 10, 262_144, 4_194_304);

    let mut host =
        HostSession::new(quote.clone(), content.clone(), RAIL_X402_BASE, [0x51; 32]).expect("host");
    let mut buyer = BuyerSession::new(
        quote,
        content.total_bytes(),
        RAIL_X402_BASE,
        [0xC1; 16],
        [0xC2; 16],
        buyer_id.key_id(),
        [0x51; 32],
    )
    .expect("buyer");
    let mut adapter = SessionVoucherAdapter::new(RAIL_X402_BASE, 10_000);

    let req1 = buyer
        .next_range_request(content.total_slices())
        .expect("req1");
    let batch1 = host.accept_range_request(&req1).expect("serve req1");
    let ack1 = buyer.ingest_batch(&batch1, &mut adapter).expect("verify 1");
    host.accept_slice_ack(&ack1).expect("host ack 1");

    let pre_drop_bytes = buyer.accounting().cumulative_verified_bytes();
    let pre_drop_slices = buyer.accounting().cumulative_verified_slices();
    let pre_drop_acks = buyer.acks_sent();

    let req2 = buyer
        .next_range_request(content.total_slices())
        .expect("req2");
    let batch2 = host.accept_range_request(&req2).expect("serve req2");
    let drop_err = buyer
        .ingest_truncated_mid_slice(16, &batch2.encoded_bao[..8192])
        .expect_err("mid-slice drop must error");
    assert_eq!(
        drop_err,
        MarketError::ConnectionSeveredMidSlice {
            slice_index: 16,
            received_bytes: 8192,
        }
    );

    host.on_reconnect([0x52; 32]);
    buyer.on_reconnect([0x52; 32]);
    assert_eq!(buyer.partial_slice_buffer_len(), 0);
    assert_eq!(
        buyer.accounting().cumulative_verified_bytes(),
        pre_drop_bytes
    );
    assert_eq!(
        buyer.accounting().cumulative_verified_slices(),
        pre_drop_slices
    );
    assert_eq!(buyer.acks_sent(), pre_drop_acks);

    while let Some(req) = buyer.next_range_request(content.total_slices()) {
        assert_eq!(req.start_slice, 16);
        let batch = host.accept_range_request(&req).expect("serve resumed");
        let ack = buyer
            .ingest_batch(&batch, &mut adapter)
            .expect("verify resumed");
        host.accept_slice_ack(&ack)
            .expect("host accept resumed ack");
    }

    assert_eq!(buyer.verified_output(), blob.as_slice());
    assert_eq!(
        buyer.accounting().cumulative_verified_bytes(),
        blob.len() as u64
    );
    assert_eq!(buyer.accounting().cumulative_verified_slices(), 21);
}

/// Gate 5: Golden canonical CBOR roundtrip + unrelated Quote rejection.
#[test]
fn gate5_golden_cbor_roundtrip_and_quote_mismatch_rejection() {
    let host_id = Ed25519Identity::from_seed([11u8; 32]);
    let buyer_id = Ed25519Identity::from_seed([12u8; 32]);
    let blob = make_deterministic_blob(2 * SLICE_QUANTUM_BYTES + 1);
    let content = BaoContent::from_bytes(blob).expect("build bao content");
    let quote = build_signed_quote(&host_id, &content, 1_000_000, 262_144, 4_194_304);

    let mut host =
        HostSession::new(quote.clone(), content.clone(), RAIL_X402_BASE, [0x61; 32]).expect("host");
    let mut buyer = BuyerSession::new(
        quote.clone(),
        content.total_bytes(),
        RAIL_X402_BASE,
        [0xD1; 16],
        [0xD2; 16],
        buyer_id.key_id(),
        [0x61; 32],
    )
    .expect("buyer");
    let mut adapter = SessionVoucherAdapter::new(RAIL_X402_BASE, 10_000_000);

    let req = buyer
        .next_range_request(content.total_slices())
        .expect("req");
    let batch = host.accept_range_request(&req).expect("serve");
    let ack = buyer.ingest_batch(&batch, &mut adapter).expect("verify");
    host.accept_slice_ack(&ack).expect("host ack");

    let mut receipt = buyer
        .finalize_receipt(&buyer_id, &mut adapter)
        .expect("receipt");
    host_id
        .countersign_receipt_as_host(&mut receipt)
        .expect("countersign");

    let quote_cbor = quote.encode_canonical().expect("encode quote");
    let receipt_cbor = receipt.encode_canonical().expect("encode receipt");
    let body_cbor = receipt.body.encode_canonical().expect("encode body");

    let decoded_quote = Quote::decode_canonical(&quote_cbor).expect("decode quote");
    let decoded_receipt = Receipt::decode_canonical(&receipt_cbor).expect("decode receipt");
    assert_eq!(
        decoded_quote.encode_canonical().expect("re-encode"),
        quote_cbor
    );
    assert_eq!(
        decoded_receipt.encode_canonical().expect("re-encode"),
        receipt_cbor
    );
    assert_eq!(
        decoded_receipt.body.encode_canonical().expect("re-encode"),
        body_cbor
    );

    verify_receipt_offline(
        &decoded_quote,
        &decoded_receipt,
        &host_id.public_key_bytes(),
        &buyer_id.public_key_bytes(),
    )
    .expect("valid offline verification");

    let unrelated_quote = build_signed_quote(&host_id, &content, 999, 262_144, 4_194_304);
    assert!(
        verify_receipt_offline(
            &unrelated_quote,
            &decoded_receipt,
            &host_id.public_key_bytes(),
            &buyer_id.public_key_bytes(),
        )
        .is_err()
    );
}

/// Gate 5B: Real CBOR Tag 2 (`0xC2`, `u128 > u64::MAX`) bignum roundtrip + inverted Quote rejection.
#[test]
fn gate5_cbor_tag2_bignum_and_inverted_quote_validity() {
    let host_id = Ed25519Identity::from_seed([13u8; 32]);
    let buyer_id = Ed25519Identity::from_seed([14u8; 32]);
    let blob = make_deterministic_blob(2 * SLICE_QUANTUM_BYTES + 1);
    let content = BaoContent::from_bytes(blob).expect("build bao content");

    let big_rate = u128::from(u64::MAX) + 42;
    let quote = build_signed_quote(&host_id, &content, big_rate, 262_144, 4_194_304);

    let quote_cbor = quote.encode_canonical().expect("encode Tag 2 quote");
    assert!(
        quote_cbor.contains(&0xC2),
        "u128 > u64::MAX must emit CBOR Tag 2 (0xC2)"
    );
    let decoded_quote = Quote::decode_canonical(&quote_cbor).expect("decode Tag 2 quote");
    assert_eq!(decoded_quote, quote);

    let mut host =
        HostSession::new(quote.clone(), content.clone(), RAIL_X402_BASE, [0x81; 32]).expect("host");
    let mut buyer = BuyerSession::new(
        quote.clone(),
        content.total_bytes(),
        RAIL_X402_BASE,
        [0xE5; 16],
        [0xE6; 16],
        buyer_id.key_id(),
        [0x81; 32],
    )
    .expect("buyer");
    let mut adapter = SessionVoucherAdapter::new(RAIL_X402_BASE, 3 * big_rate);

    let req = buyer
        .next_range_request(content.total_slices())
        .expect("req");
    let batch = host.accept_range_request(&req).expect("serve");
    let ack = buyer.ingest_batch(&batch, &mut adapter).expect("verify");
    host.accept_slice_ack(&ack).expect("host ack");

    let receipt = buyer
        .finalize_receipt(&buyer_id, &mut adapter)
        .expect("finalize Tag 2 receipt");
    let receipt_cbor = receipt.encode_canonical().expect("encode Tag 2 receipt");
    assert!(receipt_cbor.contains(&0xC2));
    assert_eq!(
        Receipt::decode_canonical(&receipt_cbor).expect("decode Tag 2 receipt"),
        receipt
    );
    verify_receipt_offline(
        &quote,
        &receipt,
        &host_id.public_key_bytes(),
        &buyer_id.public_key_bytes(),
    )
    .expect("Tag 2 offline verification must pass");

    let mut inverted_body = quote.body.clone();
    inverted_body.validity = ValidityWindow {
        not_before_ms: 2_000_000_000_000,
        not_after_ms: 1_000_000_000_000,
    };
    let inverted_quote = host_id.sign_quote(inverted_body).expect("sign inverted");
    assert!(matches!(
        verify_quote_offline(&inverted_quote, &host_id.public_key_bytes()),
        Err(MarketError::InvalidField(_))
    ));
    assert!(matches!(
        BuyerSession::new(
            inverted_quote,
            content.total_bytes(),
            RAIL_X402_BASE,
            [0xE7; 16],
            [0xE8; 16],
            buyer_id.key_id(),
            [0x81; 32],
        ),
        Err(MarketError::InvalidField(_))
    ));
}

/// Gate 5C (v0.2): Sub-cent/GB USDC pricing (`$0.02/GiB` = 20,000 units / 65,536 slices) on
/// `10 MiB + 1 B` (`641` slices -> exact `196` atomic units) proves zero rounding drift across
/// a hard mid-transfer reconnect at slice `320`.
#[test]
fn gate5_v02_subcent_pricing_and_mid_transfer_resume_parity() {
    const TOTAL_BYTES: usize = 10 * 1024 * 1024 + 1; // 641 slices
    const ASK_RATE: u128 = 20_000; // $0.02 in 6-decimal USDC
    const DENOM: u64 = 65_536; // 1 GiB

    let host_id = Ed25519Identity::from_seed([17u8; 32]);
    let buyer_id = Ed25519Identity::from_seed([18u8; 32]);
    let blob = make_deterministic_blob(TOTAL_BYTES);
    let content = BaoContent::from_bytes(blob.clone()).expect("build 10 MiB + 1 B bao");
    assert_eq!(content.total_slices(), 641);

    let quote = build_signed_scaled_quote(&host_id, &content, ASK_RATE, DENOM, 262_144, 4_194_304);
    assert_eq!(quote.body.version, MARKET_SCHEMA_VERSION_V2);

    // Run 1: Split across a hard reconnect at slice 320.
    let mut host =
        HostSession::new(quote.clone(), content.clone(), RAIL_X402_BASE, [0x91; 32]).expect("host");
    let mut buyer = BuyerSession::new(
        quote.clone(),
        content.total_bytes(),
        RAIL_X402_BASE,
        [0xF1; 16],
        [0xF2; 16],
        buyer_id.key_id(),
        [0x91; 32],
    )
    .expect("buyer");
    let mut adapter = SessionVoucherAdapter::new(RAIL_X402_BASE, 196);

    while buyer.resume_start_slice() < 320 {
        let mut req = buyer
            .next_range_request(content.total_slices())
            .expect("req pre-drop");
        if req.start_slice + req.slice_count > 320 {
            req.slice_count = 320 - req.start_slice;
        }
        let batch = host.accept_range_request(&req).expect("serve pre-drop");
        let ack = buyer
            .ingest_batch(&batch, &mut adapter)
            .expect("verify pre-drop");
        host.accept_slice_ack(&ack).expect("host ack pre-drop");
    }

    assert_eq!(buyer.resume_start_slice(), 320);
    host.on_reconnect([0x92; 32]);
    buyer.on_reconnect([0x92; 32]);

    while let Some(req) = buyer.next_range_request(content.total_slices()) {
        let batch = host.accept_range_request(&req).expect("serve post-drop");
        let ack = buyer
            .ingest_batch(&batch, &mut adapter)
            .expect("verify post-drop");
        host.accept_slice_ack(&ack).expect("host ack post-drop");
    }

    let mut receipt = buyer
        .finalize_receipt(&buyer_id, &mut adapter)
        .expect("finalize v0.2 receipt");
    host_id
        .countersign_receipt_as_host(&mut receipt)
        .expect("countersign v0.2 receipt");

    assert_eq!(adapter.settlement_tx_count(), 1);
    assert_eq!(receipt.body.verified_slices, 641);
    assert_eq!(receipt.body.verified_bytes, TOTAL_BYTES as u64);
    assert_eq!(receipt.body.settlement_ref.amount, 196);
    assert_eq!(buyer.verified_output(), blob.as_slice());

    // Canonical CBOR roundtrip + offline verification.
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

/// Gate 5D (v0.2): Canonical CBOR & schema rejection tests for `RailOffer` key `4`.
#[test]
fn gate5_v02_canonical_cbor_rejection_rules() {
    let host_id = Ed25519Identity::from_seed([19u8; 32]);
    let content =
        BaoContent::from_bytes(make_deterministic_blob(SLICE_QUANTUM_BYTES)).expect("content");
    let valid_v2 =
        build_signed_scaled_quote(&host_id, &content, 20_000, 65_536, 262_144, 4_194_304);

    // Helper to build raw Quote CBOR with a hand-crafted RailOffer map & QuoteBody version.
    let build_raw_quote_cbor = |version: u64, offer_val: Value| -> Vec<u8> {
        let mut body_val = valid_v2.body.to_cbor_value();
        if let Value::Map(ref mut entries) = body_val {
            entries[0].1 = cbor_u64(version);
            entries[4].1 = Value::Array(vec![offer_val]);
        }
        let quote_val = Value::Map(vec![
            (cbor_u64(1), body_val),
            (cbor_u64(2), Value::Bytes(vec![0u8; 64])),
        ]);
        encode_canonical_value(&quote_val).expect("encode raw cbor")
    };

    // 1. Key 4 present with value 0 -> rejected.
    let bad_zero = Value::Map(vec![
        (cbor_u64(1), Value::Text(RAIL_X402_BASE.to_owned())),
        (cbor_u64(2), cbor_u128(20_000)),
        (cbor_u64(3), Value::Bytes(vec![0xAA])),
        (cbor_u64(4), cbor_u64(0)),
    ]);
    assert!(matches!(
        Quote::decode_canonical(&build_raw_quote_cbor(MARKET_SCHEMA_VERSION_V2, bad_zero)),
        Err(MarketError::InvalidCbor(_))
    ));

    // 2. Key 4 present with value 1 (non-canonical default) -> rejected.
    let bad_one = Value::Map(vec![
        (cbor_u64(1), Value::Text(RAIL_X402_BASE.to_owned())),
        (cbor_u64(2), cbor_u128(20_000)),
        (cbor_u64(3), Value::Bytes(vec![0xAA])),
        (cbor_u64(4), cbor_u64(1)),
    ]);
    assert!(matches!(
        Quote::decode_canonical(&build_raw_quote_cbor(MARKET_SCHEMA_VERSION_V2, bad_one)),
        Err(MarketError::InvalidCbor(_))
    ));

    // 3. Key 4 present (>= 2) on a version = 1 quote -> rejected.
    let bad_v1_scaled = Value::Map(vec![
        (cbor_u64(1), Value::Text(RAIL_X402_BASE.to_owned())),
        (cbor_u64(2), cbor_u128(20_000)),
        (cbor_u64(3), Value::Bytes(vec![0xAA])),
        (cbor_u64(4), cbor_u64(65_536)),
    ]);
    assert!(matches!(
        Quote::decode_canonical(&build_raw_quote_cbor(
            MARKET_SCHEMA_VERSION_V1,
            bad_v1_scaled
        )),
        Err(MarketError::InvalidField(_))
    ));

    // 4. Key 4 present (>= 2) on a free offer (ask_rate == 0) -> rejected.
    let bad_free_scaled = Value::Map(vec![
        (cbor_u64(1), Value::Text("none/v1".to_owned())),
        (cbor_u64(2), cbor_u128(0)),
        (cbor_u64(3), Value::Bytes(vec![])),
        (cbor_u64(4), cbor_u64(65_536)),
    ]);
    assert!(matches!(
        Quote::decode_canonical(&build_raw_quote_cbor(
            MARKET_SCHEMA_VERSION_V2,
            bad_free_scaled
        )),
        Err(MarketError::InvalidCbor(_))
    ));

    // Constructor & encode_canonical guards also fail closed before signing.
    assert!(RailOffer::scaled(RAIL_X402_BASE, 20_000, vec![], 0).is_err());
    assert!(RailOffer::scaled("none/v1", 0, vec![], 65_536).is_err());
    let mut bad_body = valid_v2.body.clone();
    bad_body.version = MARKET_SCHEMA_VERSION_V1;
    assert!(bad_body.encode_canonical().is_err());
}
