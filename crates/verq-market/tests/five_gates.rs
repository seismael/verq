//! Core 5 Gates integration suite for `verq-market` using shared `mod common` fixtures:
//! - Gate 1 & 2A: Corrupt slice 0 in a `bao-tree` batch aborts with zero acks/vouchers.
//! - Gate 2B: Corrupt final 1-byte trailing slice aborts without acking the corrupted tail.
//! - Gate 3 & 3B: Bounded host credit refusal, `buyer_nonce` + all-counter MACs, voucher-gated
//!   credit release, and persistent reconnect debt.
//! - Gate 4A & 4B: `64 MiB + 1 B` severance/resume with 1-byte tail release and mid-slice kill.
//! - Gate 5 & 5B: Canonical CBOR roundtrip, live clock validation, signed `total_bytes` overflow
//!   rejection, CBOR Tag 2 (`u128 > u64::MAX`) bignums, and inverted `Quote` rejection.

mod common;

use std::sync::mpsc;

use common::{PAY_TO_DEMO, RAIL_X402_BASE, build_signed_quote, make_deterministic_blob};
use verq_core::{MAX_UNACKED_RETRIES_PER_WINDOW, SLICE_QUANTUM_BYTES};
use verq_market::{
    BaoContent, BaoRangeBatch, BuyerSession, Ed25519Identity, HostSession, HostVoucherVerifier,
    MarketError, Quote, RangeRequest, Receipt, SessionVoucherAdapter, SettlementAdapter,
    SignedVoucherHostVerifier, SliceAck, ValidityWindow, compute_slice_ack_mac, verify_quote_live,
    verify_quote_offline, verify_receipt_offline,
};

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
        HostSession::new(quote.clone(), content, RAIL_X402_BASE, exporter).expect("host");
    let mut buyer = BuyerSession::new(
        quote,
        RAIL_X402_BASE,
        [0x55; 16],
        [0x66; 16],
        buyer_id.key_id(),
        exporter,
    )
    .expect("buyer");
    let mut adapter =
        SessionVoucherAdapter::new(RAIL_X402_BASE, PAY_TO_DEMO.to_vec(), 10_000, [0x21; 32]);

    let req = buyer.next_range_request().expect("range request");
    let mut batch = host
        .accept_range_request(&req, &buyer_id.public_key_bytes())
        .expect("host serve");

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
        HostSession::new(quote.clone(), content, RAIL_X402_BASE, exporter).expect("host");
    let mut buyer = BuyerSession::new(
        quote,
        RAIL_X402_BASE,
        [0x77; 16],
        [0x88; 16],
        buyer_id.key_id(),
        exporter,
    )
    .expect("buyer");
    let mut adapter =
        SessionVoucherAdapter::new(RAIL_X402_BASE, PAY_TO_DEMO.to_vec(), 10_000, [0x22; 32]);
    let mut verifier = SignedVoucherHostVerifier::new();

    let req1 = buyer.next_range_request().expect("batch 1 req");
    assert_eq!(req1.slice_count, 16);
    let batch1 = host
        .accept_range_request(&req1, &buyer_id.public_key_bytes())
        .expect("serve batch 1");
    let ack1 = buyer
        .ingest_batch(&batch1, &mut adapter)
        .expect("batch 1 verify");
    host.accept_slice_ack(&ack1, &mut verifier)
        .expect("host accept ack 1");
    assert_eq!(buyer.acks_sent(), 1);

    let req2 = buyer.next_range_request().expect("batch 2 req");
    assert_eq!(req2.start_slice, 16);
    assert_eq!(req2.slice_count, 1);
    let mut batch2 = host
        .accept_range_request(&req2, &buyer_id.public_key_bytes())
        .expect("serve batch 2");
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

/// Gate 3: Active credit refusal + all-counter & `buyer_nonce` MAC defense + voucher-gated credit.
#[test]
fn gate3_bounded_credit_active_refusal_mac_and_voucher_gating() {
    let host_id = Ed25519Identity::from_seed([5u8; 32]);
    let buyer_id = Ed25519Identity::from_seed([6u8; 32]);
    let blob = make_deterministic_blob(32 * SLICE_QUANTUM_BYTES);
    let content = BaoContent::from_bytes(blob).expect("build bao content");
    let quote = build_signed_quote(&host_id, &content, 10, 262_144, 262_144);
    let exporter = [0x33; 32];
    let buyer_nonce = [0xAA; 16];

    let mut host =
        HostSession::new(quote.clone(), content, RAIL_X402_BASE, exporter).expect("host");
    let mut verifier = SignedVoucherHostVerifier::new();

    let req1 = RangeRequest {
        session_id: [0x99; 16],
        quote_id: quote.body.quote_id,
        content_id: quote.body.content_id,
        start_slice: 0,
        slice_count: 16,
        buyer_nonce,
        selected_rail: RAIL_X402_BASE.to_owned(),
        buyer_key_id: buyer_id.key_id(),
    };
    let _batch1 = host
        .accept_range_request(&req1, &buyer_id.public_key_bytes())
        .expect("within 256 KiB cap");
    assert_eq!(host.credit_window().unpaid_bytes_in_flight(), 262_144);

    let req2 = RangeRequest {
        start_slice: 16,
        slice_count: 1,
        ..req1.clone()
    };
    assert_eq!(
        host.accept_range_request(&req2, &buyer_id.public_key_bytes()),
        Err(MarketError::CreditLimitExceeded {
            requested_bytes: 16_384,
            available_bytes: 0,
        })
    );

    // Valid MAC WITHOUT payment_voucher on a paid rail MUST fail closed and release zero credit.
    let valid_mac = compute_slice_ack_mac(
        &exporter,
        &req1.session_id,
        &req1.content_id,
        &buyer_nonce,
        16,
        262_144,
        160,
    );
    let unpaid_ack = SliceAck {
        session_id: req1.session_id,
        content_id: req1.content_id,
        cumulative_verified_slices: 16,
        cumulative_verified_bytes: 262_144,
        cumulative_billable_units: 160,
        session_binding_mac: valid_mac,
        payment_voucher: None,
    };
    assert!(matches!(
        host.accept_slice_ack(&unpaid_ack, &mut verifier),
        Err(MarketError::PaymentVoucherInvalid(_))
    ));
    assert_eq!(host.accounting().cumulative_verified_slices(), 0);
    assert_eq!(host.credit_window().unpaid_bytes_in_flight(), 262_144);

    // Tampered counters with valid MAC MUST fail MAC verification.
    let tampered_ack = SliceAck {
        session_id: req1.session_id,
        content_id: req1.content_id,
        cumulative_verified_slices: 8,
        cumulative_verified_bytes: 262_144,
        cumulative_billable_units: 80,
        session_binding_mac: valid_mac,
        payment_voucher: None,
    };
    assert!(matches!(
        host.accept_slice_ack(&tampered_ack, &mut verifier),
        Err(MarketError::CryptoFailed(_))
    ));

    // MAC computed with wrong buyer_nonce MUST fail MAC verification.
    let wrong_nonce_mac = compute_slice_ack_mac(
        &exporter,
        &req1.session_id,
        &req1.content_id,
        &[0xFF; 16],
        16,
        262_144,
        160,
    );
    let wrong_nonce_ack = SliceAck {
        session_binding_mac: wrong_nonce_mac,
        ..unpaid_ack
    };
    assert!(matches!(
        host.accept_slice_ack(&wrong_nonce_ack, &mut verifier),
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
    let buyer_nonce = [0xAB; 16];

    let mut host =
        HostSession::new(quote.clone(), content, RAIL_X402_BASE, exporter1).expect("host");
    let mut adapter =
        SessionVoucherAdapter::new(RAIL_X402_BASE, PAY_TO_DEMO.to_vec(), 10_000, [0x23; 32]);
    let mut verifier = SignedVoucherHostVerifier::new();

    let req1 = RangeRequest {
        session_id: [0x9A; 16],
        quote_id: quote.body.quote_id,
        content_id: quote.body.content_id,
        start_slice: 0,
        slice_count: 16,
        buyer_nonce,
        selected_rail: RAIL_X402_BASE.to_owned(),
        buyer_key_id: buyer_id.key_id(),
    };
    host.accept_range_request(&req1, &buyer_id.public_key_bytes())
        .expect("initial 256 KiB");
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
        host.accept_range_request(&req_new, &buyer_id.public_key_bytes()),
        Err(MarketError::CreditLimitExceeded {
            requested_bytes: 16_384,
            available_bytes: 0,
        })
    );

    for _ in 0..MAX_UNACKED_RETRIES_PER_WINDOW {
        host.accept_range_request(&req1, &buyer_id.public_key_bytes())
            .expect("bounded unacked retry allowed");
    }
    assert!(matches!(
        host.accept_range_request(&req1, &buyer_id.public_key_bytes()),
        Err(MarketError::CreditLimitExceeded { .. })
    ));

    let voucher = adapter
        .authorize_voucher(req1.session_id, 160)
        .expect("sign voucher");
    let mac = compute_slice_ack_mac(
        &exporter2,
        &req1.session_id,
        &req1.content_id,
        &buyer_nonce,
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
        payment_voucher: voucher,
    };
    host.accept_slice_ack(&ack, &mut verifier)
        .expect("valid resumed ack");
    assert_eq!(host.unacked_retry_count(), 0);
    assert_eq!(host.credit_window().unpaid_bytes_in_flight(), 0);
    host.accept_range_request(&req_new, &buyer_id.public_key_bytes())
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

    let mut host =
        HostSession::new(quote.clone(), content, RAIL_X402_BASE, exporter_conn1).expect("host");
    let mut buyer = BuyerSession::new(
        quote.clone(),
        RAIL_X402_BASE,
        [0xB1; 16],
        [0xB2; 16],
        buyer_id.key_id(),
        exporter_conn1,
    )
    .expect("buyer");
    let mut adapter = SessionVoucherAdapter::new(
        RAIL_X402_BASE,
        PAY_TO_DEMO.to_vec(),
        4097 * RATE_PER_SLICE,
        [0x25; 32],
    );
    let mut verifier = SignedVoucherHostVerifier::new();

    let (req_tx1, req_rx1) = mpsc::channel::<RangeRequest>();
    let (batch_tx1, batch_rx1) = mpsc::channel::<BaoRangeBatch>();

    while buyer.resume_start_slice() < 2048 {
        let mut req = buyer.next_range_request().expect("req before drop");
        if req.start_slice + req.slice_count > 2048 {
            req.slice_count = 2048 - req.start_slice;
        }
        req_tx1.send(req).expect("send req conn1");
        let received_req = req_rx1.recv().expect("recv req conn1");
        let batch = host
            .accept_range_request(&received_req, &buyer_id.public_key_bytes())
            .expect("host serve conn1");
        batch_tx1.send(batch).expect("send batch conn1");
        let received_batch = batch_rx1.recv().expect("recv batch conn1");
        let ack = buyer
            .ingest_batch(&received_batch, &mut adapter)
            .expect("buyer verify conn1");
        host.accept_slice_ack(&ack, &mut verifier)
            .expect("host accept ack conn1");
    }

    assert_eq!(buyer.resume_start_slice(), 2048);
    assert_eq!(buyer.resume_start_byte(), 2048 * SLICE_QUANTUM_BYTES as u64);

    drop(req_rx1);
    drop(batch_tx1);
    assert!(
        req_tx1
            .send(buyer.next_range_request().expect("req"))
            .is_err()
    );
    assert!(batch_rx1.recv().is_err());

    host.on_reconnect(exporter_conn2);
    buyer.on_reconnect(exporter_conn2);
    let (req_tx2, req_rx2) = mpsc::channel::<RangeRequest>();
    let (batch_tx2, batch_rx2) = mpsc::channel::<BaoRangeBatch>();

    while let Some(mut req) = buyer.next_range_request() {
        if req.start_slice < 4096 && req.start_slice + req.slice_count > 4096 {
            req.slice_count = 4096 - req.start_slice;
        }
        req_tx2.send(req).expect("send req conn2");
        let received_req = req_rx2.recv().expect("recv req conn2");
        let batch = host
            .accept_range_request(&received_req, &buyer_id.public_key_bytes())
            .expect("host serve conn2");
        batch_tx2.send(batch).expect("send batch conn2");
        let received_batch = batch_rx2.recv().expect("recv batch conn2");
        let ack = buyer
            .ingest_batch(&received_batch, &mut adapter)
            .expect("buyer verify conn2");
        host.accept_slice_ack(&ack, &mut verifier)
            .expect("host accept ack conn2");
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

    let settled = host.settle_session(&mut verifier).expect("host settle");
    let mut receipt = buyer
        .build_signed_receipt(&buyer_id, settled)
        .expect("buyer receipt");
    host.validate_and_countersign_receipt(&host_id, &mut receipt)
        .expect("host validate & countersign");
    assert_eq!(verifier.settlement_tx_count(), 1);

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
        HostSession::new(quote.clone(), content, RAIL_X402_BASE, [0x51; 32]).expect("host");
    let mut buyer = BuyerSession::new(
        quote,
        RAIL_X402_BASE,
        [0xC1; 16],
        [0xC2; 16],
        buyer_id.key_id(),
        [0x51; 32],
    )
    .expect("buyer");
    let mut adapter =
        SessionVoucherAdapter::new(RAIL_X402_BASE, PAY_TO_DEMO.to_vec(), 10_000, [0x26; 32]);
    let mut verifier = SignedVoucherHostVerifier::new();

    let req1 = buyer.next_range_request().expect("req1");
    let batch1 = host
        .accept_range_request(&req1, &buyer_id.public_key_bytes())
        .expect("serve req1");
    let ack1 = buyer.ingest_batch(&batch1, &mut adapter).expect("verify 1");
    host.accept_slice_ack(&ack1, &mut verifier)
        .expect("host ack 1");

    let pre_drop_bytes = buyer.accounting().cumulative_verified_bytes();
    let pre_drop_slices = buyer.accounting().cumulative_verified_slices();
    let pre_drop_acks = buyer.acks_sent();

    let req2 = buyer.next_range_request().expect("req2");
    let batch2 = host
        .accept_range_request(&req2, &buyer_id.public_key_bytes())
        .expect("serve req2");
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

    while let Some(req) = buyer.next_range_request() {
        assert_eq!(req.start_slice, 16);
        let batch = host
            .accept_range_request(&req, &buyer_id.public_key_bytes())
            .expect("serve resumed");
        let ack = buyer
            .ingest_batch(&batch, &mut adapter)
            .expect("verify resumed");
        host.accept_slice_ack(&ack, &mut verifier)
            .expect("host accept resumed ack");
    }

    assert_eq!(buyer.verified_output(), blob.as_slice());
    assert_eq!(
        buyer.accounting().cumulative_verified_bytes(),
        blob.len() as u64
    );
    assert_eq!(buyer.accounting().cumulative_verified_slices(), 21);
}

/// Gate 5: Golden canonical CBOR roundtrip + live clock, unrelated Quote, and `total_bytes` overflow checks.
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
        RAIL_X402_BASE,
        [0xD1; 16],
        [0xD2; 16],
        buyer_id.key_id(),
        [0x61; 32],
    )
    .expect("buyer");
    let mut adapter =
        SessionVoucherAdapter::new(RAIL_X402_BASE, PAY_TO_DEMO.to_vec(), 10_000_000, [0x27; 32]);
    let mut verifier = SignedVoucherHostVerifier::new();

    let req = buyer.next_range_request().expect("req");
    let batch = host
        .accept_range_request(&req, &buyer_id.public_key_bytes())
        .expect("serve");
    let ack = buyer.ingest_batch(&batch, &mut adapter).expect("verify");
    host.accept_slice_ack(&ack, &mut verifier)
        .expect("host ack");

    let settled = host.settle_session(&mut verifier).expect("host settle");
    let mut receipt = buyer
        .build_signed_receipt(&buyer_id, settled)
        .expect("receipt");
    host.validate_and_countersign_receipt(&host_id, &mut receipt)
        .expect("validate & countersign");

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

    assert!(
        verify_quote_live(
            &decoded_quote,
            &host_id.public_key_bytes(),
            1_766_500_000_000
        )
        .is_ok()
    );
    assert_eq!(
        verify_quote_live(
            &decoded_quote,
            &host_id.public_key_bytes(),
            1_765_000_000_000
        ),
        Err(MarketError::QuoteExpiredOrNotYetValid)
    );
    assert_eq!(
        verify_quote_live(
            &decoded_quote,
            &host_id.public_key_bytes(),
            1_768_000_000_000
        ),
        Err(MarketError::QuoteExpiredOrNotYetValid)
    );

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

    // Receipt claiming verified_range.end > Quote.total_bytes MUST fail offline verification.
    let mut shorter_body = quote.body.clone();
    shorter_body.total_bytes = SLICE_QUANTUM_BYTES as u64;
    let shorter_quote = host_id.sign_quote(shorter_body).expect("sign shorter");
    assert!(
        verify_receipt_offline(
            &shorter_quote,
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
        HostSession::new(quote.clone(), content, RAIL_X402_BASE, [0x81; 32]).expect("host");
    let mut buyer = BuyerSession::new(
        quote.clone(),
        RAIL_X402_BASE,
        [0xE5; 16],
        [0xE6; 16],
        buyer_id.key_id(),
        [0x81; 32],
    )
    .expect("buyer");
    let mut adapter = SessionVoucherAdapter::new(
        RAIL_X402_BASE,
        PAY_TO_DEMO.to_vec(),
        3 * big_rate,
        [0x28; 32],
    );
    let mut verifier = SignedVoucherHostVerifier::new();

    let req = buyer.next_range_request().expect("req");
    let batch = host
        .accept_range_request(&req, &buyer_id.public_key_bytes())
        .expect("serve");
    let ack = buyer.ingest_batch(&batch, &mut adapter).expect("verify");
    host.accept_slice_ack(&ack, &mut verifier)
        .expect("host ack");

    let settled = host.settle_session(&mut verifier).expect("host settle");
    let receipt = buyer
        .build_signed_receipt(&buyer_id, settled)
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
            RAIL_X402_BASE,
            [0xE7; 16],
            [0xE8; 16],
            buyer_id.key_id(),
            [0x81; 32],
        ),
        Err(MarketError::InvalidField(_))
    ));
}
