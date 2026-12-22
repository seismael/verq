//! Live `iroh 1.7` QUIC adversarial security regression suite against `IrohHost`:
//! 1. Blind countersignature oracle blocked on unknown/zero-byte AND inflated partial sessions.
//! 2. Unpaid, underpaid, and forged `SliceAck` payment vouchers fail closed with zero credit release.
//! 3. Spoofed `RangeRequest.buyer_key_id` not matching TLS 1.3 `conn.remote_id()` is refused.
//! 4. Mid-session `RangeRequest.buyer_nonce` mutation is refused.
//! 5. Expired `Quote` is rejected both by `IrohBuyer` (`verify_quote_live`) and directly by `IrohHost`.

#![forbid(unsafe_code)]

use verq_core::SLICE_QUANTUM_BYTES;
use verq_market::{
    ByteRange, CreditWindowParams, Ed25519Identity, MarketError, RangeRequest, ReceiptBody,
    SettlementAdapter, SettlementRef, SliceAck, ValidityWindow, compute_slice_ack_mac,
    verify_receipt_offline,
};
use verq_node::wire::{
    ControlMessage, read_control_msg, read_data_stream_payload, write_control_msg,
};
use verq_node::{
    BASE_SEPOLIA_RAIL, BaoBlob, FaultMode, HostConfig, IrohBuyer, IrohHost, NodeError,
    TestnetSettlementHook,
};

fn make_blob(len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    for (i, b) in out.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(23).wrapping_add(11)) & 0xFF) as u8;
    }
    out
}

/// Live Adversarial Gate 6A:
/// Exercises blind countersigning, spoofed TLS buyer identity, unpaid/underpaid/forged vouchers,
/// mid-session `buyer_nonce` mutation, and inflated receipt countersigning over real QUIC sockets.
#[tokio::test]
async fn live_adversarial_blind_countersign_voucher_identity_and_nonce_attacks() {
    let raw = make_blob(32 * SLICE_QUANTUM_BYTES);
    let bao_blob = BaoBlob::from_mem_store(raw)
        .await
        .expect("ingest into MemStore");
    let host_id = Ed25519Identity::from_seed([0xA1; 32]);
    let buyer_id = Ed25519Identity::from_seed([0xA2; 32]);
    let victim_id = Ed25519Identity::from_seed([0xA3; 32]);
    let pay_to = vec![0x09, 0x09, 0x09, 0x09];

    let host = IrohHost::spawn(
        host_id,
        bao_blob,
        BASE_SEPOLIA_RAIL,
        10,
        pay_to.clone(),
        CreditWindowParams {
            initial_bytes: 262_144,
            max_bytes: 262_144,
        },
        FaultMode::None,
    )
    .await
    .expect("spawn hardened host");
    let buyer = IrohBuyer::bind(buyer_id.clone()).await.expect("bind buyer");
    let quote = host.quote().clone();

    let (conn, mut send, mut recv, exporter) =
        buyer.connect_raw(host.addr()).await.expect("connect raw");

    // Attack 1A: Blind countersignature attempt on unknown/zero-byte session MUST fail.
    let fabricated_receipt = buyer_id
        .sign_receipt_as_buyer(ReceiptBody {
            session_id: [0xEE; 16],
            quote_id: quote.body.quote_id,
            content_id: quote.body.content_id,
            buyer_nonce: [0xEF; 16],
            verified_slices: 32,
            verified_bytes: quote.body.total_bytes,
            verified_range: ByteRange {
                start: 0,
                end: quote.body.total_bytes,
            },
            session_binding_mac: [0xDD; 32],
            settlement_ref: SettlementRef {
                rail: BASE_SEPOLIA_RAIL.to_owned(),
                reference: vec![0x11; 32],
                amount: 320,
            },
        })
        .expect("sign fabricated");
    write_control_msg(
        &mut send,
        &ControlMessage::FinalizeReceipt(fabricated_receipt),
    )
    .await
    .expect("send fabricated receipt");
    assert!(matches!(
        read_control_msg(&mut recv).await.expect("recv blind refusal"),
        Some(ControlMessage::Error { ref code, .. }) if code == "receipt_validation_failed"
    ));

    // Attack 2: Spoofed buyer_key_id (victim's key on buyer's TLS conn) MUST fail.
    let session_id = [0xAA; 16];
    let buyer_nonce = [0xBB; 16];
    let spoofed_req = RangeRequest {
        session_id,
        quote_id: quote.body.quote_id,
        content_id: quote.body.content_id,
        start_slice: 0,
        slice_count: 16,
        buyer_nonce,
        selected_rail: BASE_SEPOLIA_RAIL.to_owned(),
        buyer_key_id: victim_id.key_id(),
    };
    write_control_msg(&mut send, &ControlMessage::RangeRequest(spoofed_req))
        .await
        .expect("send spoofed req");
    assert!(matches!(
        read_control_msg(&mut recv).await.expect("recv spoof refusal"),
        Some(ControlMessage::Error { ref code, .. }) if code == "buyer_identity_mismatch"
    ));

    // Legit RangeRequest for slices 0..16 fills the entire 256 KiB credit window.
    let valid_req1 = RangeRequest {
        session_id,
        quote_id: quote.body.quote_id,
        content_id: quote.body.content_id,
        start_slice: 0,
        slice_count: 16,
        buyer_nonce,
        selected_rail: BASE_SEPOLIA_RAIL.to_owned(),
        buyer_key_id: buyer_id.key_id(),
    };
    write_control_msg(&mut send, &ControlMessage::RangeRequest(valid_req1.clone()))
        .await
        .expect("send valid req1");
    assert!(matches!(
        read_control_msg(&mut recv).await.expect("recv accept 1"),
        Some(ControlMessage::RangeAccepted { .. })
    ));
    let (_ds, mut dr) = conn.accept_bi().await.expect("accept data 1");
    let _ = read_data_stream_payload(&mut dr)
        .await
        .expect("read data 1");

    let mac1 = compute_slice_ack_mac(
        &exporter,
        &session_id,
        &quote.body.content_id,
        &buyer_nonce,
        16,
        262_144,
        160,
    );
    let base_ack = SliceAck {
        session_id,
        content_id: quote.body.content_id,
        cumulative_verified_slices: 16,
        cumulative_verified_bytes: 262_144,
        cumulative_billable_units: 160,
        session_binding_mac: mac1,
        payment_voucher: None,
    };

    // Attack 3A: Valid MAC'd SliceAck with missing payment_voucher MUST fail.
    write_control_msg(&mut send, &ControlMessage::SliceAck(base_ack.clone()))
        .await
        .expect("send unpaid ack");
    assert!(matches!(
        read_control_msg(&mut recv).await.expect("recv unpaid refusal"),
        Some(ControlMessage::Error { ref code, .. }) if code == "payment_voucher_invalid"
    ));

    // Attack 3B: Underpaid voucher (159 < 160 required units) MUST fail.
    let mut adapter = TestnetSettlementHook::new(BASE_SEPOLIA_RAIL, pay_to, 10_000, [0xA4; 32]);
    let underpaid_voucher = adapter
        .authorize_voucher(session_id, 159)
        .expect("sign 159");
    let underpaid_ack = SliceAck {
        payment_voucher: underpaid_voucher,
        ..base_ack.clone()
    };
    write_control_msg(&mut send, &ControlMessage::SliceAck(underpaid_ack))
        .await
        .expect("send underpaid ack");
    assert!(matches!(
        read_control_msg(&mut recv).await.expect("recv underpaid refusal"),
        Some(ControlMessage::Error { ref code, .. }) if code == "payment_voucher_invalid"
    ));

    // Attack 3C: Corrupted/forged voucher signature MUST fail.
    let valid_voucher = adapter
        .authorize_voucher(session_id, 160)
        .expect("sign 160")
        .expect("paid voucher bytes");
    let mut forged_voucher = valid_voucher.clone();
    *forged_voucher.last_mut().expect("non-empty") ^= 0x01;
    let forged_ack = SliceAck {
        payment_voucher: Some(forged_voucher),
        ..base_ack.clone()
    };
    write_control_msg(&mut send, &ControlMessage::SliceAck(forged_ack))
        .await
        .expect("send forged ack");
    assert!(matches!(
        read_control_msg(&mut recv).await.expect("recv forged refusal"),
        Some(ControlMessage::Error { ref code, .. }) if code == "payment_voucher_invalid"
    ));

    // Confirm zero credit was released: requesting slice 16 MUST still hit credit_limit_exceeded.
    let req_next = RangeRequest {
        start_slice: 16,
        slice_count: 1,
        ..valid_req1
    };
    write_control_msg(&mut send, &ControlMessage::RangeRequest(req_next.clone()))
        .await
        .expect("send next after rejected vouchers");
    assert!(matches!(
        read_control_msg(&mut recv).await.expect("recv credit refusal"),
        Some(ControlMessage::Error { ref code, .. }) if code == "credit_limit_exceeded"
    ));
    let (h_slices, h_bytes, _, h_unpaid) = host.session_snapshot(&session_id).expect("snapshot");
    assert_eq!((h_slices, h_bytes, h_unpaid), (0, 0, 262_144));

    // Legit paid SliceAck releases exact 262,144 bytes of credit.
    let paid_ack = SliceAck {
        payment_voucher: Some(valid_voucher),
        ..base_ack
    };
    write_control_msg(&mut send, &ControlMessage::SliceAck(paid_ack))
        .await
        .expect("send paid ack");
    assert!(matches!(
        read_control_msg(&mut recv).await.expect("recv paid accept"),
        Some(ControlMessage::AckAccepted {
            credit_release_bytes: 262_144,
            ..
        })
    ));

    // Attack 4: Mid-session buyer_nonce mutation MUST be rejected.
    let mutated_nonce_req = RangeRequest {
        buyer_nonce: [0xCC; 16],
        ..req_next
    };
    write_control_msg(&mut send, &ControlMessage::RangeRequest(mutated_nonce_req))
        .await
        .expect("send mutated nonce req");
    assert!(matches!(
        read_control_msg(&mut recv).await.expect("recv nonce refusal"),
        Some(ControlMessage::Error { ref code, .. }) if code == "buyer_nonce_mismatch"
    ));

    // Settle the partial 16-slice session on host.
    write_control_msg(&mut send, &ControlMessage::SettleSession { session_id })
        .await
        .expect("send settle");
    let settled = match read_control_msg(&mut recv).await.expect("recv settled") {
        Some(ControlMessage::SessionSettled(sr)) => sr,
        other => panic!("expected SessionSettled, got {other:?}"),
    };
    assert_eq!(settled.amount, 160);

    // Attack 1B: Inflated Receipt (claiming 32 slices / 320 units after 16 delivered) MUST fail.
    let inflated_receipt = buyer_id
        .sign_receipt_as_buyer(ReceiptBody {
            session_id,
            quote_id: quote.body.quote_id,
            content_id: quote.body.content_id,
            buyer_nonce,
            verified_slices: 32,
            verified_bytes: quote.body.total_bytes,
            verified_range: ByteRange {
                start: 0,
                end: quote.body.total_bytes,
            },
            session_binding_mac: mac1,
            settlement_ref: SettlementRef {
                amount: 320,
                ..settled.clone()
            },
        })
        .expect("sign inflated");
    write_control_msg(
        &mut send,
        &ControlMessage::FinalizeReceipt(inflated_receipt),
    )
    .await
    .expect("send inflated receipt");
    assert!(matches!(
        read_control_msg(&mut recv).await.expect("recv inflated refusal"),
        Some(ControlMessage::Error { ref code, .. }) if code == "receipt_validation_failed"
    ));

    // Positive control: Honest partial receipt matching host SessionAccounting countersigns cleanly.
    let honest_receipt = buyer_id
        .sign_receipt_as_buyer(ReceiptBody {
            session_id,
            quote_id: quote.body.quote_id,
            content_id: quote.body.content_id,
            buyer_nonce,
            verified_slices: 16,
            verified_bytes: 262_144,
            verified_range: ByteRange {
                start: 0,
                end: 262_144,
            },
            session_binding_mac: mac1,
            settlement_ref: settled,
        })
        .expect("sign honest partial receipt");
    write_control_msg(&mut send, &ControlMessage::FinalizeReceipt(honest_receipt))
        .await
        .expect("send honest receipt");
    let countersigned = match read_control_msg(&mut recv)
        .await
        .expect("recv countersigned")
    {
        Some(ControlMessage::ReceiptCountersigned(r)) => r,
        other => panic!("expected ReceiptCountersigned, got {other:?}"),
    };
    assert!(countersigned.host_sig.is_some());
    verify_receipt_offline(
        &quote,
        &countersigned,
        &host.public_key_bytes(),
        &buyer_id.public_key_bytes(),
    )
    .expect("honest partial receipt verifies offline");

    conn.close(0u8.into(), b"done");
    buyer.shutdown().await;
    host.shutdown().await;
}

/// Finding 1 & Counter Ceiling: Valid MAC + voucher claiming more slices than sent OR
/// exceeding signed `total_slices` / `total_bytes` MUST be rejected at `SliceAck` time.
#[tokio::test]
async fn live_adversarial_slice_ack_inflation_and_ceiling_rejected() {
    let raw = make_blob(8 * SLICE_QUANTUM_BYTES);
    let bao_blob = BaoBlob::from_mem_store(raw)
        .await
        .expect("ingest into MemStore");
    let host_id = Ed25519Identity::from_seed([0xC1; 32]);
    let buyer_id = Ed25519Identity::from_seed([0xC2; 32]);
    let pay_to = vec![0x09, 0x09, 0x09, 0x09];

    let host = IrohHost::spawn(
        host_id,
        bao_blob,
        BASE_SEPOLIA_RAIL,
        10,
        pay_to.clone(),
        CreditWindowParams {
            initial_bytes: 262_144,
            max_bytes: 262_144,
        },
        FaultMode::None,
    )
    .await
    .expect("spawn host");
    let buyer = IrohBuyer::bind(buyer_id.clone()).await.expect("bind buyer");
    let quote = host.quote().clone();
    let session_id = [0xE1; 16];
    let buyer_nonce = [0xE2; 16];

    let (conn, mut send, mut recv, exporter) =
        buyer.connect_raw(host.addr()).await.expect("connect");

    // Request only 2 slices (32,768 bytes) out of 8 total.
    let req = RangeRequest {
        session_id,
        quote_id: quote.body.quote_id,
        content_id: quote.body.content_id,
        start_slice: 0,
        slice_count: 2,
        buyer_nonce,
        selected_rail: BASE_SEPOLIA_RAIL.to_owned(),
        buyer_key_id: buyer_id.key_id(),
    };
    write_control_msg(&mut send, &ControlMessage::RangeRequest(req))
        .await
        .expect("send req");
    assert!(matches!(
        read_control_msg(&mut recv).await.expect("accept"),
        Some(ControlMessage::RangeAccepted { .. })
    ));
    let (_ds, mut dr) = conn.accept_bi().await.expect("data stream");
    let _ = read_data_stream_payload(&mut dr).await.expect("read data");

    let mut adapter = TestnetSettlementHook::new(BASE_SEPOLIA_RAIL, pay_to, 10_000, [0xC3; 32]);

    for (inflated_slices, inflated_bytes, inflated_units) in [
        (3u64, 3 * SLICE_QUANTUM_BYTES as u64, 30u128), // > highest_sent_slice (2)
        (16u64, 16 * SLICE_QUANTUM_BYTES as u64, 160u128), // > signed total_slices (8)
    ] {
        let voucher = adapter
            .authorize_voucher(session_id, inflated_units)
            .expect("voucher");
        let mac = compute_slice_ack_mac(
            &exporter,
            &session_id,
            &quote.body.content_id,
            &buyer_nonce,
            inflated_slices,
            inflated_bytes,
            inflated_units,
        );
        let ack = SliceAck {
            session_id,
            content_id: quote.body.content_id,
            cumulative_verified_slices: inflated_slices,
            cumulative_verified_bytes: inflated_bytes,
            cumulative_billable_units: inflated_units,
            session_binding_mac: mac,
            payment_voucher: voucher,
        };
        write_control_msg(&mut send, &ControlMessage::SliceAck(ack))
            .await
            .expect("send inflated ack");
        assert!(matches!(
            read_control_msg(&mut recv).await.expect("recv refusal"),
            Some(ControlMessage::Error { ref code, .. }) if code == "invalid_ack"
        ));
    }

    let snap = host.session_snapshot(&session_id).expect("snapshot");
    assert_eq!((snap.0, snap.1), (0, 0));

    conn.close(0u8.into(), b"done");
    buyer.shutdown().await;
    host.shutdown().await;
}

/// Finding 2: A fresh host instance MUST reject a non-zero `start_slice` on a vacant session_id.
#[tokio::test]
async fn live_adversarial_host_restart_rejects_nonzero_start_slice() {
    let raw = make_blob(8 * SLICE_QUANTUM_BYTES);
    let bao_blob = BaoBlob::from_mem_store(raw)
        .await
        .expect("ingest into MemStore");
    let host_id = Ed25519Identity::from_seed([0xD1; 32]);
    let buyer_id = Ed25519Identity::from_seed([0xD2; 32]);

    let restarted_host = IrohHost::spawn(
        host_id,
        bao_blob,
        BASE_SEPOLIA_RAIL,
        10,
        vec![0x09, 0x09],
        CreditWindowParams {
            initial_bytes: 262_144,
            max_bytes: 262_144,
        },
        FaultMode::None,
    )
    .await
    .expect("spawn restarted host");

    let buyer = IrohBuyer::bind(buyer_id.clone()).await.expect("bind buyer");
    let quote = restarted_host.quote().clone();
    let (conn, mut send, mut recv, _) = buyer
        .connect_raw(restarted_host.addr())
        .await
        .expect("connect");

    let resume_req = RangeRequest {
        session_id: [0xF5; 16],
        quote_id: quote.body.quote_id,
        content_id: quote.body.content_id,
        start_slice: 4, // non-zero on vacant session
        slice_count: 4,
        buyer_nonce: [0xF6; 16],
        selected_rail: BASE_SEPOLIA_RAIL.to_owned(),
        buyer_key_id: buyer_id.key_id(),
    };
    write_control_msg(&mut send, &ControlMessage::RangeRequest(resume_req))
        .await
        .expect("send non-zero resume req");
    assert!(matches!(
        read_control_msg(&mut recv).await.expect("recv refusal"),
        Some(ControlMessage::Error { ref code, .. }) if code == "invalid_range"
    ));

    conn.close(0u8.into(), b"done");
    buyer.shutdown().await;
    restarted_host.shutdown().await;
}

/// Live Adversarial Gate 6B:
/// An expired `Quote` MUST be rejected both by `IrohBuyer` (`verify_quote_live`) and directly
/// by `IrohHost` (`quote_expired`) if a raw peer bypasses client-side quote checks.
#[tokio::test]
async fn live_adversarial_expired_quote_rejected_by_both_buyer_and_host() {
    let raw = make_blob(2 * SLICE_QUANTUM_BYTES);
    let bao_blob = BaoBlob::from_mem_store(raw)
        .await
        .expect("ingest into MemStore");
    let host_id = Ed25519Identity::from_seed([0xB1; 32]);
    let buyer_id = Ed25519Identity::from_seed([0xB2; 32]);

    let host = IrohHost::spawn_with_config(HostConfig {
        identity: host_id,
        quote_id: [0xAE; 16],
        blob: bao_blob,
        rail: BASE_SEPOLIA_RAIL.to_owned(),
        ask_rate_per_slice: 10,
        rate_unit_slices: 1,
        pay_to: vec![0x05; 4],
        credit_window: CreditWindowParams {
            initial_bytes: 262_144,
            max_bytes: 262_144,
        },
        validity: ValidityWindow {
            not_before_ms: 1_000_000,
            not_after_ms: 2_000_000, // strictly in the past
        },
        bind_addr: Some(([127, 0, 0, 1], 0).into()),
        use_relays: false,
        fault: FaultMode::None,
        verifier: None,
        x402_verifier: None,
    })
    .await
    .expect("spawn expired-quote host");

    let buyer = IrohBuyer::bind(buyer_id.clone()).await.expect("bind buyer");
    let mut adapter =
        TestnetSettlementHook::new(BASE_SEPOLIA_RAIL, vec![0x05; 4], 1_000, [0xB3; 32]);

    // 1. Honest buyer fails closed during live quote verification.
    let err = buyer
        .fetch_verified(
            host.addr(),
            &host.public_key_bytes(),
            BASE_SEPOLIA_RAIL,
            [0xD1; 16],
            [0xD2; 16],
            0,
            &mut adapter,
        )
        .await
        .expect_err("buyer must reject expired quote");
    assert!(matches!(
        err,
        NodeError::Market(MarketError::QuoteExpiredOrNotYetValid)
    ));

    // 2. Raw peer bypassing client checks is still refused by host with `quote_expired`.
    let quote = host.quote().clone();
    let (conn, mut send, mut recv, _) = buyer.connect_raw(host.addr()).await.expect("connect raw");
    let req = RangeRequest {
        session_id: [0xD3; 16],
        quote_id: quote.body.quote_id,
        content_id: quote.body.content_id,
        start_slice: 0,
        slice_count: 1,
        buyer_nonce: [0xD4; 16],
        selected_rail: BASE_SEPOLIA_RAIL.to_owned(),
        buyer_key_id: buyer_id.key_id(),
    };
    write_control_msg(&mut send, &ControlMessage::RangeRequest(req))
        .await
        .expect("send expired range req");
    assert!(matches!(
        read_control_msg(&mut recv).await.expect("recv expired refusal"),
        Some(ControlMessage::Error { ref code, .. }) if code == "quote_expired"
    ));

    conn.close(0u8.into(), b"done");
    buyer.shutdown().await;
    host.shutdown().await;
}
