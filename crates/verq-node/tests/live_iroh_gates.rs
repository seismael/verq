//! Week 2 live `iroh 1.7` + `iroh-blobs 0.105` QUIC integration tests covering all 5 Gates:
//! 1. Shared single-connection TLS exporter secret + `iroh_blobs::Hash` parity + verify-before-ack.
//! 2. Corrupt slice 0 AND corrupt final 1-byte partial slice over live QUIC abort with zero ack.
//! 3. Active credit refusal (`credit_limit_exceeded`) + reconnect credit-reset exploit blocked over live QUIC.
//! 4. Real QUIC `conn.close(...)` hard kill mid-slice + reconnect with fresh exporter + exact resume.
//! 5. Live QUIC testnet-voucher settlement + `vectors/gate5_live_iroh_bundle.cbor` export for Python `cbor2`.

use std::fs;
use std::path::Path;

use verq_core::SLICE_QUANTUM_BYTES;
use verq_market::{
    CreditWindowParams, Ed25519Identity, RangeRequest, SettlementAdapter, verify_receipt_offline,
};
use verq_node::wire::{
    ControlMessage, read_control_msg, read_data_stream_payload, write_control_msg,
};
use verq_node::{BaoBlob, FaultMode, IrohBuyer, IrohHost, NodeError, TestnetSettlementHook};

const RAIL_BASE_SEPOLIA_USDC: &str = "x402:eip155:84532:USDC";

fn make_blob(len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    for (i, b) in out.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(29).wrapping_add(13)) & 0xFF) as u8;
    }
    out
}

/// Live Gate 1 + Gate 5: Shared `Connection::export_keying_material()` on one QUIC connection,
/// `iroh_blobs::Hash` (`MemStore`) root parity, exact 1-byte tail accounting, single net settlement,
/// and `vectors/gate5_live_iroh_bundle.cbor` export for independent Python `cbor2` verification.
#[tokio::test]
async fn live_gate1_and_gate5_single_conn_exporter_and_python_bundle() {
    const RATE_PER_SLICE: u128 = 50;
    // 64 full slices (1 MiB) + 1-byte trailing slice = 65 slices.
    let raw = make_blob(64 * SLICE_QUANTUM_BYTES + 1);
    let bao_blob = BaoBlob::from_mem_store(raw.clone())
        .await
        .expect("ingest into iroh-blobs MemStore");

    let host_id = Ed25519Identity::from_seed([0x31; 32]);
    let buyer_id = Ed25519Identity::from_seed([0x32; 32]);

    let host = IrohHost::spawn(
        host_id.clone(),
        bao_blob.clone(),
        RAIL_BASE_SEPOLIA_USDC,
        RATE_PER_SLICE,
        vec![0xBA, 0x5E, 0x5E, 0x90],
        CreditWindowParams {
            initial_bytes: 262_144,
            max_bytes: 4_194_304,
        },
        FaultMode::None,
    )
    .await
    .expect("spawn live iroh host");

    let buyer = IrohBuyer::bind(buyer_id.clone())
        .await
        .expect("bind live iroh buyer");
    let mut adapter = TestnetSettlementHook::new(
        RAIL_BASE_SEPOLIA_USDC,
        vec![0xBA, 0x5E, 0x5E, 0x90],
        65 * RATE_PER_SLICE,
        [0x33; 32],
    );

    let session_id = [0xF1; 16];
    let outcome = buyer
        .fetch_verified(
            host.addr(),
            &host.public_key_bytes(),
            RAIL_BASE_SEPOLIA_USDC,
            session_id,
            [0xF2; 16],
            0,
            &mut adapter,
        )
        .await
        .expect("live verified transfer must succeed");

    // Both endpoints derived the exact same TLS exporter secret on the single QUIC connection.
    assert_eq!(outcome.exporter_secrets_used.len(), 1);
    assert_eq!(
        host.last_exporter_secret(),
        Some(outcome.exporter_secrets_used[0])
    );

    // Exact partial-slice verification & single net settlement tx.
    assert_eq!(outcome.verified_bytes, raw);
    assert_eq!(outcome.receipt.body.verified_bytes, raw.len() as u64);
    assert_eq!(outcome.receipt.body.verified_slices, 65);
    assert_eq!(
        outcome.receipt.body.settlement_ref.amount,
        65 * RATE_PER_SLICE
    );
    assert_eq!(adapter.settlement_tx_count(), 1);
    assert!(adapter.voucher_updates() >= 2);
    assert_eq!(outcome.reconnect_count, 0);

    // Host released exact unpadded bytes on the final AIMD batch (16 full slices + 1-byte tail = 262,145, never 278,528).
    let (h_slices, h_bytes, h_last_release, h_unpaid) = host
        .session_snapshot(&session_id)
        .expect("host session snapshot");
    assert_eq!(h_slices, 65);
    assert_eq!(h_bytes, raw.len() as u64);
    assert_eq!(h_last_release, 16 * SLICE_QUANTUM_BYTES as u64 + 1);
    assert_eq!(h_unpaid, 0);

    // Offline Quote + Receipt verification in Rust.
    verify_receipt_offline(
        &outcome.quote,
        &outcome.receipt,
        &host.public_key_bytes(),
        &buyer.public_key_bytes(),
    )
    .expect("offline receipt verification must pass");

    // Emit live QUIC Gate 5 vector for `python conformance/python/verify_receipt.py`.
    let bundle = outcome
        .into_verification_bundle(host.public_key_bytes(), buyer.public_key_bytes())
        .expect("build verification bundle");
    let out_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors");
    fs::create_dir_all(&out_dir).expect("create vectors dir");
    fs::write(
        out_dir.join("gate5_live_iroh_bundle.cbor"),
        bundle.encode_canonical().expect("encode bundle"),
    )
    .expect("write live gate5 bundle");

    buyer.shutdown().await;
    host.shutdown().await;
}

/// Live Gate 2A & 2B: Corrupt slice 0 AND corrupt final 1-byte partial slice over real QUIC
/// abort with zero ack/voucher advancement for the corrupted range.
#[tokio::test]
async fn live_gate2_corrupt_slice_zero_and_corrupt_final_tail_abort_with_zero_ack() {
    // 16 full slices (256 KiB) + 1-byte trailing slice = 17 slices.
    let raw = make_blob(16 * SLICE_QUANTUM_BYTES + 1);
    let bao_blob = BaoBlob::from_mem_store(raw)
        .await
        .expect("ingest into MemStore");

    for (target_slice, expected_vouchers) in [(0u64, 0u64), (16u64, 1u64)] {
        let host_id = Ed25519Identity::from_seed([0x41; 32]);
        let buyer_id = Ed25519Identity::from_seed([0x42; 32]);
        let host = IrohHost::spawn(
            host_id,
            bao_blob.clone(),
            RAIL_BASE_SEPOLIA_USDC,
            25,
            vec![0x01],
            CreditWindowParams {
                initial_bytes: 262_144,
                max_bytes: 4_194_304,
            },
            FaultMode::CorruptBatchContainingSlice(target_slice),
        )
        .await
        .expect("spawn corrupt host");

        let buyer = IrohBuyer::bind(buyer_id).await.expect("bind buyer");
        let mut adapter =
            TestnetSettlementHook::new(RAIL_BASE_SEPOLIA_USDC, vec![0x01], 10_000, [0x43; 32]);

        let session_id = [target_slice as u8 + 1; 16];
        let err = buyer
            .fetch_verified(
                host.addr(),
                &host.public_key_bytes(),
                RAIL_BASE_SEPOLIA_USDC,
                session_id,
                [0x44; 16],
                0,
                &mut adapter,
            )
            .await
            .expect_err("corrupted Bao range must fail verification");

        assert!(matches!(err, NodeError::BaoVerificationFailed { .. }));
        assert_eq!(adapter.voucher_updates(), expected_vouchers);
        assert_eq!(adapter.settlement_tx_count(), 0);

        if target_slice == 0 {
            let (h_slices, h_bytes, _, _) =
                host.session_snapshot(&session_id).expect("session exists");
            assert_eq!(h_slices, 0);
            assert_eq!(h_bytes, 0);
        } else {
            let (h_slices, h_bytes, _, _) =
                host.session_snapshot(&session_id).expect("session exists");
            assert_eq!(h_slices, 16);
            assert_eq!(h_bytes, 16 * SLICE_QUANTUM_BYTES as u64);
        }

        buyer.shutdown().await;
        host.shutdown().await;
    }
}

/// Live Gate 3 + Reconnect Credit-Reset Regression:
/// 1. Buyer drains the 256 KiB credit window over live QUIC without sending SliceAck.
/// 2. Host actively refuses slice 16 with `credit_limit_exceeded`.
/// 3. Buyer hard-closes QUIC, reconnects on a brand-new connection, and requests slices 16..32.
/// 4. Host STILL actively refuses with `credit_limit_exceeded` (reconnect does NOT reset debt).
#[tokio::test]
async fn live_gate3_active_credit_refusal_and_reconnect_cannot_reset_debt() {
    let raw = make_blob(32 * SLICE_QUANTUM_BYTES);
    let bao_blob = BaoBlob::from_mem_store(raw)
        .await
        .expect("ingest into MemStore");
    let host_id = Ed25519Identity::from_seed([0x51; 32]);
    let buyer_id = Ed25519Identity::from_seed([0x52; 32]);

    let host = IrohHost::spawn(
        host_id,
        bao_blob,
        RAIL_BASE_SEPOLIA_USDC,
        10,
        vec![0x02],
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
    let session_id = [0x55; 16];

    // Connection 1: pull 16 slices (256 KiB) and intentionally withhold SliceAck.
    let (conn1, mut send1, mut recv1, _) =
        buyer.connect_raw(host.addr()).await.expect("connect conn1");
    let req1 = RangeRequest {
        session_id,
        quote_id: quote.body.quote_id,
        content_id: quote.body.content_id,
        start_slice: 0,
        slice_count: 16,
        buyer_nonce: [0x56; 16],
        selected_rail: RAIL_BASE_SEPOLIA_USDC.to_owned(),
        buyer_key_id: buyer_id.key_id(),
    };
    write_control_msg(&mut send1, &ControlMessage::RangeRequest(req1.clone()))
        .await
        .expect("send req1");
    assert!(matches!(
        read_control_msg(&mut recv1).await.expect("recv"),
        Some(ControlMessage::RangeAccepted { .. })
    ));
    let (_ds, mut dr) = conn1.accept_bi().await.expect("accept data stream 1");
    let _ = read_data_stream_payload(&mut dr)
        .await
        .expect("read data 1");

    // Request slice 16 without acking -> Host MUST actively refuse with credit_limit_exceeded.
    let req2 = RangeRequest {
        start_slice: 16,
        slice_count: 1,
        ..req1.clone()
    };
    write_control_msg(&mut send1, &ControlMessage::RangeRequest(req2.clone()))
        .await
        .expect("send req2");
    assert!(matches!(
        read_control_msg(&mut recv1).await.expect("recv refusal 1"),
        Some(ControlMessage::Error { ref code, .. }) if code == "credit_limit_exceeded"
    ));

    // Hard-close Connection 1 and reconnect on Connection 2 to attempt the credit-reset exploit.
    conn1.close(9u8.into(), b"exploit_reconnect");
    let (conn2, mut send2, mut recv2, _) =
        buyer.connect_raw(host.addr()).await.expect("connect conn2");
    write_control_msg(&mut send2, &ControlMessage::RangeRequest(req2))
        .await
        .expect("send req2 on conn2");
    assert!(matches!(
        read_control_msg(&mut recv2).await.expect("recv refusal 2"),
        Some(ControlMessage::Error { ref code, .. }) if code == "credit_limit_exceeded"
    ));

    conn2.close(0u8.into(), b"done");
    buyer.shutdown().await;
    host.shutdown().await;
}

/// Live Gate 4: Real QUIC `conn.close(...)` hard kill mid-slice (after 8 KiB) on a non-aligned
/// blob (`2 MiB + 1 B` by default, or `64 MiB + 1 B` when `VERQ_LARGE_BLOB_BYTES=67108865` is set).
#[tokio::test]
async fn live_gate4_real_quic_hard_kill_mid_slice_and_exact_resume() {
    const RATE_PER_SLICE: u128 = 50;
    let total_bytes: usize = std::env::var("VERQ_LARGE_BLOB_BYTES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2 * 1024 * 1024 + 1); // 128 full slices + 1-byte trailing slice = 129 slices
    let raw = make_blob(total_bytes);
    let bao_blob = BaoBlob::from_mem_store(raw.clone())
        .await
        .expect("ingest into MemStore");
    let total_slices = bao_blob.total_slices();
    let kill_slice = total_slices / 2;

    let host_id = Ed25519Identity::from_seed([0x61; 32]);
    let buyer_id = Ed25519Identity::from_seed([0x62; 32]);

    let host = IrohHost::spawn(
        host_id,
        bao_blob,
        RAIL_BASE_SEPOLIA_USDC,
        RATE_PER_SLICE,
        vec![0x03],
        CreditWindowParams {
            initial_bytes: 262_144,
            max_bytes: 4_194_304,
        },
        FaultMode::HardKillMidSliceOnce {
            target_slice: kill_slice,
            truncate_bytes: 8_192,
        },
    )
    .await
    .expect("spawn kill-injecting host");

    let buyer = IrohBuyer::bind(buyer_id).await.expect("bind buyer");
    let mut adapter = TestnetSettlementHook::new(
        RAIL_BASE_SEPOLIA_USDC,
        vec![0x03],
        (total_slices as u128) * RATE_PER_SLICE,
        [0x63; 32],
    );

    let session_id = [0x66; 16];
    let outcome = buyer
        .fetch_verified(
            host.addr(),
            &host.public_key_bytes(),
            RAIL_BASE_SEPOLIA_USDC,
            session_id,
            [0x67; 16],
            2,
            &mut adapter,
        )
        .await
        .expect("buyer must recover cleanly from real QUIC hard kill mid-slice");

    assert_eq!(outcome.reconnect_count, 1);
    assert_eq!(outcome.exporter_secrets_used.len(), 2);
    assert_ne!(
        outcome.exporter_secrets_used[0],
        outcome.exporter_secrets_used[1]
    );

    assert_eq!(outcome.verified_bytes, raw);
    assert_eq!(outcome.receipt.body.verified_bytes, total_bytes as u64);
    assert_eq!(outcome.receipt.body.verified_slices, total_slices);
    assert_eq!(
        outcome.receipt.body.settlement_ref.amount,
        (total_slices as u128) * RATE_PER_SLICE
    );
    assert_eq!(adapter.settlement_tx_count(), 1);

    verify_receipt_offline(
        &outcome.quote,
        &outcome.receipt,
        &host.public_key_bytes(),
        &buyer.public_key_bytes(),
    )
    .expect("offline receipt verification after live reconnect must pass");

    buyer.shutdown().await;
    host.shutdown().await;
}
