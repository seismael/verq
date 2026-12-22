//! Integration tests verifying disk-backed `BaoBlob::from_file` hash parity against `MemStore`,
//! cross-process crash-and-resume via `IrohBuyer::fetch_verified_to_file` + `.verq.resume`
//! (both v0.1 per-slice and v0.2 scaled sub-cent/GiB pricing), TLS session-hijack resistance
//! across resume, and host-authoritative net settlement.

#![forbid(unsafe_code)]

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use verq_core::{SLICE_QUANTUM_BYTES, compute_scaled_cumulative_units};
use verq_market::{
    CreditWindowParams, Ed25519Identity, ValidityWindow, VerificationBundle, verify_receipt_offline,
};
use verq_node::{
    BASE_SEPOLIA_RAIL, BaoBlob, FaultMode, FetchToFileRequest, HostConfig, IrohBuyer, IrohHost,
    NodeError, TestnetSettlementHook,
};

fn unique_temp_dir(label: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("verq_{label}_{nanos}"));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn live_validity() -> ValidityWindow {
    let now_ms = u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_millis(),
    )
    .expect("u64 ms");
    ValidityWindow {
        not_before_ms: now_ms.saturating_sub(60_000),
        not_after_ms: now_ms.saturating_add(3_600_000),
    }
}

/// Verifies disk-backed `BaoBlob::from_file` root parity with `MemStore`, mid-transfer crash +
/// simulated unverified trailing disk junk truncation, TLS session-hijack rejection on resume,
/// exact single host settlement, and offline `VerificationBundle` + local file rehash checks.
#[tokio::test]
async fn disk_file_hosting_matches_memstore_hash_and_resumes_across_process_crash() {
    const RATE_PER_SLICE: u128 = 50;
    let total_len = 48 * SLICE_QUANTUM_BYTES + 1;
    let mut raw = vec![0u8; total_len];
    for (i, b) in raw.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(37).wrapping_add(5)) & 0xFF) as u8;
    }

    let tmp = unique_temp_dir("disk_resume");
    let src_path = tmp.join("model_weights.bin");
    let out_path = tmp.join("downloaded_model.bin");
    fs::write(&src_path, &raw).expect("write source file");

    let mem_blob = BaoBlob::from_mem_store(raw.clone())
        .await
        .expect("mem blob");
    let file_blob = BaoBlob::from_file(&src_path).expect("file blob");
    assert_eq!(file_blob.iroh_hash(), mem_blob.iroh_hash());
    assert_eq!(file_blob.content_id(), mem_blob.content_id());
    assert_eq!(file_blob.total_bytes(), total_len as u64);
    assert_eq!(file_blob.total_slices(), 49);

    let host_id = Ed25519Identity::from_seed([0x71; 32]);
    let buyer_id = Ed25519Identity::from_seed([0x72; 32]);
    let attacker_id = Ed25519Identity::from_seed([0x79; 32]);
    let pay_to = vec![0xAA, 0xBB];

    let host = IrohHost::spawn(
        host_id,
        file_blob,
        BASE_SEPOLIA_RAIL,
        RATE_PER_SLICE,
        pay_to.clone(),
        CreditWindowParams {
            initial_bytes: 262_144,
            max_bytes: 4_194_304,
        },
        FaultMode::None,
    )
    .await
    .expect("spawn disk-backed host");

    let session_id = [0xD4; 16];
    let buyer_nonce = [0xD5; 16];

    // Process Run #1: download first 16 slices (256 KiB), persist `.verq.resume`, then stop.
    let buyer1 = IrohBuyer::bind(buyer_id.clone())
        .await
        .expect("bind buyer1");
    let mut adapter1 = TestnetSettlementHook::new(
        BASE_SEPOLIA_RAIL,
        pay_to.clone(),
        49 * RATE_PER_SLICE,
        [0x73; 32],
    );
    let pause_res = buyer1
        .fetch_verified_to_file(
            FetchToFileRequest {
                host_addr: host.addr(),
                host_pubkey: host.public_key_bytes(),
                rail: BASE_SEPOLIA_RAIL.to_owned(),
                session_id,
                buyer_nonce,
                output_path: out_path.clone(),
                max_reconnects: 0,
                stop_after_slices: Some(16),
            },
            &mut adapter1,
        )
        .await;
    assert!(matches!(
        pause_res,
        Err(NodeError::StreamSeveredMidSlice { .. })
    ));
    assert_eq!(host.verifier_settlement_tx_count(), 0);
    assert!(IrohBuyer::resume_path_for(&out_path).exists());
    buyer1.shutdown().await;

    // Simulate unverified mid-slice junk left on disk when a process is SIGKILL'd mid-write.
    {
        let mut f = OpenOptions::new()
            .append(true)
            .open(&out_path)
            .expect("open partial");
        f.write_all(&[0xDE; 4096]).expect("append trailing junk");
    }

    // Hijack check: a different TLS buyer identity attempting to resume the checkpoint MUST fail.
    let attacker = IrohBuyer::bind(attacker_id).await.expect("bind attacker");
    let mut attacker_adapter = TestnetSettlementHook::new(
        BASE_SEPOLIA_RAIL,
        pay_to.clone(),
        49 * RATE_PER_SLICE,
        [0x73; 32],
    );
    let hijack_err = attacker
        .fetch_verified_to_file(
            FetchToFileRequest {
                host_addr: host.addr(),
                host_pubkey: host.public_key_bytes(),
                rail: BASE_SEPOLIA_RAIL.to_owned(),
                session_id: [0x00; 16],
                buyer_nonce: [0x00; 16],
                output_path: out_path.clone(),
                max_reconnects: 0,
                stop_after_slices: None,
            },
            &mut attacker_adapter,
        )
        .await
        .expect_err("different TLS buyer identity must not hijack .verq.resume session");
    assert!(matches!(
        hijack_err,
        NodeError::RemoteError { ref code, .. } if code == "buyer_identity_mismatch"
    ));
    assert!(IrohBuyer::resume_path_for(&out_path).exists());
    attacker.shutdown().await;

    // Process Run #2: brand-new IrohBuyer (same identity) resumes from `.verq.resume`,
    // truncates trailing junk, finishes remaining 33 slices, settles once on host, and cleans up.
    let buyer2 = IrohBuyer::bind(buyer_id).await.expect("bind buyer2");
    let mut adapter2 =
        TestnetSettlementHook::new(BASE_SEPOLIA_RAIL, pay_to, 49 * RATE_PER_SLICE, [0x73; 32]);
    let outcome = buyer2
        .fetch_verified_to_file(
            FetchToFileRequest {
                host_addr: host.addr(),
                host_pubkey: host.public_key_bytes(),
                rail: BASE_SEPOLIA_RAIL.to_owned(),
                session_id: [0x00; 16], // overridden by `.verq.resume`
                buyer_nonce: [0x00; 16],
                output_path: out_path.clone(),
                max_reconnects: 2,
                stop_after_slices: None,
            },
            &mut adapter2,
        )
        .await
        .expect("resumed disk fetch must succeed");

    assert_eq!(outcome.resumed_from_bytes, 16 * SLICE_QUANTUM_BYTES as u64);
    assert_eq!(outcome.total_bytes, total_len as u64);
    assert_eq!(outcome.quote.body.total_bytes, total_len as u64);
    assert_eq!(outcome.receipt.body.verified_bytes, total_len as u64);
    assert_eq!(outcome.receipt.body.verified_slices, 49);
    assert_eq!(
        outcome.receipt.body.settlement_ref.amount,
        49 * RATE_PER_SLICE
    );
    assert_eq!(host.verifier_settlement_tx_count(), 1);
    assert!(!IrohBuyer::resume_path_for(&out_path).exists());

    let downloaded = fs::read(&out_path).expect("read downloaded file");
    assert_eq!(downloaded, raw);

    let bundle = outcome
        .into_verification_bundle(host.public_key_bytes(), buyer2.public_key_bytes())
        .expect("bundle");
    let bundle_bytes = bundle.encode_canonical().expect("encode bundle");
    let decoded = VerificationBundle::decode_canonical(&bundle_bytes).expect("decode bundle");
    assert_eq!(decoded, bundle);

    verify_receipt_offline(
        &outcome.quote,
        &outcome.receipt,
        &host.public_key_bytes(),
        &buyer2.public_key_bytes(),
    )
    .expect("offline verify");
    assert_eq!(
        BaoBlob::from_file(&out_path)
            .expect("rehash downloaded")
            .content_id(),
        outcome.receipt.body.content_id
    );

    buyer2.shutdown().await;
    host.shutdown().await;
    let _ = fs::remove_dir_all(&tmp);
}

/// Verifies v0.2 scaled sub-cent/GiB pricing (`$0.02/GiB` = `20_000 / 65_536` slices) persists
/// `rate_unit_slices` inside `.verq.resume` and resumes across a process crash with zero drift.
#[tokio::test]
async fn disk_resume_preserves_v02_scaled_subcent_pricing_with_zero_drift() {
    const ASK_RATE: u128 = 20_000;
    const DENOM: u64 = 65_536;
    let total_len = 48 * SLICE_QUANTUM_BYTES + 1; // 49 slices -> ceil(49 * 20_000 / 65_536) = 15 units
    let expected_units = compute_scaled_cumulative_units(49, ASK_RATE, DENOM);
    assert_eq!(expected_units, 15);

    let raw: Vec<u8> = (0..total_len)
        .map(|i| ((i.wrapping_mul(17).wrapping_add(9)) & 0xFF) as u8)
        .collect();

    let tmp = unique_temp_dir("disk_resume_v02");
    let src_path = tmp.join("v02_weights.bin");
    let out_path = tmp.join("v02_downloaded.bin");
    fs::write(&src_path, &raw).expect("write source");

    let blob = BaoBlob::from_file(&src_path).expect("index disk blob");
    let host_id = Ed25519Identity::from_seed([0x74; 32]);
    let buyer_id = Ed25519Identity::from_seed([0x75; 32]);
    let pay_to = vec![0xCC, 0xDD];

    let host = IrohHost::spawn_with_config(HostConfig {
        identity: host_id,
        quote_id: [0xA8; 16],
        blob,
        rail: BASE_SEPOLIA_RAIL.to_owned(),
        ask_rate_per_slice: ASK_RATE,
        rate_unit_slices: DENOM,
        pay_to: pay_to.clone(),
        credit_window: CreditWindowParams {
            initial_bytes: 262_144,
            max_bytes: 4_194_304,
        },
        validity: live_validity(),
        bind_addr: Some(([127, 0, 0, 1], 0).into()),
        use_relays: false,
        fault: FaultMode::None,
        verifier: None,
        x402_verifier: None,
    })
    .await
    .expect("spawn v0.2 scaled host");

    assert_eq!(host.quote().body.version, 2);

    // Pause at 16 slices (5 atomic units).
    let buyer1 = IrohBuyer::bind(buyer_id.clone())
        .await
        .expect("bind buyer1");
    let mut adapter1 = TestnetSettlementHook::new(
        BASE_SEPOLIA_RAIL,
        pay_to.clone(),
        expected_units,
        [0x76; 32],
    );
    let pause_res = buyer1
        .fetch_verified_to_file(
            FetchToFileRequest {
                host_addr: host.addr(),
                host_pubkey: host.public_key_bytes(),
                rail: BASE_SEPOLIA_RAIL.to_owned(),
                session_id: [0xD6; 16],
                buyer_nonce: [0xD7; 16],
                output_path: out_path.clone(),
                max_reconnects: 0,
                stop_after_slices: Some(16),
            },
            &mut adapter1,
        )
        .await;
    assert!(matches!(
        pause_res,
        Err(NodeError::StreamSeveredMidSlice { .. })
    ));
    buyer1.shutdown().await;

    // Resume and settle to exact 15 atomic units.
    let buyer2 = IrohBuyer::bind(buyer_id).await.expect("bind buyer2");
    let mut adapter2 =
        TestnetSettlementHook::new(BASE_SEPOLIA_RAIL, pay_to, expected_units, [0x76; 32]);
    let outcome = buyer2
        .fetch_verified_to_file(
            FetchToFileRequest {
                host_addr: host.addr(),
                host_pubkey: host.public_key_bytes(),
                rail: BASE_SEPOLIA_RAIL.to_owned(),
                session_id: [0x00; 16],
                buyer_nonce: [0x00; 16],
                output_path: out_path.clone(),
                max_reconnects: 2,
                stop_after_slices: None,
            },
            &mut adapter2,
        )
        .await
        .expect("v0.2 resumed disk fetch must succeed");

    assert_eq!(outcome.resumed_from_bytes, 16 * SLICE_QUANTUM_BYTES as u64);
    assert_eq!(outcome.receipt.body.verified_slices, 49);
    assert_eq!(outcome.receipt.body.settlement_ref.amount, expected_units);
    assert_eq!(host.verifier_settlement_tx_count(), 1);
    assert_eq!(fs::read(&out_path).expect("read out"), raw);

    verify_receipt_offline(
        &outcome.quote,
        &outcome.receipt,
        &host.public_key_bytes(),
        &buyer2.public_key_bytes(),
    )
    .expect("v0.2 offline verification must pass");

    buyer2.shutdown().await;
    host.shutdown().await;
    let _ = fs::remove_dir_all(&tmp);
}
