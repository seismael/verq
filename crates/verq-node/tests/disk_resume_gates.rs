//! Integration tests verifying disk-backed `BaoBlob::from_file` hash parity against `MemStore`
//! and cross-process crash-and-resume via `IrohBuyer::fetch_verified_to_file` + `.verq.resume`.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use verq_core::SLICE_QUANTUM_BYTES;
use verq_market::{
    CreditWindowParams, Ed25519Identity, SettlementAdapter, VerificationBundle,
    verify_receipt_offline,
};
use verq_node::{
    BaoBlob, FaultMode, FetchToFileRequest, IrohBuyer, IrohHost, TestnetSettlementHook,
};

const RAIL_BASE_SEPOLIA_USDC: &str = "x402:eip155:84532:USDC";

fn unique_temp_dir(label: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("verq_{label}_{nanos}"));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[tokio::test]
async fn disk_file_hosting_matches_memstore_hash_and_resumes_across_process_crash() {
    const RATE_PER_SLICE: u128 = 50;
    // 48 full slices (768 KiB) + 1-byte trailing slice = 49 slices.
    let total_len = 48 * SLICE_QUANTUM_BYTES + 1;
    let mut raw = vec![0u8; total_len];
    for (i, b) in raw.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(37).wrapping_add(5)) & 0xFF) as u8;
    }

    let tmp = unique_temp_dir("disk_resume");
    let src_path = tmp.join("model_weights.bin");
    let out_path = tmp.join("downloaded_model.bin");
    fs::write(&src_path, &raw).expect("write source file");

    // 1. Verify disk-backed BaoBlob::from_file root hash is bit-for-bit identical to MemStore.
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
    let host = IrohHost::spawn(
        host_id,
        file_blob,
        RAIL_BASE_SEPOLIA_USDC,
        RATE_PER_SLICE,
        vec![0xAA, 0xBB],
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

    // 2. Process Run #1: download first 16 slices (256 KiB), persist `.verq.resume`, then stop.
    let buyer1 = IrohBuyer::bind(buyer_id.clone())
        .await
        .expect("bind buyer1");
    let mut adapter1 = TestnetSettlementHook::new(
        RAIL_BASE_SEPOLIA_USDC,
        vec![0xAA, 0xBB],
        49 * RATE_PER_SLICE,
        [0x73; 32],
    );
    let pause_res = buyer1
        .fetch_verified_to_file(
            FetchToFileRequest {
                host_addr: host.addr(),
                host_pubkey: host.public_key_bytes(),
                rail: RAIL_BASE_SEPOLIA_USDC.to_owned(),
                session_id,
                buyer_nonce,
                output_path: out_path.clone(),
                max_reconnects: 0,
                stop_after_slices: Some(16),
            },
            &mut adapter1,
        )
        .await;
    assert!(pause_res.is_err());
    assert_eq!(adapter1.settlement_tx_count(), 0);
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

    // 3. Process Run #2: brand-new IrohBuyer resumes from `.verq.resume`, truncates trailing junk,
    // finishes the remaining 33 slices (including 1-byte tail), settles once net, and cleans up.
    let buyer2 = IrohBuyer::bind(buyer_id.clone())
        .await
        .expect("bind buyer2");
    let mut adapter2 = TestnetSettlementHook::new(
        RAIL_BASE_SEPOLIA_USDC,
        vec![0xAA, 0xBB],
        49 * RATE_PER_SLICE,
        [0x73; 32],
    );
    let outcome = buyer2
        .fetch_verified_to_file(
            FetchToFileRequest {
                host_addr: host.addr(),
                host_pubkey: host.public_key_bytes(),
                rail: RAIL_BASE_SEPOLIA_USDC.to_owned(),
                session_id: [0x00; 16], // overridden by `.verq.resume` session_id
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
    assert_eq!(outcome.receipt.body.verified_bytes, total_len as u64);
    assert_eq!(outcome.receipt.body.verified_slices, 49);
    assert_eq!(
        outcome.receipt.body.settlement_ref.amount,
        49 * RATE_PER_SLICE
    );
    assert_eq!(adapter2.settlement_tx_count(), 1);
    assert!(!IrohBuyer::resume_path_for(&out_path).exists());

    let downloaded = fs::read(&out_path).expect("read downloaded file");
    assert_eq!(downloaded, raw);

    // 4. Verify VerificationBundle canonical roundtrip + offline Quote/Receipt + disk hash check.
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
