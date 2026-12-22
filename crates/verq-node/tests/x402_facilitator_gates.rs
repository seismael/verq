//! End-to-end host-verified Base Sepolia x402 v2 HTTP facilitator integration tests:
//! 1. Live `iroh` QUIC disk transfer where buyer attaches cumulative EIP-3009 vouchers on
//!    `SliceAck` and **host** verifies them locally before releasing credit, then executes
//!    one net `POST /verify` + `POST /settle` and emits `vectors/gate5_x402_sepolia_bundle.cbor`.
//! 2. Facilitator rejection (`insufficient_funds`) fails closed with zero host settlement & no receipt.
//! 3. Buyer ghosting at 50%: buyer disconnects without finalizing, and **host** unilaterally
//!    calls `settle_session_unilaterally(&session_id)` to settle the exact 50% delivered on-chain.

#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use verq_core::SLICE_QUANTUM_BYTES;
use verq_market::{CreditWindowParams, Ed25519Identity, ValidityWindow, verify_receipt_offline};
use verq_node::{
    BASE_SEPOLIA_CHAIN_ID, BASE_SEPOLIA_RAIL, BASE_SEPOLIA_USDC_ASSET, BASE_SEPOLIA_USDC_NAME,
    BaoBlob, FaultMode, FetchToFileRequest, HostConfig, IrohBuyer, IrohHost, NodeError,
    USDC_EIP712_VERSION, X402BuyerConfig, X402BuyerVoucherAdapter, X402HostConfig,
    X402HostVerifier, X402SettleRequest, X402SettleResponse, X402VerifyResponse,
    compute_eip3009_signing_digest, format_eip55_address, parse_evm_address,
    recover_eip3009_signer,
};

struct MockFacilitatorState {
    expected_pay_to: [u8; 20],
    expected_payer: [u8; 20],
    tx_hash_to_return: [u8; 32],
    reject_settle: bool,
    verify_calls: AtomicU64,
    settle_calls: AtomicU64,
    last_settled_amount: AtomicU64,
}

async fn spawn_mock_x402_facilitator(
    state: Arc<MockFacilitatorState>,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock facilitator");
    let addr = listener.local_addr().expect("local addr");
    let base_url = format!("http://{addr}");

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let Some((path, body)) = read_http_post(&mut stream).await else {
                    return;
                };

                let Ok(req) = serde_json::from_slice::<X402SettleRequest>(&body) else {
                    write_http_json(
                        &mut stream,
                        "400 Bad Request",
                        r#"{"error":"invalid x402 v2 JSON"}"#,
                    )
                    .await;
                    return;
                };

                let validated_amount = match validate_eip3009_request(&st, &req) {
                    Ok(v) => v,
                    Err(reason) => {
                        if path == "/verify" {
                            let resp = X402VerifyResponse {
                                is_valid: false,
                                invalid_reason: Some(reason),
                                payer: None,
                            };
                            let json = serde_json::to_string(&resp).expect("json");
                            write_http_json(&mut stream, "200 OK", &json).await;
                        } else {
                            let resp = X402SettleResponse {
                                success: false,
                                transaction: None,
                                network: Some("eip155:84532".to_owned()),
                                payer: None,
                                error_reason: Some(reason),
                            };
                            let json = serde_json::to_string(&resp).expect("json");
                            write_http_json(&mut stream, "200 OK", &json).await;
                        }
                        return;
                    }
                };

                if path == "/verify" {
                    st.verify_calls.fetch_add(1, Ordering::SeqCst);
                    let resp = X402VerifyResponse {
                        is_valid: true,
                        invalid_reason: None,
                        payer: Some(format_eip55_address(&st.expected_payer)),
                    };
                    let json = serde_json::to_string(&resp).expect("json");
                    write_http_json(&mut stream, "200 OK", &json).await;
                } else if path == "/settle" {
                    st.settle_calls.fetch_add(1, Ordering::SeqCst);
                    let resp = if st.reject_settle {
                        X402SettleResponse {
                            success: false,
                            transaction: None,
                            network: Some("eip155:84532".to_owned()),
                            payer: Some(format_eip55_address(&st.expected_payer)),
                            error_reason: Some("insufficient_funds".to_owned()),
                        }
                    } else {
                        st.last_settled_amount
                            .store(validated_amount as u64, Ordering::SeqCst);
                        X402SettleResponse {
                            success: true,
                            transaction: Some(format!("0x{}", hex::encode(st.tx_hash_to_return))),
                            network: Some("eip155:84532".to_owned()),
                            payer: Some(format_eip55_address(&st.expected_payer)),
                            error_reason: None,
                        }
                    };
                    let json = serde_json::to_string(&resp).expect("json");
                    write_http_json(&mut stream, "200 OK", &json).await;
                } else {
                    write_http_json(&mut stream, "404 Not Found", r#"{"error":"not found"}"#).await;
                }
            });
        }
    });

    (base_url, handle)
}

fn validate_eip3009_request(
    st: &MockFacilitatorState,
    req: &X402SettleRequest,
) -> Result<u128, String> {
    if req.x402_version != 2 || req.payment_payload.x402_version != 2 {
        return Err("expected x402Version == 2".to_owned());
    }
    if req.payment_payload.accepted != req.payment_requirements {
        return Err("accepted does not match paymentRequirements".to_owned());
    }
    if req.payment_requirements.scheme != "exact"
        || req.payment_requirements.network != "eip155:84532"
        || req.payment_requirements.asset != BASE_SEPOLIA_USDC_ASSET
    {
        return Err("unexpected scheme/network/asset".to_owned());
    }

    let auth = &req.payment_payload.payload.authorization;
    let from = parse_evm_address(&auth.from).map_err(|e| e.to_string())?;
    let to = parse_evm_address(&auth.to).map_err(|e| e.to_string())?;
    if to != st.expected_pay_to {
        return Err("authorization.to mismatch".to_owned());
    }
    if auth.value != req.payment_requirements.amount {
        return Err("authorization.value != paymentRequirements.amount".to_owned());
    }
    let value = auth.value.parse::<u128>().map_err(|e| e.to_string())?;
    let valid_after = auth.valid_after.parse::<u64>().map_err(|e| e.to_string())?;
    let valid_before = auth
        .valid_before
        .parse::<u64>()
        .map_err(|e| e.to_string())?;
    let nonce_vec = hex::decode(auth.nonce.strip_prefix("0x").unwrap_or(&auth.nonce))
        .map_err(|e| e.to_string())?;
    let nonce: [u8; 32] = nonce_vec
        .try_into()
        .map_err(|_| "nonce must be 32 bytes".to_owned())?;

    let asset_addr = parse_evm_address(BASE_SEPOLIA_USDC_ASSET).expect("asset");
    let digest = compute_eip3009_signing_digest(
        BASE_SEPOLIA_USDC_NAME,
        USDC_EIP712_VERSION,
        BASE_SEPOLIA_CHAIN_ID,
        &asset_addr,
        &from,
        &to,
        value,
        valid_after,
        valid_before,
        &nonce,
    );
    let recovered = recover_eip3009_signer(&digest, &req.payment_payload.payload.signature)
        .map_err(|e| e.to_string())?;
    if recovered != from || recovered != st.expected_payer {
        return Err("EIP-3009 signature recovery mismatch".to_owned());
    }
    Ok(value)
}

async fn read_http_post(stream: &mut tokio::net::TcpStream) -> Option<(String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };

    let header_str = std::str::from_utf8(&buf[..header_end]).ok()?;
    let first_line = header_str.lines().next()?;
    let path = first_line.split_whitespace().nth(1)?.to_owned();
    let mut content_len: usize = 0;
    for line in header_str.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            content_len = v.trim().parse().ok()?;
        }
    }

    while buf.len() < header_end + content_len {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    if buf.len() < header_end + content_len {
        return None;
    }
    Some((path, buf[header_end..header_end + content_len].to_vec()))
}

async fn write_http_json(stream: &mut tokio::net::TcpStream, status: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.shutdown().await;
}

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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_iroh_transfer_settles_on_host_via_x402_v2_facilitator_and_emits_python_bundle() {
    const RATE_PER_SLICE: u128 = 100;
    let total_len = 32 * SLICE_QUANTUM_BYTES + 1; // 33 slices -> 3,300 atomic USDC units
    let mut raw = vec![0u8; total_len];
    for (i, b) in raw.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(41).wrapping_add(3)) & 0xFF) as u8;
    }

    let tmp = unique_temp_dir("x402_host_settle");
    let src_path = tmp.join("weights.gguf");
    let out_path = tmp.join("fetched_weights.gguf");
    fs::write(&src_path, &raw).expect("write source");

    let pay_to = parse_evm_address("0x209693Bc6afc0C5328bA36FaF03C514EF312287C").expect("pay_to");
    let payer_priv_key = [0x5A; 32];
    let mut buyer_adapter = X402BuyerVoucherAdapter::new(
        X402BuyerConfig::base_sepolia(pay_to, 33 * RATE_PER_SLICE, payer_priv_key)
            .expect("buyer cfg"),
    )
    .expect("buyer adapter");
    let simulated_live_tx_hash = [0xAB; 32];

    let fac_state = Arc::new(MockFacilitatorState {
        expected_pay_to: pay_to,
        expected_payer: buyer_adapter.payer_address(),
        tx_hash_to_return: simulated_live_tx_hash,
        reject_settle: false,
        verify_calls: AtomicU64::new(0),
        settle_calls: AtomicU64::new(0),
        last_settled_amount: AtomicU64::new(0),
    });
    let (fac_url, fac_task) = spawn_mock_x402_facilitator(Arc::clone(&fac_state)).await;

    let blob = BaoBlob::from_file(&src_path).expect("index disk blob");
    let host_id = Ed25519Identity::from_seed([0x81; 32]);
    let buyer_id = Ed25519Identity::from_seed([0x82; 32]);

    let host_verifier = X402HostVerifier::new(
        X402HostConfig::base_sepolia(&fac_url, pay_to).expect("host x402 cfg"),
    )
    .expect("host verifier");

    let host = IrohHost::spawn_with_config(HostConfig {
        identity: host_id,
        quote_id: [0xA9; 16],
        blob,
        rail: BASE_SEPOLIA_RAIL.to_owned(),
        ask_rate_per_slice: RATE_PER_SLICE,
        rate_unit_slices: 1,
        pay_to: pay_to.to_vec(),
        credit_window: CreditWindowParams {
            initial_bytes: 262_144,
            max_bytes: 4_194_304,
        },
        validity: live_validity(),
        bind_addr: Some(([127, 0, 0, 1], 0).into()),
        use_relays: false,
        fault: FaultMode::None,
        verifier: Some(Box::new(host_verifier)),
    })
    .await
    .expect("spawn host");

    let buyer = IrohBuyer::bind(buyer_id).await.expect("bind buyer");

    let outcome = buyer
        .fetch_verified_to_file(
            FetchToFileRequest {
                host_addr: host.addr(),
                host_pubkey: host.public_key_bytes(),
                rail: BASE_SEPOLIA_RAIL.to_owned(),
                session_id: [0x91; 16],
                buyer_nonce: [0x92; 16],
                output_path: out_path.clone(),
                max_reconnects: 1,
                stop_after_slices: None,
            },
            &mut buyer_adapter,
        )
        .await
        .expect("live host-settled x402 transfer must succeed");

    // Single net settlement executed BY THE HOST across multiple verified 16 KiB windows.
    assert_eq!(fac_state.verify_calls.load(Ordering::SeqCst), 1);
    assert_eq!(fac_state.settle_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        fac_state.last_settled_amount.load(Ordering::SeqCst),
        (33 * RATE_PER_SLICE) as u64
    );
    assert_eq!(host.verifier_settlement_tx_count(), 1);
    assert!(buyer_adapter.voucher_updates() >= 2);

    assert_eq!(outcome.quote.body.total_bytes, total_len as u64);
    assert_eq!(outcome.receipt.body.settlement_ref.rail, BASE_SEPOLIA_RAIL);
    assert_eq!(
        outcome.receipt.body.settlement_ref.amount,
        33 * RATE_PER_SLICE
    );
    assert_eq!(
        outcome.receipt.body.settlement_ref.reference,
        simulated_live_tx_hash.to_vec()
    );
    assert_eq!(fs::read(&out_path).expect("read fetched"), raw);

    verify_receipt_offline(
        &outcome.quote,
        &outcome.receipt,
        &host.public_key_bytes(),
        &buyer.public_key_bytes(),
    )
    .expect("offline receipt verification must pass");

    let bundle = outcome
        .into_verification_bundle(host.public_key_bytes(), buyer.public_key_bytes())
        .expect("bundle");
    let out_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors");
    fs::create_dir_all(&out_dir).expect("create vectors dir");
    fs::write(
        out_dir.join("gate5_x402_sepolia_bundle.cbor"),
        bundle.encode_canonical().expect("encode bundle"),
    )
    .expect("write x402 sepolia bundle");

    buyer.shutdown().await;
    host.shutdown().await;
    fac_task.abort();
    let _ = fs::remove_dir_all(&tmp);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn x402_facilitator_rejection_fails_closed_with_zero_settlement() {
    let pay_to = parse_evm_address("0x209693Bc6afc0C5328bA36FaF03C514EF312287C").expect("pay_to");
    let payer_priv_key = [0x5B; 32];
    let mut buyer_adapter = X402BuyerVoucherAdapter::new(
        X402BuyerConfig::base_sepolia(pay_to, 100, payer_priv_key).expect("buyer cfg"),
    )
    .expect("buyer adapter");

    let fac_state = Arc::new(MockFacilitatorState {
        expected_pay_to: pay_to,
        expected_payer: buyer_adapter.payer_address(),
        tx_hash_to_return: [0xCD; 32],
        reject_settle: true,
        verify_calls: AtomicU64::new(0),
        settle_calls: AtomicU64::new(0),
        last_settled_amount: AtomicU64::new(0),
    });
    let (fac_url, fac_task) = spawn_mock_x402_facilitator(Arc::clone(&fac_state)).await;

    let blob = BaoBlob::from_mem_store(vec![0x77; SLICE_QUANTUM_BYTES])
        .await
        .expect("blob");
    let host_id = Ed25519Identity::from_seed([0x83; 32]);
    let buyer_id = Ed25519Identity::from_seed([0x84; 32]);

    let host_verifier =
        X402HostVerifier::new(X402HostConfig::base_sepolia(&fac_url, pay_to).expect("host cfg"))
            .expect("host verifier");

    let host = IrohHost::spawn_with_config(HostConfig {
        identity: host_id,
        quote_id: [0xAA; 16],
        blob,
        rail: BASE_SEPOLIA_RAIL.to_owned(),
        ask_rate_per_slice: 100,
        rate_unit_slices: 1,
        pay_to: pay_to.to_vec(),
        credit_window: CreditWindowParams {
            initial_bytes: 262_144,
            max_bytes: 4_194_304,
        },
        validity: live_validity(),
        bind_addr: Some(([127, 0, 0, 1], 0).into()),
        use_relays: false,
        fault: FaultMode::None,
        verifier: Some(Box::new(host_verifier)),
    })
    .await
    .expect("host");
    let buyer = IrohBuyer::bind(buyer_id).await.expect("buyer");

    let err = buyer
        .fetch_verified(
            host.addr(),
            &host.public_key_bytes(),
            BASE_SEPOLIA_RAIL,
            [0x93; 16],
            [0x94; 16],
            0,
            &mut buyer_adapter,
        )
        .await
        .expect_err("rejected host settlement must abort receipt finalization");

    assert!(matches!(
        err,
        NodeError::RemoteError { ref code, ref message }
            if code == "settlement_failed" && message.contains("insufficient_funds")
    ));
    assert_eq!(fac_state.verify_calls.load(Ordering::SeqCst), 1);
    assert_eq!(fac_state.settle_calls.load(Ordering::SeqCst), 1);
    assert_eq!(host.verifier_settlement_tx_count(), 0);

    buyer.shutdown().await;
    host.shutdown().await;
    fac_task.abort();
}

/// Host unilateral ghosting recovery:
/// Buyer downloads 50% (16 of 32 slices), sends a valid EIP-3009 `SliceAck` voucher (`1,600` units),
/// then abruptly disconnects without ever calling `SettleSession` or `FinalizeReceipt`.
/// The host unilaterally calls `settle_session_unilaterally(&session_id)` and collects exact 50% payment.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn x402_host_unilaterally_settles_verified_voucher_when_buyer_ghosts_at_50_percent() {
    const RATE_PER_SLICE: u128 = 100;
    let raw = vec![0x42; 32 * SLICE_QUANTUM_BYTES];
    let tmp = unique_temp_dir("x402_ghost");
    let src_path = tmp.join("ghost_weights.bin");
    let out_path = tmp.join("ghost_partial.bin");
    fs::write(&src_path, &raw).expect("write source");

    let pay_to = parse_evm_address("0x209693Bc6afc0C5328bA36FaF03C514EF312287C").expect("pay_to");
    let payer_priv_key = [0x5C; 32];
    let mut buyer_adapter = X402BuyerVoucherAdapter::new(
        X402BuyerConfig::base_sepolia(pay_to, 32 * RATE_PER_SLICE, payer_priv_key)
            .expect("buyer cfg"),
    )
    .expect("buyer adapter");
    let ghost_tx_hash = [0x7E; 32];

    let fac_state = Arc::new(MockFacilitatorState {
        expected_pay_to: pay_to,
        expected_payer: buyer_adapter.payer_address(),
        tx_hash_to_return: ghost_tx_hash,
        reject_settle: false,
        verify_calls: AtomicU64::new(0),
        settle_calls: AtomicU64::new(0),
        last_settled_amount: AtomicU64::new(0),
    });
    let (fac_url, fac_task) = spawn_mock_x402_facilitator(Arc::clone(&fac_state)).await;

    let blob = BaoBlob::from_file(&src_path).expect("index blob");
    let host_id = Ed25519Identity::from_seed([0x85; 32]);
    let buyer_id = Ed25519Identity::from_seed([0x86; 32]);
    let host_verifier =
        X402HostVerifier::new(X402HostConfig::base_sepolia(&fac_url, pay_to).expect("host cfg"))
            .expect("host verifier");

    let host = IrohHost::spawn_with_config(HostConfig {
        identity: host_id,
        quote_id: [0xAB; 16],
        blob,
        rail: BASE_SEPOLIA_RAIL.to_owned(),
        ask_rate_per_slice: RATE_PER_SLICE,
        rate_unit_slices: 1,
        pay_to: pay_to.to_vec(),
        credit_window: CreditWindowParams {
            initial_bytes: 262_144,
            max_bytes: 4_194_304,
        },
        validity: live_validity(),
        bind_addr: Some(([127, 0, 0, 1], 0).into()),
        use_relays: false,
        fault: FaultMode::None,
        verifier: Some(Box::new(host_verifier)),
    })
    .await
    .expect("spawn host");

    let buyer = IrohBuyer::bind(buyer_id).await.expect("bind buyer");
    let session_id = [0x95; 16];

    // Buyer downloads first 16 slices (50%), sends EIP-3009 voucher in SliceAck, and ghosts.
    let ghost_res = buyer
        .fetch_verified_to_file(
            FetchToFileRequest {
                host_addr: host.addr(),
                host_pubkey: host.public_key_bytes(),
                rail: BASE_SEPOLIA_RAIL.to_owned(),
                session_id,
                buyer_nonce: [0x96; 16],
                output_path: out_path,
                max_reconnects: 0,
                stop_after_slices: Some(16),
            },
            &mut buyer_adapter,
        )
        .await;
    assert!(matches!(
        ghost_res,
        Err(NodeError::StreamSeveredMidSlice { .. })
    ));
    buyer.shutdown().await;
    assert_eq!(host.verifier_settlement_tx_count(), 0);

    // Host unilaterally settles the stored EIP-3009 voucher for the 16 delivered slices (1,600 units).
    let settled = host
        .settle_session_unilaterally(&session_id)
        .expect("host must unilaterally recover 50% payment after buyer ghosts");
    assert_eq!(settled.rail, BASE_SEPOLIA_RAIL);
    assert_eq!(settled.amount, 16 * RATE_PER_SLICE);
    assert_eq!(settled.reference, ghost_tx_hash.to_vec());
    assert_eq!(host.verifier_settlement_tx_count(), 1);
    assert_eq!(fac_state.verify_calls.load(Ordering::SeqCst), 1);
    assert_eq!(fac_state.settle_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        fac_state.last_settled_amount.load(Ordering::SeqCst),
        (16 * RATE_PER_SLICE) as u64
    );

    // Second unilateral settle call is idempotent and does not submit a duplicate /settle tx.
    let settled_again = host
        .settle_session_unilaterally(&session_id)
        .expect("idempotent cached settlement");
    assert_eq!(settled_again, settled);
    assert_eq!(fac_state.settle_calls.load(Ordering::SeqCst), 1);

    host.shutdown().await;
    fac_task.abort();
    let _ = fs::remove_dir_all(&tmp);
}
