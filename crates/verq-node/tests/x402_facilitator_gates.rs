//! End-to-end host-verified Base Sepolia x402 v2 HTTP facilitator integration tests:
//! 1. Live `iroh` QUIC disk transfer where buyer attaches cumulative EIP-3009 vouchers on
//!    `SliceAck` and **host** verifies them locally before releasing credit, then executes
//!    one net `POST /verify` + `POST /settle` and emits `vectors/gate5_x402_sepolia_bundle.cbor`.
//! 2. Facilitator rejection (`insufficient_funds`) fails closed with zero host settlement & no receipt.
//! 3. Buyer ghosting at 50%: buyer disconnects without finalizing, and **host** unilaterally
//!    calls `settle_session_unilaterally(&session_id)` to settle the exact 50% delivered on-chain.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use verq_core::{SLICE_QUANTUM_BYTES, SessionId};
use verq_market::{
    CreditWindowParams, Ed25519Identity, HostVoucherVerifier, MarketError, RangeRequest,
    SettlementRef, SliceAck, ValidityWindow, compute_slice_ack_mac, verify_receipt_offline,
};
use verq_node::wire::{
    ControlMessage, read_control_msg, read_data_stream_payload, write_control_msg,
};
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

    let host_verifier = Arc::new(
        X402HostVerifier::new(
            X402HostConfig::base_sepolia(&fac_url, pay_to).expect("host x402 cfg"),
        )
        .expect("host verifier"),
    );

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
        verifier: None,
        x402_verifier: Some(host_verifier),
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

    let host_verifier = Arc::new(
        X402HostVerifier::new(X402HostConfig::base_sepolia(&fac_url, pay_to).expect("host cfg"))
            .expect("host verifier"),
    );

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
        verifier: None,
        x402_verifier: Some(host_verifier),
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
    let host_verifier = Arc::new(
        X402HostVerifier::new(X402HostConfig::base_sepolia(&fac_url, pay_to).expect("host cfg"))
            .expect("host verifier"),
    );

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
        verifier: None,
        x402_verifier: Some(host_verifier),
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
        .await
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
        .await
        .expect("idempotent cached settlement");
    assert_eq!(settled_again, settled);
    assert_eq!(fac_state.settle_calls.load(Ordering::SeqCst), 1);

    host.shutdown().await;
    fac_task.abort();
    let _ = fs::remove_dir_all(&tmp);
}

#[derive(Debug)]
struct BlockingSessionVerifier {
    blocked_session: SessionId,
    entered_block: Arc<Notify>,
    release_block: Arc<Notify>,
    verified: Mutex<HashMap<SessionId, u128>>,
}

impl HostVoucherVerifier for BlockingSessionVerifier {
    fn verify_voucher(
        &mut self,
        session_id: SessionId,
        _rail: &str,
        _pay_to: &[u8],
        required_units: u128,
        voucher: Option<&[u8]>,
    ) -> Result<(), MarketError> {
        if required_units > 0 && voucher.is_none() {
            return Err(MarketError::PaymentVoucherInvalid(
                "missing voucher".to_owned(),
            ));
        }

        if session_id == self.blocked_session {
            self.entered_block.notify_one();
            let rt = tokio::runtime::Handle::current();
            let release = Arc::clone(&self.release_block);
            rt.block_on(async move {
                let _ = tokio::time::timeout(Duration::from_secs(5), release.notified()).await;
            });
        }

        self.verified
            .lock()
            .expect("verified lock")
            .insert(session_id, required_units);
        Ok(())
    }

    fn verified_units(&self, session_id: &SessionId) -> u128 {
        self.verified
            .lock()
            .expect("verified lock")
            .get(session_id)
            .copied()
            .unwrap_or(0)
    }

    fn settle_session(
        &mut self,
        session_id: SessionId,
        rail: &str,
        _pay_to: &[u8],
    ) -> Result<SettlementRef, MarketError> {
        let amount = self.verified_units(&session_id);
        Ok(SettlementRef {
            rail: rail.to_owned(),
            reference: session_id.to_vec(),
            amount,
        })
    }

    fn settlement_tx_count(&self) -> u64 {
        0
    }
}

/// Finding 3: When Session A's voucher verification blocks on a slow/unreachable facilitator,
/// `shared.sessions` is not held across the call, so Session B's `RangeRequest` and control
/// path proceed without blocking on Session A.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn x402_stalled_session_a_voucher_does_not_block_session_b_range_request() {
    let raw = vec![0x5A; 4 * SLICE_QUANTUM_BYTES];
    let bao_blob = BaoBlob::from_mem_store(raw).await.expect("blob");
    let host_id = Ed25519Identity::from_seed([0x91; 32]);
    let buyer_a_id = Ed25519Identity::from_seed([0x92; 32]);
    let buyer_b_id = Ed25519Identity::from_seed([0x93; 32]);
    let pay_to = parse_evm_address("0x209693Bc6afc0C5328bA36FaF03C514EF312287C").expect("pay_to");

    let session_a = [0xA1; 16];
    let session_b = [0xB1; 16];
    let entered_block = Arc::new(Notify::new());
    let release_block = Arc::new(Notify::new());

    let verifier = BlockingSessionVerifier {
        blocked_session: session_a,
        entered_block: Arc::clone(&entered_block),
        release_block: Arc::clone(&release_block),
        verified: Mutex::new(HashMap::new()),
    };

    let host = IrohHost::spawn_with_config(HostConfig {
        identity: host_id,
        quote_id: [0xAC; 16],
        blob: bao_blob,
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
        verifier: Some(Box::new(verifier)),
        x402_verifier: None,
    })
    .await
    .expect("spawn host");

    let quote = host.quote().clone();
    let buyer_a = IrohBuyer::bind(buyer_a_id.clone()).await.expect("buyer A");
    let buyer_b = IrohBuyer::bind(buyer_b_id.clone()).await.expect("buyer B");

    let (conn_a, mut send_a, mut recv_a, exp_a) =
        buyer_a.connect_raw(host.addr()).await.expect("connect A");
    let (conn_b, mut send_b, mut recv_b, _exp_b) =
        buyer_b.connect_raw(host.addr()).await.expect("connect B");

    // Fetch 1 slice on Session A and start its blocking SliceAck.
    let req_a = RangeRequest {
        session_id: session_a,
        quote_id: quote.body.quote_id,
        content_id: quote.body.content_id,
        start_slice: 0,
        slice_count: 1,
        buyer_nonce: [0xA2; 16],
        selected_rail: BASE_SEPOLIA_RAIL.to_owned(),
        buyer_key_id: buyer_a_id.key_id(),
    };
    write_control_msg(&mut send_a, &ControlMessage::RangeRequest(req_a))
        .await
        .expect("send req A");
    assert!(matches!(
        read_control_msg(&mut recv_a).await.expect("accept A"),
        Some(ControlMessage::RangeAccepted { .. })
    ));
    let (_ds, mut dr) = conn_a.accept_bi().await.expect("data stream A");
    let _ = read_data_stream_payload(&mut dr)
        .await
        .expect("read data A");

    let ack_a = SliceAck {
        session_id: session_a,
        content_id: quote.body.content_id,
        cumulative_verified_slices: 1,
        cumulative_verified_bytes: SLICE_QUANTUM_BYTES as u64,
        cumulative_billable_units: 100,
        session_binding_mac: compute_slice_ack_mac(
            &exp_a,
            &session_a,
            &quote.body.content_id,
            &[0xA2; 16],
            1,
            SLICE_QUANTUM_BYTES as u64,
            100,
        ),
        payment_voucher: Some(b"voucher-a".to_vec()),
    };
    let task_a = tokio::spawn(async move {
        write_control_msg(&mut send_a, &ControlMessage::SliceAck(ack_a))
            .await
            .expect("send ack A");
        read_control_msg(&mut recv_a).await.expect("recv A")
    });

    entered_block.notified().await;

    // While Session A is blocked inside `verify_voucher`, Session B acquires `shared.sessions`
    // immediately for its own `RangeRequest` and receives data without stalling.
    let req_b = RangeRequest {
        session_id: session_b,
        quote_id: quote.body.quote_id,
        content_id: quote.body.content_id,
        start_slice: 0,
        slice_count: 1,
        buyer_nonce: [0xB2; 16],
        selected_rail: BASE_SEPOLIA_RAIL.to_owned(),
        buyer_key_id: buyer_b_id.key_id(),
    };
    write_control_msg(&mut send_b, &ControlMessage::RangeRequest(req_b))
        .await
        .expect("send req B");
    let resp_b = tokio::time::timeout(Duration::from_millis(500), read_control_msg(&mut recv_b))
        .await
        .expect("Session B RangeRequest timed out waiting on stalled Session A");
    assert!(matches!(
        resp_b.expect("read B"),
        Some(ControlMessage::RangeAccepted { .. })
    ));

    // Unblock Session A and confirm it also finishes cleanly.
    release_block.notify_one();
    let resp_a = task_a.await.expect("join A");
    assert!(matches!(resp_a, Some(ControlMessage::AckAccepted { .. })));

    conn_a.close(0u8.into(), b"done");
    conn_b.close(0u8.into(), b"done");
    buyer_a.shutdown().await;
    buyer_b.shutdown().await;
    host.shutdown().await;
}
