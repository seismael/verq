//! End-to-end Base Sepolia x402 v2 HTTP facilitator integration tests:
//! 1. Runs a real local HTTP x402 v2 facilitator (`POST /verify` + `POST /settle`) that validates
//!    the v2 JSON envelope, reconstructs the Base Sepolia USDC EIP-712 digest, and recovers the
//!    secp256k1 signer address via `k256`.
//! 2. Executes a live `iroh` QUIC disk-backed transfer via `IrohHost` + `IrohBuyer::fetch_verified_to_file`
//!    settled through `X402FacilitatorAdapter`.
//! 3. Asserts single net settlement (`1` `/verify`, `1` `/settle`), verifies the live 32-byte tx
//!    hash is embedded inside `ReceiptBody.settlement_ref.reference`, and exports
//!    `vectors/gate5_x402_sepolia_bundle.cbor` for `conformance/python/verify_receipt.py`.
//! 4. Verifies fail-closed rejection when the facilitator returns `success: false` (zero receipt).

use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use verq_core::SLICE_QUANTUM_BYTES;
use verq_market::{CreditWindowParams, Ed25519Identity, SettlementAdapter, verify_receipt_offline};
use verq_node::{
    BASE_SEPOLIA_CHAIN_ID, BASE_SEPOLIA_RAIL, BASE_SEPOLIA_USDC_ASSET, BASE_SEPOLIA_USDC_NAME,
    BaoBlob, FaultMode, FetchToFileRequest, IrohBuyer, IrohHost, USDC_EIP712_VERSION,
    X402FacilitatorAdapter, X402FacilitatorConfig, X402SettleRequest, X402SettleResponse,
    X402VerifyResponse, compute_eip3009_signing_digest, format_eip55_address, parse_evm_address,
    recover_eip3009_signer,
};

struct LoopbackFacilitatorState {
    expected_pay_to: [u8; 20],
    expected_payer: [u8; 20],
    tx_hash_to_return: [u8; 32],
    reject_settle: bool,
    verify_calls: AtomicU64,
    settle_calls: AtomicU64,
}

async fn spawn_loopback_x402_facilitator(
    state: Arc<LoopbackFacilitatorState>,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback facilitator");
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

                let parsed: Result<X402SettleRequest, _> = serde_json::from_slice(&body);
                let Ok(req) = parsed else {
                    write_http_json(
                        &mut stream,
                        "400 Bad Request",
                        r#"{"error":"invalid x402 v2 JSON"}"#,
                    )
                    .await;
                    return;
                };

                if let Err(reason) = validate_eip3009_request(&st, &req) {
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
    st: &LoopbackFacilitatorState,
    req: &X402SettleRequest,
) -> Result<(), String> {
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
    Ok(())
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_iroh_transfer_settles_via_x402_v2_facilitator_and_emits_python_bundle() {
    const RATE_PER_SLICE: u128 = 100; // 100 * 10^-6 USDC per 16 KiB slice
    // 32 full slices (512 KiB) + 1-byte trailing slice = 33 slices -> 3,300 atomic USDC units.
    let total_len = 32 * SLICE_QUANTUM_BYTES + 1;
    let mut raw = vec![0u8; total_len];
    for (i, b) in raw.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(41).wrapping_add(3)) & 0xFF) as u8;
    }

    let tmp = unique_temp_dir("x402_settle");
    let src_path = tmp.join("weights.gguf");
    let out_path = tmp.join("fetched_weights.gguf");
    fs::write(&src_path, &raw).expect("write source");

    let pay_to = parse_evm_address("0x209693Bc6afc0C5328bA36FaF03C514EF312287C").expect("pay_to");
    let payer_priv_key = [0x5A; 32];
    let probe_adapter = X402FacilitatorAdapter::new(
        X402FacilitatorConfig::base_sepolia("http://127.0.0.1:1", pay_to, 1, payer_priv_key)
            .expect("probe cfg"),
    )
    .expect("probe adapter");
    let expected_payer = probe_adapter.payer_address();
    let returned_tx_hash = [0xAB; 32];

    let fac_state = Arc::new(LoopbackFacilitatorState {
        expected_pay_to: pay_to,
        expected_payer,
        tx_hash_to_return: returned_tx_hash,
        reject_settle: false,
        verify_calls: AtomicU64::new(0),
        settle_calls: AtomicU64::new(0),
    });
    let (fac_url, fac_task) = spawn_loopback_x402_facilitator(Arc::clone(&fac_state)).await;

    let blob = BaoBlob::from_file(&src_path).expect("index disk blob");
    let host_id = Ed25519Identity::from_seed([0x81; 32]);
    let buyer_id = Ed25519Identity::from_seed([0x82; 32]);

    let host = IrohHost::spawn(
        host_id,
        blob,
        BASE_SEPOLIA_RAIL,
        RATE_PER_SLICE,
        pay_to.to_vec(),
        CreditWindowParams {
            initial_bytes: 262_144,
            max_bytes: 4_194_304,
        },
        FaultMode::None,
    )
    .await
    .expect("spawn host");

    let buyer = IrohBuyer::bind(buyer_id).await.expect("bind buyer");
    let cfg =
        X402FacilitatorConfig::base_sepolia(&fac_url, pay_to, 33 * RATE_PER_SLICE, payer_priv_key)
            .expect("x402 cfg");
    let mut adapter = X402FacilitatorAdapter::new(cfg).expect("x402 adapter");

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
            &mut adapter,
        )
        .await
        .expect("live x402 settled transfer must succeed");

    // Single net settlement across multiple verified 16 KiB windows.
    assert_eq!(fac_state.verify_calls.load(Ordering::SeqCst), 1);
    assert_eq!(fac_state.settle_calls.load(Ordering::SeqCst), 1);
    assert_eq!(adapter.settlement_tx_count(), 1);
    assert!(adapter.voucher_updates() >= 2);
    assert_eq!(adapter.last_tx_hash(), Some(returned_tx_hash));

    // Exact 32-byte tx hash embedded in the signed canonical CBOR Receipt.
    assert_eq!(outcome.receipt.body.settlement_ref.rail, BASE_SEPOLIA_RAIL);
    assert_eq!(
        outcome.receipt.body.settlement_ref.amount,
        33 * RATE_PER_SLICE
    );
    assert_eq!(
        outcome.receipt.body.settlement_ref.reference,
        returned_tx_hash.to_vec()
    );
    assert_eq!(fs::read(&out_path).expect("read fetched"), raw);

    verify_receipt_offline(
        &outcome.quote,
        &outcome.receipt,
        &host.public_key_bytes(),
        &buyer.public_key_bytes(),
    )
    .expect("offline receipt verification must pass");

    // Emit canonical CBOR bundle for independent Python `cbor2` verification.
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
    let probe_adapter = X402FacilitatorAdapter::new(
        X402FacilitatorConfig::base_sepolia("http://127.0.0.1:1", pay_to, 1, payer_priv_key)
            .expect("probe cfg"),
    )
    .expect("probe adapter");

    let fac_state = Arc::new(LoopbackFacilitatorState {
        expected_pay_to: pay_to,
        expected_payer: probe_adapter.payer_address(),
        tx_hash_to_return: [0xCD; 32],
        reject_settle: true,
        verify_calls: AtomicU64::new(0),
        settle_calls: AtomicU64::new(0),
    });
    let (fac_url, fac_task) = spawn_loopback_x402_facilitator(Arc::clone(&fac_state)).await;

    let blob = BaoBlob::from_mem_store(vec![0x77; SLICE_QUANTUM_BYTES])
        .await
        .expect("blob");
    let host_id = Ed25519Identity::from_seed([0x83; 32]);
    let buyer_id = Ed25519Identity::from_seed([0x84; 32]);

    let host = IrohHost::spawn(
        host_id,
        blob,
        BASE_SEPOLIA_RAIL,
        100,
        pay_to.to_vec(),
        CreditWindowParams {
            initial_bytes: 262_144,
            max_bytes: 4_194_304,
        },
        FaultMode::None,
    )
    .await
    .expect("host");
    let buyer = IrohBuyer::bind(buyer_id).await.expect("buyer");

    let mut adapter = X402FacilitatorAdapter::new(
        X402FacilitatorConfig::base_sepolia(&fac_url, pay_to, 100, payer_priv_key).expect("cfg"),
    )
    .expect("adapter");

    let err = buyer
        .fetch_verified(
            host.addr(),
            &host.public_key_bytes(),
            BASE_SEPOLIA_RAIL,
            [0x93; 16],
            [0x94; 16],
            0,
            &mut adapter,
        )
        .await
        .expect_err("rejected settlement must abort receipt finalization");

    assert!(err.to_string().contains("insufficient_funds"));
    assert_eq!(adapter.settlement_tx_count(), 0);
    assert_eq!(adapter.last_tx_hash(), None);

    buyer.shutdown().await;
    host.shutdown().await;
    fac_task.abort();
}
