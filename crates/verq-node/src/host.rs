//! Security-hardened live `iroh 1.7` QUIC host (`verq-market/0`):
//! - Binds `iroh::SecretKey` directly to `Ed25519Identity` so TLS 1.3 authenticates host & buyer keys.
//! - Enforces `RangeRequest.buyer_key_id == derive_key_id(conn.remote_id())` and locks `buyer_nonce`.
//! - Gates `AimdCreditWindow` credit release strictly behind `HostVoucherVerifier::verify_voucher`.
//! - Executes host-authoritative settlement (`SettleSession` or unilateral ghosting recovery).
//! - Validates EVERY `ReceiptBody` field + `buyer_ack_sig` via `validate_receipt_against_session`
//!   before countersigning `host_sig`.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use iroh::endpoint::{Connection, presets};
use iroh::{Endpoint, EndpointAddr, SecretKey, Watcher};
use tokio::task::JoinHandle;
use verq_core::accounting::{AimdCreditWindow, SessionAccounting};
use verq_core::{Digest32, KeyId, Nonce16, QuoteId, SLICE_QUANTUM_BYTES, SessionId};
use verq_market::{
    ByteRange, CreditWindowParams, ED25519_ALG_ID, Ed25519Identity, ExpectedSessionReceipt,
    FreeHostVerifier, HostVoucherVerifier, Quote, QuoteBody, RailOffer, RangeRequest, Receipt,
    SettlementRef, SlaCommitment, SliceAck, ValidityWindow, compute_slice_ack_mac, derive_key_id,
    types::{MARKET_SCHEMA_VERSION_V1, MARKET_SCHEMA_VERSION_V2},
    validate_receipt_against_session,
};

use crate::bao::BaoBlob;
use crate::settlement_hook::TestnetHostVerifier;
use crate::wire::{
    ControlMessage, derive_connection_exporter_secret, read_control_msg, write_control_msg,
    write_data_stream_payload,
};
use crate::x402::X402HostVerifier;
use crate::{MAX_UNACKED_RETRIES_PER_WINDOW, NodeError, VERQ_MARKET_ALPN};

/// Deterministic fault injection hooks for automated live QUIC Gate testing.
#[derive(Debug, Clone, Default)]
pub enum FaultMode {
    /// Normal honest serving.
    #[default]
    None,
    /// Flips 1 bit inside the encoded Bao payload whenever the batch contains `target_slice`.
    CorruptBatchContainingSlice(u64),
    /// Sends only `truncate_bytes` of the data stream for the batch containing `target_slice`
    /// and then executes a real QUIC `conn.close(...)` (fires once).
    HardKillMidSliceOnce {
        target_slice: u64,
        truncate_bytes: usize,
    },
}

/// Configuration for spawning a live `IrohHost` (CLI or programmatic).
#[derive(Debug)]
pub struct HostConfig {
    pub identity: Ed25519Identity,
    pub quote_id: QuoteId,
    pub blob: BaoBlob,
    pub rail: String,
    pub ask_rate_per_slice: u128,
    pub rate_unit_slices: u64,
    pub pay_to: Vec<u8>,
    pub credit_window: CreditWindowParams,
    pub validity: ValidityWindow,
    pub bind_addr: Option<SocketAddr>,
    pub use_relays: bool,
    pub fault: FaultMode,
    /// Optional custom synchronous host-side payment voucher verifier & settler (e.g. tests).
    /// When both `x402_verifier` and `verifier` are `None`: uses `FreeHostVerifier` if
    /// `ask_rate == 0`, else `TestnetHostVerifier`.
    pub verifier: Option<Box<dyn HostVoucherVerifier>>,
    /// Optional async 64-shard `X402HostVerifier` fast path (no global verifier lock or
    /// `spawn_blocking` thread per HTTP call).
    pub x402_verifier: Option<Arc<X402HostVerifier>>,
}

/// Persistent session state surviving across QUIC reconnects.
#[derive(Debug)]
struct PersistentHostSession {
    selected_rail: String,
    pay_to: Vec<u8>,
    buyer_nonce: Nonce16,
    buyer_key_id: KeyId,
    buyer_pubkey: [u8; 32],
    credit_window: AimdCreditWindow,
    accounting: SessionAccounting,
    highest_sent_slice: u64,
    unacked_retry_count: u32,
    total_bytes_sent: u64,
    last_credit_release_bytes: u64,
    last_ack_mac: Option<Digest32>,
    settled_ref: Option<SettlementRef>,
    ack_in_flight: bool,
    settlement_in_flight: bool,
}

struct AckInFlightGuard {
    shared: Arc<HostShared>,
    session_id: SessionId,
    armed: bool,
}

impl Drop for AckInFlightGuard {
    fn drop(&mut self) {
        if self.armed
            && let Ok(mut sessions) = self.shared.sessions.lock()
            && let Some(state) = sessions.get_mut(&self.session_id)
        {
            state.ack_in_flight = false;
        }
    }
}

struct SettleInFlightGuard {
    shared: Arc<HostShared>,
    session_id: SessionId,
    armed: bool,
}

impl Drop for SettleInFlightGuard {
    fn drop(&mut self) {
        if self.armed
            && let Ok(mut sessions) = self.shared.sessions.lock()
            && let Some(state) = sessions.get_mut(&self.session_id)
        {
            state.settlement_in_flight = false;
        }
    }
}

#[derive(Debug)]
struct HostShared {
    identity: Ed25519Identity,
    quote: Quote,
    blob: BaoBlob,
    fault: FaultMode,
    fault_fired: AtomicBool,
    sessions: Mutex<HashMap<SessionId, PersistentHostSession>>,
    verifier: Mutex<Box<dyn HostVoucherVerifier>>,
    x402_verifier: Option<Arc<X402HostVerifier>>,
    last_exporter_secret: Mutex<Option<[u8; 32]>>,
}

/// Running live `iroh` QUIC host instance.
#[derive(Debug)]
pub struct IrohHost {
    endpoint: Endpoint,
    shared: Arc<HostShared>,
    accept_task: JoinHandle<()>,
}

impl IrohHost {
    /// Convenience loopback spawner retained for automated test suites (`rate_unit_slices = 1`).
    pub async fn spawn(
        identity: Ed25519Identity,
        blob: BaoBlob,
        rail: impl Into<String>,
        ask_rate_per_slice: u128,
        pay_to: Vec<u8>,
        credit_window: CreditWindowParams,
        fault: FaultMode,
    ) -> Result<Self, NodeError> {
        let now_ms = unix_now_ms()?;
        Self::spawn_with_config(HostConfig {
            identity,
            quote_id: [0xA9; 16],
            blob,
            rail: rail.into(),
            ask_rate_per_slice,
            rate_unit_slices: 1,
            pay_to,
            credit_window,
            validity: ValidityWindow {
                not_before_ms: now_ms.saturating_sub(60_000),
                not_after_ms: now_ms.saturating_add(3_600_000),
            },
            bind_addr: Some(([127, 0, 0, 1], 0).into()),
            use_relays: false,
            fault,
            verifier: None,
            x402_verifier: None,
        })
        .await
    }

    /// Spawns a live `iroh` QUIC host configured with TLS-bound `Ed25519Identity` and
    /// host-side voucher verification.
    pub async fn spawn_with_config(config: HostConfig) -> Result<Self, NodeError> {
        let offer = RailOffer::scaled(
            config.rail,
            config.ask_rate_per_slice,
            config.pay_to,
            config.rate_unit_slices,
        )?;
        let version = if offer.rate_unit_slices > 1 {
            MARKET_SCHEMA_VERSION_V2
        } else {
            MARKET_SCHEMA_VERSION_V1
        };

        let quote_body = QuoteBody {
            version,
            quote_id: config.quote_id,
            content_id: config.blob.content_id(),
            slice_size: SLICE_QUANTUM_BYTES as u32,
            offers: vec![offer],
            credit_window: config.credit_window,
            sla: SlaCommitment {
                min_throughput_bps: 100_000_000,
                max_latency_ms: 50,
            },
            validity: config.validity,
            host_key_id: config.identity.key_id(),
            total_bytes: config.blob.total_bytes(),
        };
        let quote = config.identity.sign_quote(quote_body)?;

        let verifier: Box<dyn HostVoucherVerifier> = match config.verifier {
            Some(v) => v,
            None if config.ask_rate_per_slice == 0 => Box::new(FreeHostVerifier::default()),
            None => Box::new(TestnetHostVerifier::new()),
        };

        let secret_key = SecretKey::from_bytes(&config.identity.secret_seed_bytes());
        let endpoint = if config.use_relays {
            let mut builder = Endpoint::builder(presets::N0)
                .secret_key(secret_key)
                .alpns(vec![VERQ_MARKET_ALPN.to_vec()]);
            if let Some(addr) = config.bind_addr {
                builder = builder
                    .bind_addr(addr)
                    .map_err(|e| NodeError::Transport(format!("host bind_addr failed: {e}")))?;
            }
            builder
                .bind()
                .await
                .map_err(|e| NodeError::Transport(format!("host relay bind failed: {e}")))?
        } else {
            let addr = config
                .bind_addr
                .unwrap_or_else(|| ([127, 0, 0, 1], 0).into());
            Endpoint::builder(presets::Minimal)
                .secret_key(secret_key)
                .bind_addr(addr)
                .map_err(|e| NodeError::Transport(format!("host bind_addr failed: {e}")))?
                .alpns(vec![VERQ_MARKET_ALPN.to_vec()])
                .bind()
                .await
                .map_err(|e| NodeError::Transport(format!("host endpoint bind failed: {e}")))?
        };

        let shared = Arc::new(HostShared {
            identity: config.identity,
            quote,
            blob: config.blob,
            fault: config.fault,
            fault_fired: AtomicBool::new(false),
            sessions: Mutex::new(HashMap::new()),
            verifier: Mutex::new(verifier),
            x402_verifier: config.x402_verifier,
            last_exporter_secret: Mutex::new(None),
        });

        let accept_ep = endpoint.clone();
        let accept_shared = Arc::clone(&shared);
        let accept_task = tokio::spawn(async move {
            while let Some(incoming) = accept_ep.accept().await {
                let conn_shared = Arc::clone(&accept_shared);
                tokio::spawn(async move {
                    if let Ok(conn) = incoming.await {
                        let _ = handle_connection(conn, conn_shared).await;
                    }
                });
            }
        });

        Ok(Self {
            endpoint,
            shared,
            accept_task,
        })
    }

    /// Returns the dialable `EndpointAddr` for QUIC connections.
    #[must_use]
    pub fn addr(&self) -> EndpointAddr {
        self.endpoint.watch_addr().get()
    }

    #[must_use]
    pub fn quote(&self) -> &Quote {
        &self.shared.quote
    }

    #[must_use]
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.shared.identity.public_key_bytes()
    }

    #[must_use]
    pub fn last_exporter_secret(&self) -> Option<[u8; 32]> {
        *self
            .shared
            .last_exporter_secret
            .lock()
            .expect("exporter lock")
    }

    /// Returns total net settlement transactions executed by the host's verifier.
    #[must_use]
    pub fn verifier_settlement_tx_count(&self) -> u64 {
        if let Some(ref x402) = self.shared.x402_verifier {
            x402.settlement_tx_count()
        } else {
            self.shared
                .verifier
                .lock()
                .expect("verifier lock")
                .settlement_tx_count()
        }
    }

    /// Unilaterally settles the highest verified payment voucher recorded for `session_id`
    /// (enabling full host payment recovery even if a buyer disconnects/ghosts mid-transfer).
    pub async fn settle_session_unilaterally(
        &self,
        session_id: &SessionId,
    ) -> Result<SettlementRef, NodeError> {
        settle_session_inner(&self.shared, *session_id, None)
            .await
            .map_err(|(code, message)| NodeError::RemoteError {
                code: code.to_owned(),
                message,
            })
    }

    /// Returns `(verified_slices, verified_bytes, last_credit_release_bytes, unpaid_in_flight)`
    /// for `session_id`, if active.
    #[must_use]
    pub fn session_snapshot(&self, session_id: &SessionId) -> Option<(u64, u64, u64, u64)> {
        let guard = self.shared.sessions.lock().expect("sessions lock");
        guard.get(session_id).map(|s| {
            (
                s.accounting.cumulative_verified_slices(),
                s.accounting.cumulative_verified_bytes(),
                s.last_credit_release_bytes,
                s.credit_window.unpaid_bytes_in_flight(),
            )
        })
    }

    /// Gracefully shuts down the `iroh` endpoint and accept loop.
    pub async fn shutdown(self) {
        self.endpoint.close().await;
        self.accept_task.abort();
    }
}

async fn handle_connection(conn: Connection, shared: Arc<HostShared>) -> Result<(), NodeError> {
    let peer_pubkey: [u8; 32] = *conn.remote_id().as_bytes();
    let exporter_secret = derive_connection_exporter_secret(&conn)?;
    *shared.last_exporter_secret.lock().expect("exporter lock") = Some(exporter_secret);

    let (mut ctrl_send, mut ctrl_recv) = conn
        .accept_bi()
        .await
        .map_err(|e| NodeError::Transport(format!("host accept control stream failed: {e}")))?;

    while let Some(msg) = read_control_msg(&mut ctrl_recv).await? {
        match msg {
            ControlMessage::GetQuote => {
                write_control_msg(&mut ctrl_send, &ControlMessage::Quote(shared.quote.clone()))
                    .await?;
            }
            ControlMessage::RangeRequest(req) => match authorize_range(&shared, &peer_pubkey, &req)
            {
                Ok(()) => {
                    write_control_msg(
                        &mut ctrl_send,
                        &ControlMessage::RangeAccepted {
                            start_slice: req.start_slice,
                            slice_count: req.slice_count,
                        },
                    )
                    .await?;

                    let (mut data_send, _data_recv) = conn.open_bi().await.map_err(|e| {
                        NodeError::Transport(format!("host open data stream failed: {e}"))
                    })?;

                    let mut encoded = shared
                        .blob
                        .encode_slice_range(req.start_slice, req.slice_count)?;
                    let range_end = req.start_slice + req.slice_count;

                    match &shared.fault {
                        FaultMode::CorruptBatchContainingSlice(target)
                            if *target >= req.start_slice && *target < range_end =>
                        {
                            if let Some(last) = encoded.last_mut() {
                                *last ^= 0x01;
                            }
                            write_data_stream_payload(
                                &mut data_send,
                                req.start_slice,
                                req.slice_count,
                                &encoded,
                            )
                            .await?;
                        }
                        FaultMode::HardKillMidSliceOnce {
                            target_slice,
                            truncate_bytes,
                        } if *target_slice >= req.start_slice
                            && *target_slice < range_end
                            && !shared.fault_fired.swap(true, Ordering::SeqCst) =>
                        {
                            let mut header = [0u8; 20];
                            header[0..8].copy_from_slice(&req.start_slice.to_be_bytes());
                            header[8..16].copy_from_slice(&req.slice_count.to_be_bytes());
                            header[16..20].copy_from_slice(&(encoded.len() as u32).to_be_bytes());
                            let _ = data_send.write_all(&header).await;
                            let cut = (*truncate_bytes).min(encoded.len());
                            let _ = data_send.write_all(&encoded[..cut]).await;
                            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
                            conn.close(42u8.into(), b"simulated_hard_kill_mid_slice");
                            return Ok(());
                        }
                        _ => {
                            write_data_stream_payload(
                                &mut data_send,
                                req.start_slice,
                                req.slice_count,
                                &encoded,
                            )
                            .await?;
                        }
                    }
                }
                Err((code, message)) => {
                    write_control_msg(
                        &mut ctrl_send,
                        &ControlMessage::Error {
                            code: code.to_owned(),
                            message,
                        },
                    )
                    .await?;
                }
            },
            ControlMessage::SliceAck(ack) => {
                match apply_slice_ack(&shared, &peer_pubkey, &exporter_secret, &ack).await {
                    Ok((credit_release_bytes, active_window_bytes)) => {
                        write_control_msg(
                            &mut ctrl_send,
                            &ControlMessage::AckAccepted {
                                credit_release_bytes,
                                active_window_bytes,
                            },
                        )
                        .await?;
                    }
                    Err((code, message)) => {
                        write_control_msg(
                            &mut ctrl_send,
                            &ControlMessage::Error {
                                code: code.to_owned(),
                                message,
                            },
                        )
                        .await?;
                    }
                }
            }
            ControlMessage::SettleSession { session_id } => {
                match settle_session_inner(&shared, session_id, Some(&peer_pubkey)).await {
                    Ok(settled) => {
                        write_control_msg(&mut ctrl_send, &ControlMessage::SessionSettled(settled))
                            .await?;
                    }
                    Err((code, message)) => {
                        write_control_msg(
                            &mut ctrl_send,
                            &ControlMessage::Error {
                                code: code.to_owned(),
                                message,
                            },
                        )
                        .await?;
                    }
                }
            }
            ControlMessage::FinalizeReceipt(mut receipt) => {
                match validate_and_countersign_inner(&shared, &peer_pubkey, &mut receipt) {
                    Ok(()) => {
                        write_control_msg(
                            &mut ctrl_send,
                            &ControlMessage::ReceiptCountersigned(receipt),
                        )
                        .await?;
                    }
                    Err((code, message)) => {
                        write_control_msg(
                            &mut ctrl_send,
                            &ControlMessage::Error {
                                code: code.to_owned(),
                                message,
                            },
                        )
                        .await?;
                    }
                }
            }
            _ => {
                write_control_msg(
                    &mut ctrl_send,
                    &ControlMessage::Error {
                        code: "protocol_violation".to_owned(),
                        message: "unexpected control message on host".to_owned(),
                    },
                )
                .await?;
            }
        }
    }

    Ok(())
}

fn authorize_range(
    shared: &HostShared,
    peer_pubkey: &[u8; 32],
    req: &RangeRequest,
) -> Result<(), (&'static str, String)> {
    if req.quote_id != shared.quote.body.quote_id || req.content_id != shared.quote.body.content_id
    {
        return Err((
            "invalid_request",
            "quote_id or content_id mismatch".to_owned(),
        ));
    }

    let expected_buyer_key_id = derive_key_id(ED25519_ALG_ID, peer_pubkey);
    if req.buyer_key_id != expected_buyer_key_id {
        return Err((
            "buyer_identity_mismatch",
            "RangeRequest.buyer_key_id does not match TLS peer identity".to_owned(),
        ));
    }

    let Some(offer) = shared.quote.body.find_offer(&req.selected_rail) else {
        return Err(("invalid_rail", "selected_rail not in Quote".to_owned()));
    };

    let total_slices = shared.blob.total_slices();
    let Some(end_slice) = req.start_slice.checked_add(req.slice_count) else {
        return Err(("invalid_range", "slice overflow".to_owned()));
    };
    if req.slice_count == 0 || end_slice > total_slices {
        return Err(("invalid_range", "slice range out of bounds".to_owned()));
    }

    let mut sessions = shared.sessions.lock().expect("sessions lock");
    let state = match sessions.entry(req.session_id) {
        std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
        std::collections::hash_map::Entry::Vacant(entry) => {
            if req.start_slice != 0 {
                return Err((
                    "invalid_range",
                    "new session must start at slice 0; cross-restart resume is unsupported in v0.2"
                        .to_owned(),
                ));
            }
            let now_ms = unix_now_ms().map_err(|e| ("clock_error", e.to_string()))?;
            if now_ms < shared.quote.body.validity.not_before_ms
                || now_ms > shared.quote.body.validity.not_after_ms
            {
                return Err((
                    "quote_expired",
                    "Quote is expired or not yet valid".to_owned(),
                ));
            }

            let initial_accounting =
                SessionAccounting::new_scaled(offer.ask_rate_per_slice, offer.rate_unit_slices)
                    .map_err(|_| {
                        (
                            "invalid_quote",
                            "invalid rate_unit_slices in Quote".to_owned(),
                        )
                    })?;
            entry.insert(PersistentHostSession {
                selected_rail: req.selected_rail.clone(),
                pay_to: offer.pay_to.clone(),
                buyer_nonce: req.buyer_nonce,
                buyer_key_id: req.buyer_key_id,
                buyer_pubkey: *peer_pubkey,
                credit_window: AimdCreditWindow::new(
                    shared.quote.body.credit_window.initial_bytes,
                    shared.quote.body.credit_window.max_bytes,
                ),
                accounting: initial_accounting,
                highest_sent_slice: 0,
                unacked_retry_count: 0,
                total_bytes_sent: 0,
                last_credit_release_bytes: 0,
                last_ack_mac: None,
                settled_ref: None,
                ack_in_flight: false,
                settlement_in_flight: false,
            })
        }
    };

    if state.buyer_pubkey != *peer_pubkey || state.buyer_key_id != req.buyer_key_id {
        return Err((
            "buyer_identity_mismatch",
            "session buyer identity does not match authenticated TLS peer".to_owned(),
        ));
    }
    if state.buyer_nonce != req.buyer_nonce {
        return Err((
            "buyer_nonce_mismatch",
            "RangeRequest buyer_nonce changed mid-session".to_owned(),
        ));
    }
    if state.selected_rail != req.selected_rail {
        return Err(("invalid_rail", "rail changed mid-session".to_owned()));
    }

    let acked_slice = state.accounting.cumulative_verified_slices();
    if req.start_slice < acked_slice {
        return Err((
            "already_acked",
            format!(
                "start_slice {} already acknowledged (< {})",
                req.start_slice, acked_slice
            ),
        ));
    }

    if req.start_slice < state.highest_sent_slice {
        if state.unacked_retry_count >= MAX_UNACKED_RETRIES_PER_WINDOW {
            return Err((
                "credit_limit_exceeded",
                "unacked retry budget exhausted".to_owned(),
            ));
        }
        state.unacked_retry_count += 1;
    }

    let new_start = req.start_slice.max(state.highest_sent_slice);
    let new_bytes = if end_slice > new_start {
        shared
            .blob
            .exact_bytes_for_slice_range(new_start, end_slice - new_start)
            .map_err(|e| ("invalid_range", e.to_string()))?
    } else {
        0
    };

    if new_bytes > 0 {
        let available = state.credit_window.available_credit_bytes();
        if state.credit_window.record_sent(new_bytes).is_err() {
            return Err((
                "credit_limit_exceeded",
                format!("requested {new_bytes} new bytes with {available} available"),
            ));
        }
        state.highest_sent_slice = state.highest_sent_slice.max(end_slice);
        state.total_bytes_sent = state.total_bytes_sent.saturating_add(new_bytes);
    }

    Ok(())
}

async fn apply_slice_ack(
    shared: &Arc<HostShared>,
    peer_pubkey: &[u8; 32],
    exporter_secret: &[u8; 32],
    ack: &SliceAck,
) -> Result<(u64, u32), (&'static str, String)> {
    ack.validate().map_err(|e| ("invalid_ack", e.to_string()))?;
    if ack.content_id != shared.quote.body.content_id {
        return Err(("invalid_ack", "ContentId mismatch".to_owned()));
    }

    let signed_total_slices = shared.quote.body.total_slices();
    let signed_total_bytes = shared.quote.body.total_bytes;

    // Phase 1: Validate peer, MAC, sent bounds, and signed quote ceilings under lock;
    // reserve per-session `ack_in_flight` so concurrent acks cannot race or double-release.
    let (selected_rail, pay_to, staged_accounting, delta) = {
        let mut sessions = shared.sessions.lock().expect("sessions lock");
        let Some(state) = sessions.get_mut(&ack.session_id) else {
            return Err(("unknown_session", "session not initialized".to_owned()));
        };
        if state.buyer_pubkey != *peer_pubkey {
            return Err((
                "buyer_identity_mismatch",
                "SliceAck sender does not match session buyer identity".to_owned(),
            ));
        }
        if state.ack_in_flight {
            return Err((
                "ack_in_flight",
                "concurrent SliceAck already in flight for session".to_owned(),
            ));
        }

        let expected_mac = compute_slice_ack_mac(
            exporter_secret,
            &ack.session_id,
            &ack.content_id,
            &state.buyer_nonce,
            ack.cumulative_verified_slices,
            ack.cumulative_verified_bytes,
            ack.cumulative_billable_units,
        );
        if !ct_eq_32(&expected_mac, &ack.session_binding_mac) {
            return Err((
                "invalid_mac",
                "SliceAck session_binding_mac mismatch".to_owned(),
            ));
        }

        // Bound acknowledged counters against sent totals and signed Quote ceilings.
        if ack.cumulative_verified_slices > state.highest_sent_slice {
            return Err((
                "invalid_ack",
                "acknowledged slices exceed slices sent".to_owned(),
            ));
        }
        if ack.cumulative_verified_bytes > state.total_bytes_sent {
            return Err((
                "invalid_ack",
                "acknowledged bytes exceed bytes sent".to_owned(),
            ));
        }
        if ack.cumulative_verified_slices > signed_total_slices {
            return Err((
                "invalid_ack",
                "acknowledged slices exceed signed total_slices".to_owned(),
            ));
        }
        if ack.cumulative_verified_bytes > signed_total_bytes {
            return Err((
                "invalid_ack",
                "acknowledged bytes exceed signed total_bytes".to_owned(),
            ));
        }

        let mut staged = state.accounting.clone();
        let delta = staged
            .apply_ack(
                ack.cumulative_verified_slices,
                ack.cumulative_verified_bytes,
                ack.cumulative_billable_units,
            )
            .map_err(|e| ("protocol_violation", format!("{e:?}")))?;

        state.ack_in_flight = true;
        (
            state.selected_rail.clone(),
            state.pay_to.clone(),
            staged,
            delta,
        )
    };

    let mut guard = AckInFlightGuard {
        shared: Arc::clone(shared),
        session_id: ack.session_id,
        armed: true,
    };

    // Phase 2: Verify voucher outside `shared.sessions` lock so slow/blocking facilitator
    // calls on one session cannot stall other sessions' control loops.
    let verify_res = if let Some(ref x402) = shared.x402_verifier {
        x402.verify_voucher_async(
            ack.session_id,
            &selected_rail,
            &pay_to,
            ack.cumulative_billable_units,
            ack.payment_voucher.as_deref(),
        )
        .await
    } else {
        let voucher_bytes = ack.payment_voucher.clone();
        let rail_for_verify = selected_rail.clone();
        let pay_to_for_verify = pay_to.clone();
        let session_id = ack.session_id;
        let required_units = ack.cumulative_billable_units;
        let shared_for_verify = Arc::clone(shared);

        tokio::task::spawn_blocking(move || {
            let mut verifier = shared_for_verify.verifier.lock().expect("verifier lock");
            verifier.verify_voucher(
                session_id,
                &rail_for_verify,
                &pay_to_for_verify,
                required_units,
                voucher_bytes.as_deref(),
            )
        })
        .await
        .map_err(|join_err| {
            (
                "payment_voucher_invalid",
                format!("voucher verifier task failed: {join_err}"),
            )
        })?
    };

    if let Err(e) = verify_res {
        return Err(("payment_voucher_invalid", e.to_string()));
    }

    // Phase 3: Re-acquire `shared.sessions`, re-check monotonic & sent invariants, then commit.
    let result = {
        let mut sessions = shared.sessions.lock().expect("sessions lock");
        let Some(state) = sessions.get_mut(&ack.session_id) else {
            return Err((
                "unknown_session",
                "session disappeared during verification".to_owned(),
            ));
        };
        if state.buyer_pubkey != *peer_pubkey {
            return Err((
                "buyer_identity_mismatch",
                "buyer identity changed during verification".to_owned(),
            ));
        }
        if ack.cumulative_verified_slices > state.highest_sent_slice
            || ack.cumulative_verified_bytes > state.total_bytes_sent
            || ack.cumulative_verified_slices > signed_total_slices
            || ack.cumulative_verified_bytes > signed_total_bytes
        {
            return Err((
                "invalid_ack",
                "acknowledged counters no longer bounded by sent or signed totals".to_owned(),
            ));
        }
        if ack.cumulative_verified_slices < state.accounting.cumulative_verified_slices()
            || ack.cumulative_verified_bytes < state.accounting.cumulative_verified_bytes()
            || ack.cumulative_billable_units < state.accounting.cumulative_units()
        {
            return Err((
                "protocol_violation",
                "acknowledged counters regressed during verification".to_owned(),
            ));
        }

        state.accounting = staged_accounting;
        if delta.delta_slices > 0 {
            state.unacked_retry_count = 0;
        }
        state.credit_window.on_flow_ack(delta.credit_release_bytes);
        state.last_credit_release_bytes = delta.credit_release_bytes;
        state.last_ack_mac = Some(ack.session_binding_mac);
        state.ack_in_flight = false;

        Ok((
            delta.credit_release_bytes,
            state.credit_window.active_window_bytes(),
        ))
    };

    guard.armed = false;
    result
}

async fn settle_session_inner(
    shared: &Arc<HostShared>,
    session_id: SessionId,
    peer_pubkey: Option<&[u8; 32]>,
) -> Result<SettlementRef, (&'static str, String)> {
    // Phase 1: Snapshot session settlement inputs & reserve `settlement_in_flight` under lock.
    let (selected_rail, pay_to, expected_units) = {
        let mut sessions = shared.sessions.lock().expect("sessions lock");
        let Some(state) = sessions.get_mut(&session_id) else {
            return Err((
                "unknown_session",
                "cannot settle unknown session".to_owned(),
            ));
        };
        if let Some(peer) = peer_pubkey
            && state.buyer_pubkey != *peer
        {
            return Err((
                "buyer_identity_mismatch",
                "SettleSession sender does not match session buyer identity".to_owned(),
            ));
        }
        if state.accounting.cumulative_verified_slices() == 0 {
            return Err((
                "settlement_failed",
                "cannot settle session with zero verified slices".to_owned(),
            ));
        }
        if let Some(existing) = &state.settled_ref {
            return Ok(existing.clone());
        }
        if state.settlement_in_flight {
            return Err((
                "settlement_in_flight",
                "settlement already in progress for session".to_owned(),
            ));
        }

        state.settlement_in_flight = true;
        (
            state.selected_rail.clone(),
            state.pay_to.clone(),
            state.accounting.cumulative_units(),
        )
    };

    let mut guard = SettleInFlightGuard {
        shared: Arc::clone(shared),
        session_id,
        armed: true,
    };

    // Phase 2: Execute facilitator /verify + /settle outside `shared.sessions`.
    let settle_res = if let Some(ref x402) = shared.x402_verifier {
        x402.settle_session_async(session_id, &selected_rail, &pay_to)
            .await
    } else {
        let shared_for_settle = Arc::clone(shared);
        let rail_for_settle = selected_rail.clone();
        let pay_to_for_settle = pay_to.clone();

        tokio::task::spawn_blocking(move || {
            let mut verifier = shared_for_settle.verifier.lock().expect("verifier lock");
            verifier.settle_session(session_id, &rail_for_settle, &pay_to_for_settle)
        })
        .await
        .map_err(|join_err| {
            (
                "settlement_failed",
                format!("settlement task failed: {join_err}"),
            )
        })?
    };

    let settled = match settle_res {
        Ok(ref_val) => ref_val,
        Err(e) => return Err(("settlement_failed", e.to_string())),
    };

    // Phase 3: Re-acquire `shared.sessions`, verify rail & amount against current accounting, commit.
    let result = {
        let mut sessions = shared.sessions.lock().expect("sessions lock");
        let Some(state) = sessions.get_mut(&session_id) else {
            return Err((
                "unknown_session",
                "session disappeared during settlement".to_owned(),
            ));
        };
        if let Some(existing) = &state.settled_ref {
            state.settlement_in_flight = false;
            return Ok(existing.clone());
        }
        if settled.rail != state.selected_rail
            || settled.amount != state.accounting.cumulative_units()
            || settled.amount != expected_units
        {
            state.settlement_in_flight = false;
            return Err((
                "settlement_failed",
                "settled rail or amount does not match host SessionAccounting".to_owned(),
            ));
        }

        state.settled_ref = Some(settled.clone());
        state.settlement_in_flight = false;
        Ok(settled)
    };

    guard.armed = false;
    result
}

fn validate_and_countersign_inner(
    shared: &HostShared,
    peer_pubkey: &[u8; 32],
    receipt: &mut Receipt,
) -> Result<(), (&'static str, String)> {
    let sessions = shared.sessions.lock().expect("sessions lock");
    let Some(state) = sessions.get(&receipt.body.session_id) else {
        return Err((
            "receipt_validation_failed",
            "unknown session_id: host refuses blind countersigning".to_owned(),
        ));
    };
    if state.buyer_pubkey != *peer_pubkey {
        return Err((
            "buyer_identity_mismatch",
            "FinalizeReceipt sender does not match session buyer identity".to_owned(),
        ));
    }
    let Some(last_mac) = state.last_ack_mac.as_ref() else {
        return Err((
            "receipt_validation_failed",
            "no verified SliceAck recorded for session".to_owned(),
        ));
    };
    let Some(settled) = state.settled_ref.as_ref() else {
        return Err((
            "receipt_validation_failed",
            "session must be settled via SettleSession before countersigning".to_owned(),
        ));
    };

    let verified_bytes = state.accounting.cumulative_verified_bytes();
    let expected = ExpectedSessionReceipt {
        session_id: &receipt.body.session_id,
        buyer_nonce: &state.buyer_nonce,
        buyer_pubkey: &state.buyer_pubkey,
        expected_verified_slices: state.accounting.cumulative_verified_slices(),
        expected_verified_bytes: verified_bytes,
        expected_verified_range: ByteRange {
            start: 0,
            end: verified_bytes,
        },
        expected_session_binding_mac: last_mac,
        expected_settlement_ref: settled,
    };

    validate_receipt_against_session(
        &shared.quote,
        receipt,
        &shared.identity.public_key_bytes(),
        &expected,
    )
    .map_err(|e| ("receipt_validation_failed", e.to_string()))?;

    shared
        .identity
        .countersign_receipt_as_host(receipt)
        .map_err(|e| ("receipt_validation_failed", e.to_string()))
}

fn unix_now_ms() -> Result<u64, NodeError> {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| NodeError::Wire(format!("system clock error: {e}")))?;
    u64::try_from(dur.as_millis()).map_err(|_| NodeError::Wire("timestamp overflow".to_owned()))
}

fn ct_eq_32(a: &Digest32, b: &Digest32) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}
