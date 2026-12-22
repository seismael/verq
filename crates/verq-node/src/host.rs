//! Live `iroh 1.7` QUIC host serving a disk-backed or memory-backed `BaoBlob` (`iroh_blobs::Hash`)
//! under single-connection ALPN `verq-market/0` (supporting v0.1 per-slice & v0.2 scaled offers).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use iroh::endpoint::{Connection, presets};
use iroh::{Endpoint, EndpointAddr, Watcher};
use tokio::task::JoinHandle;
use verq_core::accounting::{AimdCreditWindow, SessionAccounting};
use verq_core::{Digest32, QuoteId, SLICE_QUANTUM_BYTES, SessionId};
use verq_market::{
    CreditWindowParams, Ed25519Identity, Quote, QuoteBody, RailOffer, RangeRequest, SlaCommitment,
    SliceAck, ValidityWindow, compute_slice_ack_mac,
    types::{MARKET_SCHEMA_VERSION_V1, MARKET_SCHEMA_VERSION_V2},
};

use crate::bao::BaoBlob;
use crate::wire::{
    ControlMessage, derive_connection_exporter_secret, read_control_msg, write_control_msg,
    write_data_stream_payload,
};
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
#[derive(Debug, Clone)]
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
}

/// Persistent session state surviving across QUIC reconnects.
#[derive(Debug)]
struct PersistentHostSession {
    selected_rail: String,
    credit_window: AimdCreditWindow,
    accounting: SessionAccounting,
    highest_sent_slice: u64,
    unacked_retry_count: u32,
    total_bytes_sent: u64,
    last_credit_release_bytes: u64,
}

#[derive(Debug)]
struct HostShared {
    identity: Ed25519Identity,
    quote: Quote,
    blob: BaoBlob,
    fault: FaultMode,
    fault_fired: AtomicBool,
    sessions: Mutex<HashMap<SessionId, PersistentHostSession>>,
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
    /// Convenience loopback spawner retained for v0.1 automated test suites (`rate_unit_slices = 1`).
    pub async fn spawn(
        identity: Ed25519Identity,
        blob: BaoBlob,
        rail: impl Into<String>,
        ask_rate_per_slice: u128,
        pay_to: Vec<u8>,
        credit_window: CreditWindowParams,
        fault: FaultMode,
    ) -> Result<Self, NodeError> {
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
                not_before_ms: 1_766_000_000_000,
                not_after_ms: 1_766_999_999_999,
            },
            bind_addr: Some(([127, 0, 0, 1], 0).into()),
            use_relays: false,
            fault,
        })
        .await
    }

    /// Spawns a live `iroh` QUIC host configured for local, LAN, or relay-assisted NAT traversal.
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
        };
        let quote = config.identity.sign_quote(quote_body)?;

        let endpoint = if config.use_relays {
            let mut builder = Endpoint::builder(presets::N0).alpns(vec![VERQ_MARKET_ALPN.to_vec()]);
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
    let exporter_secret = derive_connection_exporter_secret(&conn)?;
    *shared.last_exporter_secret.lock().expect("exporter lock") = Some(exporter_secret);

    let (mut ctrl_send, mut ctrl_recv) = conn
        .accept_bi()
        .await
        .map_err(|e| NodeError::Transport(format!("host accept control stream failed: {e}")))?;

    while let Some(msg) = read_control_msg(&mut ctrl_recv).await? {
        match msg {
            ControlMessage::GetQuote => {
                write_control_msg(
                    &mut ctrl_send,
                    &ControlMessage::Quote {
                        quote: shared.quote.clone(),
                        total_bytes: shared.blob.total_bytes(),
                        total_slices: shared.blob.total_slices(),
                    },
                )
                .await?;
            }
            ControlMessage::RangeRequest(req) => match authorize_range(&shared, &req) {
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
                match apply_slice_ack(&shared, &exporter_secret, &ack) {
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
            ControlMessage::FinalizeReceipt(mut receipt) => {
                shared.identity.countersign_receipt_as_host(&mut receipt)?;
                write_control_msg(
                    &mut ctrl_send,
                    &ControlMessage::ReceiptCountersigned(receipt),
                )
                .await?;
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

fn authorize_range(shared: &HostShared, req: &RangeRequest) -> Result<(), (&'static str, String)> {
    if req.quote_id != shared.quote.body.quote_id || req.content_id != shared.quote.body.content_id
    {
        return Err((
            "invalid_request",
            "quote_id or content_id mismatch".to_owned(),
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

    let initial_accounting =
        SessionAccounting::new_scaled(offer.ask_rate_per_slice, offer.rate_unit_slices).map_err(
            |_| {
                (
                    "invalid_quote",
                    "invalid rate_unit_slices in Quote".to_owned(),
                )
            },
        )?;

    let mut sessions = shared.sessions.lock().expect("sessions lock");
    let state = sessions
        .entry(req.session_id)
        .or_insert_with(|| PersistentHostSession {
            selected_rail: req.selected_rail.clone(),
            credit_window: AimdCreditWindow::new(
                shared.quote.body.credit_window.initial_bytes,
                shared.quote.body.credit_window.max_bytes,
            ),
            accounting: initial_accounting,
            highest_sent_slice: 0,
            unacked_retry_count: 0,
            total_bytes_sent: 0,
            last_credit_release_bytes: 0,
        });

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

fn apply_slice_ack(
    shared: &HostShared,
    exporter_secret: &[u8; 32],
    ack: &SliceAck,
) -> Result<(u64, u32), (&'static str, String)> {
    if ack.content_id != shared.quote.body.content_id {
        return Err(("invalid_ack", "ContentId mismatch".to_owned()));
    }

    let expected_mac = compute_slice_ack_mac(
        exporter_secret,
        &ack.session_id,
        &ack.content_id,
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

    let mut sessions = shared.sessions.lock().expect("sessions lock");
    let Some(state) = sessions.get_mut(&ack.session_id) else {
        return Err(("unknown_session", "session not initialized".to_owned()));
    };

    let delta = state
        .accounting
        .apply_ack(
            ack.cumulative_verified_slices,
            ack.cumulative_verified_bytes,
            ack.cumulative_billable_units,
        )
        .map_err(|e| ("protocol_violation", format!("{e:?}")))?;

    if delta.delta_slices > 0 {
        state.unacked_retry_count = 0;
    }
    state.credit_window.on_flow_ack(delta.credit_release_bytes);
    state.last_credit_release_bytes = delta.credit_release_bytes;

    Ok((
        delta.credit_release_bytes,
        state.credit_window.active_window_bytes(),
    ))
}

fn ct_eq_32(a: &Digest32, b: &Digest32) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}
