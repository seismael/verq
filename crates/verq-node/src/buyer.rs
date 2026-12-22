//! Security-hardened live `iroh 1.7` QUIC buyer:
//! - Binds `iroh::SecretKey` directly to `Ed25519Identity` so TLS 1.3 authenticates `buyer_key_id`.
//! - Verifies live `Quote` validity window (`verify_quote_live`), TLS host peer ID, and signed
//!   `QuoteBody.total_bytes` before requesting any bytes.
//! - Attaches cumulative payment vouchers (`SliceAck.payment_voucher`) and `buyer_nonce`-bound
//!   MACs on every acknowledged batch.
//! - Requests host-side settlement (`SettleSession` -> `SessionSettled`) before signing
//!   mandatory `buyer_ack_sig` and submitting `FinalizeReceipt`.

use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use iroh::endpoint::{Connection, RecvStream, SendStream, presets};
use iroh::{Endpoint, EndpointAddr, SecretKey};
use serde::{Deserialize, Serialize};
use verq_core::accounting::{AimdCreditWindow, SessionAccounting};
use verq_core::{
    Digest32, Nonce16, SLICE_QUANTUM_BYTES, SessionId, compute_scaled_cumulative_units,
};
use verq_market::bao::{root_bytes_from_content_id, verify_and_decode_slice_range};
use verq_market::{
    ByteRange, Ed25519Identity, MarketError, Quote, RangeRequest, Receipt, ReceiptBody,
    SettlementAdapter, SliceAck, VerificationBundle, compute_slice_ack_mac, verify_quote_live,
};

use crate::wire::{
    ControlMessage, derive_connection_exporter_secret, read_control_msg, read_data_stream_payload,
    write_control_msg,
};
use crate::{NodeError, VERQ_MARKET_ALPN};

const fn default_rate_unit_slices() -> u64 {
    1
}

/// Output returned after a completed in-memory verified transfer + host net settlement.
#[derive(Debug, Clone)]
pub struct TransferOutcome {
    pub quote: Quote,
    pub receipt: Receipt,
    pub verified_bytes: Vec<u8>,
    pub acks_sent: u64,
    pub reconnect_count: u32,
    pub exporter_secrets_used: Vec<[u8; 32]>,
}

impl TransferOutcome {
    /// Produces a canonical CBOR `VerificationBundle` ready for `verq verify` or Python `cbor2`.
    pub fn into_verification_bundle(
        &self,
        host_pubkey: [u8; 32],
        buyer_pubkey: [u8; 32],
    ) -> Result<VerificationBundle, NodeError> {
        Ok(VerificationBundle {
            quote_cbor: self.quote.encode_canonical()?,
            receipt_cbor: self.receipt.encode_canonical()?,
            receipt_body_cbor: self.receipt.body.encode_canonical()?,
            host_pubkey,
            buyer_pubkey,
        })
    }
}

/// Request parameters for streaming a verified multi-GB download directly to disk with resume.
#[derive(Debug, Clone)]
pub struct FetchToFileRequest {
    pub host_addr: EndpointAddr,
    pub host_pubkey: [u8; 32],
    pub rail: String,
    pub session_id: SessionId,
    pub buyer_nonce: Nonce16,
    pub output_path: PathBuf,
    pub max_reconnects: u32,
    /// Optional slice cap for automated crash-and-resume testing; `None` fetches the full file.
    pub stop_after_slices: Option<u64>,
}

/// Output returned after `fetch_verified_to_file` finishes a full verified disk transfer.
#[derive(Debug, Clone)]
pub struct FileTransferOutcome {
    pub quote: Quote,
    pub receipt: Receipt,
    pub output_path: PathBuf,
    pub total_bytes: u64,
    pub total_slices: u64,
    pub resumed_from_bytes: u64,
    pub acks_sent: u64,
    pub reconnect_count: u32,
    pub exporter_secrets_used: Vec<[u8; 32]>,
}

impl FileTransferOutcome {
    /// Produces a canonical CBOR `VerificationBundle` ready for `verq verify` or Python `cbor2`.
    pub fn into_verification_bundle(
        &self,
        host_pubkey: [u8; 32],
        buyer_pubkey: [u8; 32],
    ) -> Result<VerificationBundle, NodeError> {
        Ok(VerificationBundle {
            quote_cbor: self.quote.encode_canonical()?,
            receipt_cbor: self.receipt.encode_canonical()?,
            receipt_body_cbor: self.receipt.body.encode_canonical()?,
            host_pubkey,
            buyer_pubkey,
        })
    }
}

/// Persistent `.verq.resume` checkpoint saved alongside a partial output file for crash recovery.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ResumeCheckpoint {
    session_id: [u8; 16],
    buyer_nonce: [u8; 16],
    quote_id: [u8; 16],
    content_id: Vec<u8>,
    rail: String,
    ask_rate_per_slice: String,
    #[serde(default = "default_rate_unit_slices")]
    rate_unit_slices: u64,
    verified_slices: u64,
    verified_bytes: u64,
    billable_units: String,
    last_session_mac: [u8; 32],
}

/// Live `iroh` QUIC buyer client bound to `Ed25519Identity`.
#[derive(Debug)]
pub struct IrohBuyer {
    identity: Ed25519Identity,
    endpoint: Endpoint,
}

struct ActiveConn {
    conn: Connection,
    ctrl_send: SendStream,
    ctrl_recv: RecvStream,
    exporter_secret: [u8; 32],
}

impl IrohBuyer {
    /// Creates a loopback `iroh` QUIC buyer endpoint whose TLS 1.3 key matches `identity`.
    pub async fn bind(identity: Ed25519Identity) -> Result<Self, NodeError> {
        Self::bind_with_relays(identity, false).await
    }

    /// Creates an `iroh` QUIC buyer endpoint bound to `identity`, optionally enabling N0 relays.
    pub async fn bind_with_relays(
        identity: Ed25519Identity,
        use_relays: bool,
    ) -> Result<Self, NodeError> {
        let secret_key = SecretKey::from_bytes(&identity.secret_seed_bytes());
        let endpoint = if use_relays {
            Endpoint::builder(presets::N0)
                .secret_key(secret_key)
                .bind()
                .await
                .map_err(|e| NodeError::Transport(format!("buyer relay bind failed: {e}")))?
        } else {
            let bind_addr: SocketAddr = ([127, 0, 0, 1], 0).into();
            Endpoint::builder(presets::Minimal)
                .secret_key(secret_key)
                .bind_addr(bind_addr)
                .map_err(|e| NodeError::Transport(format!("buyer bind_addr failed: {e}")))?
                .bind()
                .await
                .map_err(|e| NodeError::Transport(format!("buyer endpoint bind failed: {e}")))?
        };
        Ok(Self { identity, endpoint })
    }

    #[must_use]
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.identity.public_key_bytes()
    }

    /// Computes the companion `.verq.resume` checkpoint path for `output_path`.
    #[must_use]
    pub fn resume_path_for(output_path: &Path) -> PathBuf {
        let mut os = output_path.as_os_str().to_os_string();
        os.push(".verq.resume");
        PathBuf::from(os)
    }

    /// Connects to `host_addr`, validates live `Quote` + signed `total_bytes`, downloads and
    /// verifies all 16 KiB slices into memory, attaches cumulative vouchers on every `SliceAck`,
    /// triggers host-side net settlement, and returns the countersigned `Receipt`.
    #[allow(clippy::too_many_arguments)]
    pub async fn fetch_verified(
        &self,
        host_addr: EndpointAddr,
        host_pubkey: &[u8; 32],
        rail: &str,
        session_id: SessionId,
        buyer_nonce: Nonce16,
        max_reconnects: u32,
        adapter: &mut dyn SettlementAdapter,
    ) -> Result<TransferOutcome, NodeError> {
        let mut active = self
            .open_verified_connection(host_addr.clone(), host_pubkey)
            .await?;
        let mut exporter_secrets_used = vec![active.exporter_secret];

        let quote = fetch_and_verify_quote(&mut active, host_pubkey).await?;
        let total_bytes = quote.body.total_bytes;
        let total_slices = quote.body.total_slices();
        let offer = quote.body.find_offer(rail).ok_or_else(|| {
            NodeError::Wire(format!("rail {rail} not advertised in verified Quote"))
        })?;

        let root_bytes = root_bytes_from_content_id(&quote.body.content_id);
        let mut credit_window = AimdCreditWindow::new(
            quote.body.credit_window.initial_bytes,
            quote.body.credit_window.max_bytes,
        );
        let mut accounting =
            SessionAccounting::new_scaled(offer.ask_rate_per_slice, offer.rate_unit_slices)
                .map_err(MarketError::from)?;
        let mut verified_output = Vec::with_capacity(total_bytes as usize);
        let mut acks_sent: u64 = 0;
        let mut reconnect_count: u32 = 0;
        let mut last_session_mac: Digest32 = [0u8; 32];

        while accounting.cumulative_verified_slices() < total_slices {
            let start_slice = accounting.cumulative_verified_slices();
            let slice_count = compute_batch_slice_count(&credit_window, start_slice, total_slices);

            let req = RangeRequest {
                session_id,
                quote_id: quote.body.quote_id,
                content_id: quote.body.content_id,
                start_slice,
                slice_count,
                buyer_nonce,
                selected_rail: rail.to_owned(),
                buyer_key_id: self.identity.key_id(),
            };

            let verified_batch = match execute_verified_range_step(
                &mut active,
                &req,
                &root_bytes,
                total_bytes,
            )
            .await
            {
                Ok(bytes) => bytes,
                Err(NodeError::StreamSeveredMidSlice { .. }) | Err(NodeError::Transport(_))
                    if reconnect_count < max_reconnects =>
                {
                    active.conn.close(2u8.into(), b"reconnecting_after_drop");
                    reconnect_count += 1;
                    active = self
                        .open_verified_connection(host_addr.clone(), host_pubkey)
                        .await?;
                    exporter_secrets_used.push(active.exporter_secret);
                    credit_window = AimdCreditWindow::new(
                        quote.body.credit_window.initial_bytes,
                        quote.body.credit_window.max_bytes,
                    );
                    continue;
                }
                Err(err) => {
                    active.conn.close(3u8.into(), b"abort");
                    return Err(err);
                }
            };

            let new_slices = start_slice + slice_count;
            let new_bytes = accounting
                .cumulative_verified_bytes()
                .saturating_add(verified_batch.len() as u64);
            let new_units = compute_scaled_cumulative_units(
                new_slices,
                offer.ask_rate_per_slice,
                offer.rate_unit_slices,
            );

            let payment_voucher = adapter.authorize_voucher(session_id, new_units)?;
            let delta = accounting
                .apply_ack(new_slices, new_bytes, new_units)
                .map_err(MarketError::from)?;
            credit_window.on_flow_ack(delta.credit_release_bytes);
            verified_output.extend_from_slice(&verified_batch);

            last_session_mac = send_and_confirm_ack(
                &mut active,
                session_id,
                quote.body.content_id,
                buyer_nonce,
                new_slices,
                new_bytes,
                new_units,
                payment_voucher,
            )
            .await?;
            acks_sent += 1;
        }

        let countersigned = settle_and_finalize_receipt(
            &mut active,
            &self.identity,
            &quote,
            rail,
            session_id,
            buyer_nonce,
            &accounting,
            last_session_mac,
        )
        .await?;

        active.conn.close(0u8.into(), b"done");

        Ok(TransferOutcome {
            quote,
            receipt: countersigned,
            verified_bytes: verified_output,
            acks_sent,
            reconnect_count,
            exporter_secrets_used,
        })
    }

    /// Streams a multi-GB verified download directly to `req.output_path` in constant RAM,
    /// persisting `.verq.resume` after every host-accepted batch and settling once net on the host.
    pub async fn fetch_verified_to_file(
        &self,
        req: FetchToFileRequest,
        adapter: &mut dyn SettlementAdapter,
    ) -> Result<FileTransferOutcome, NodeError> {
        let mut active = self
            .open_verified_connection(req.host_addr.clone(), &req.host_pubkey)
            .await?;
        let mut exporter_secrets_used = vec![active.exporter_secret];

        let quote = fetch_and_verify_quote(&mut active, &req.host_pubkey).await?;
        let total_bytes = quote.body.total_bytes;
        let total_slices = quote.body.total_slices();
        let offer = quote.body.find_offer(&req.rail).ok_or_else(|| {
            NodeError::Wire(format!(
                "rail {} not advertised in verified Quote",
                req.rail
            ))
        })?;

        let resume_path = Self::resume_path_for(&req.output_path);
        let (
            session_id,
            buyer_nonce,
            mut accounting,
            mut last_session_mac,
            mut out_file,
            resumed_from_bytes,
        ) = if resume_path.exists() {
            let raw_json = fs::read_to_string(&resume_path)?;
            let cp: ResumeCheckpoint = serde_json::from_str(&raw_json).map_err(|e| {
                NodeError::ResumeMismatch(format!("corrupt resume checkpoint JSON: {e}"))
            })?;

            let cp_rate = cp.ask_rate_per_slice.parse::<u128>().map_err(|_| {
                NodeError::ResumeMismatch("invalid ask_rate_per_slice in checkpoint".to_owned())
            })?;
            let cp_units = cp.billable_units.parse::<u128>().map_err(|_| {
                NodeError::ResumeMismatch("invalid billable_units in checkpoint".to_owned())
            })?;

            if cp.quote_id != quote.body.quote_id
                || cp.content_id.as_slice() != quote.body.content_id.to_bytes()
                || cp.rail != req.rail
                || cp_rate != offer.ask_rate_per_slice
                || cp.rate_unit_slices != offer.rate_unit_slices
            {
                return Err(NodeError::ResumeMismatch(
                    "existing .verq.resume does not match host Quote/ContentId/rail/rate"
                        .to_owned(),
                ));
            }

            let mut file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&req.output_path)?;
            let disk_len = file.metadata()?.len();
            if disk_len < cp.verified_bytes {
                return Err(NodeError::ResumeMismatch(format!(
                    "partial file shorter than checkpoint ({disk_len} < {})",
                    cp.verified_bytes
                )));
            }
            file.set_len(cp.verified_bytes)?;
            file.seek(SeekFrom::Start(cp.verified_bytes))?;

            let resumed_acct = SessionAccounting::resume_scaled(
                offer.ask_rate_per_slice,
                offer.rate_unit_slices,
                cp.verified_slices,
                cp.verified_bytes,
                cp_units,
            )
            .map_err(MarketError::from)?;

            if cp_units > 0 {
                let _ = adapter.authorize_voucher(cp.session_id, cp_units)?;
            }

            (
                cp.session_id,
                cp.buyer_nonce,
                resumed_acct,
                cp.last_session_mac,
                file,
                cp.verified_bytes,
            )
        } else {
            if let Some(parent) = req.output_path.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }
            let file = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&req.output_path)?;
            let fresh_acct =
                SessionAccounting::new_scaled(offer.ask_rate_per_slice, offer.rate_unit_slices)
                    .map_err(MarketError::from)?;
            (
                req.session_id,
                req.buyer_nonce,
                fresh_acct,
                [0u8; 32],
                file,
                0u64,
            )
        };

        let root_bytes = root_bytes_from_content_id(&quote.body.content_id);
        let mut credit_window = AimdCreditWindow::new(
            quote.body.credit_window.initial_bytes,
            quote.body.credit_window.max_bytes,
        );
        let mut acks_sent: u64 = 0;
        let mut reconnect_count: u32 = 0;
        let target_slices = req
            .stop_after_slices
            .map_or(total_slices, |cap| cap.min(total_slices));

        while accounting.cumulative_verified_slices() < target_slices {
            let start_slice = accounting.cumulative_verified_slices();
            let slice_count = compute_batch_slice_count(&credit_window, start_slice, target_slices);

            let range_req = RangeRequest {
                session_id,
                quote_id: quote.body.quote_id,
                content_id: quote.body.content_id,
                start_slice,
                slice_count,
                buyer_nonce,
                selected_rail: req.rail.clone(),
                buyer_key_id: self.identity.key_id(),
            };

            let verified_batch = match execute_verified_range_step(
                &mut active,
                &range_req,
                &root_bytes,
                total_bytes,
            )
            .await
            {
                Ok(bytes) => bytes,
                Err(NodeError::StreamSeveredMidSlice { .. }) | Err(NodeError::Transport(_))
                    if reconnect_count < req.max_reconnects =>
                {
                    active.conn.close(2u8.into(), b"reconnecting_after_drop");
                    reconnect_count += 1;
                    active = self
                        .open_verified_connection(req.host_addr.clone(), &req.host_pubkey)
                        .await?;
                    exporter_secrets_used.push(active.exporter_secret);
                    credit_window = AimdCreditWindow::new(
                        quote.body.credit_window.initial_bytes,
                        quote.body.credit_window.max_bytes,
                    );
                    continue;
                }
                Err(err) => {
                    active.conn.close(3u8.into(), b"abort");
                    return Err(err);
                }
            };

            out_file.write_all(&verified_batch)?;
            out_file.flush()?;

            let new_slices = start_slice + slice_count;
            let new_bytes = accounting
                .cumulative_verified_bytes()
                .saturating_add(verified_batch.len() as u64);
            let new_units = compute_scaled_cumulative_units(
                new_slices,
                offer.ask_rate_per_slice,
                offer.rate_unit_slices,
            );

            let payment_voucher = adapter.authorize_voucher(session_id, new_units)?;
            let delta = accounting
                .apply_ack(new_slices, new_bytes, new_units)
                .map_err(MarketError::from)?;
            credit_window.on_flow_ack(delta.credit_release_bytes);

            last_session_mac = send_and_confirm_ack(
                &mut active,
                session_id,
                quote.body.content_id,
                buyer_nonce,
                new_slices,
                new_bytes,
                new_units,
                payment_voucher,
            )
            .await?;
            acks_sent += 1;

            let checkpoint = ResumeCheckpoint {
                session_id,
                buyer_nonce,
                quote_id: quote.body.quote_id,
                content_id: quote.body.content_id.to_bytes().to_vec(),
                rail: req.rail.clone(),
                ask_rate_per_slice: offer.ask_rate_per_slice.to_string(),
                rate_unit_slices: offer.rate_unit_slices,
                verified_slices: new_slices,
                verified_bytes: new_bytes,
                billable_units: new_units.to_string(),
                last_session_mac,
            };
            let cp_json = serde_json::to_string_pretty(&checkpoint)
                .map_err(|e| NodeError::Wire(format!("checkpoint serialize failed: {e}")))?;
            fs::write(&resume_path, cp_json)?;
        }

        if accounting.cumulative_verified_slices() < total_slices {
            out_file.sync_data()?;
            active.conn.close(4u8.into(), b"paused_with_checkpoint");
            return Err(NodeError::StreamSeveredMidSlice { received_bytes: 0 });
        }

        out_file.sync_data()?;
        let countersigned = settle_and_finalize_receipt(
            &mut active,
            &self.identity,
            &quote,
            &req.rail,
            session_id,
            buyer_nonce,
            &accounting,
            last_session_mac,
        )
        .await?;

        let _ = fs::remove_file(&resume_path);
        active.conn.close(0u8.into(), b"done");

        Ok(FileTransferOutcome {
            quote,
            receipt: countersigned,
            output_path: req.output_path,
            total_bytes,
            total_slices,
            resumed_from_bytes,
            acks_sent,
            reconnect_count,
            exporter_secrets_used,
        })
    }

    /// Low-level helper used by adversarial & Gate 3 tests to open a raw control connection.
    pub async fn connect_raw(
        &self,
        host_addr: EndpointAddr,
    ) -> Result<(Connection, SendStream, RecvStream, [u8; 32]), NodeError> {
        let active = self.open_connection(host_addr).await?;
        Ok((
            active.conn,
            active.ctrl_send,
            active.ctrl_recv,
            active.exporter_secret,
        ))
    }

    /// Gracefully closes the buyer endpoint.
    pub async fn shutdown(self) {
        self.endpoint.close().await;
    }

    async fn open_verified_connection(
        &self,
        host_addr: EndpointAddr,
        expected_host_pubkey: &[u8; 32],
    ) -> Result<ActiveConn, NodeError> {
        let active = self.open_connection(host_addr).await?;
        let remote_pubkey = *active.conn.remote_id().as_bytes();
        if remote_pubkey != *expected_host_pubkey {
            active.conn.close(5u8.into(), b"host_identity_mismatch");
            return Err(NodeError::Market(MarketError::CryptoFailed(
                "TLS peer host identity does not match expected host_pubkey",
            )));
        }
        Ok(active)
    }

    async fn open_connection(&self, host_addr: EndpointAddr) -> Result<ActiveConn, NodeError> {
        let conn = self
            .endpoint
            .connect(host_addr, VERQ_MARKET_ALPN)
            .await
            .map_err(|e| NodeError::Transport(format!("buyer connect failed: {e}")))?;
        let exporter_secret = derive_connection_exporter_secret(&conn)?;
        let (ctrl_send, ctrl_recv) = conn
            .open_bi()
            .await
            .map_err(|e| NodeError::Transport(format!("buyer open control stream failed: {e}")))?;
        Ok(ActiveConn {
            conn,
            ctrl_send,
            ctrl_recv,
            exporter_secret,
        })
    }
}

async fn fetch_and_verify_quote(
    active: &mut ActiveConn,
    host_pubkey: &[u8; 32],
) -> Result<Quote, NodeError> {
    write_control_msg(&mut active.ctrl_send, &ControlMessage::GetQuote).await?;
    let quote = match read_control_msg(&mut active.ctrl_recv).await? {
        Some(ControlMessage::Quote(quote)) => quote,
        Some(ControlMessage::Error { code, message }) => {
            return Err(NodeError::RemoteError { code, message });
        }
        other => {
            return Err(NodeError::Wire(format!(
                "expected Quote response, got {other:?}"
            )));
        }
    };
    verify_quote_live(&quote, host_pubkey, unix_now_ms()?)?;
    Ok(quote)
}

fn compute_batch_slice_count(
    credit_window: &AimdCreditWindow,
    start_slice: u64,
    target_slices: u64,
) -> u64 {
    let max_slices_in_window =
        (u64::from(credit_window.active_window_bytes()) / SLICE_QUANTUM_BYTES as u64).max(1);
    let remaining = target_slices.saturating_sub(start_slice);
    max_slices_in_window.min(remaining)
}

async fn execute_verified_range_step(
    active: &mut ActiveConn,
    req: &RangeRequest,
    root_bytes: &Digest32,
    total_bytes: u64,
) -> Result<Vec<u8>, NodeError> {
    write_control_msg(
        &mut active.ctrl_send,
        &ControlMessage::RangeRequest(req.clone()),
    )
    .await?;
    match read_control_msg(&mut active.ctrl_recv).await? {
        Some(ControlMessage::RangeAccepted { .. }) => {}
        Some(ControlMessage::Error { code, message }) => {
            return Err(NodeError::RemoteError { code, message });
        }
        other => {
            return Err(NodeError::Wire(format!(
                "expected RangeAccepted, got {other:?}"
            )));
        }
    }

    let (_data_send, mut data_recv) = active
        .conn
        .accept_bi()
        .await
        .map_err(|_| NodeError::StreamSeveredMidSlice { received_bytes: 0 })?;
    let (rx_start, rx_count, encoded_bao) = read_data_stream_payload(&mut data_recv).await?;
    if rx_start != req.start_slice || rx_count != req.slice_count {
        return Err(NodeError::Wire(
            "data stream slice bounds mismatch".to_owned(),
        ));
    }

    verify_and_decode_slice_range(
        root_bytes,
        total_bytes,
        req.start_slice,
        req.slice_count,
        &encoded_bao,
    )
    .map_err(|err| match err {
        MarketError::SliceVerificationFailed {
            slice_index,
            reason,
        } => NodeError::BaoVerificationFailed {
            slice_index,
            reason,
        },
        other => NodeError::Market(other),
    })
}

#[allow(clippy::too_many_arguments)]
async fn send_and_confirm_ack(
    active: &mut ActiveConn,
    session_id: SessionId,
    content_id: verq_core::ContentId,
    buyer_nonce: Nonce16,
    cumulative_verified_slices: u64,
    cumulative_verified_bytes: u64,
    cumulative_billable_units: u128,
    payment_voucher: Option<Vec<u8>>,
) -> Result<Digest32, NodeError> {
    let mac = compute_slice_ack_mac(
        &active.exporter_secret,
        &session_id,
        &content_id,
        &buyer_nonce,
        cumulative_verified_slices,
        cumulative_verified_bytes,
        cumulative_billable_units,
    );
    let ack = SliceAck {
        session_id,
        content_id,
        cumulative_verified_slices,
        cumulative_verified_bytes,
        cumulative_billable_units,
        session_binding_mac: mac,
        payment_voucher,
    };
    write_control_msg(&mut active.ctrl_send, &ControlMessage::SliceAck(ack)).await?;
    match read_control_msg(&mut active.ctrl_recv).await? {
        Some(ControlMessage::AckAccepted { .. }) => Ok(mac),
        Some(ControlMessage::Error { code, message }) => {
            Err(NodeError::RemoteError { code, message })
        }
        other => Err(NodeError::Wire(format!(
            "expected AckAccepted, got {other:?}"
        ))),
    }
}

#[allow(clippy::too_many_arguments)]
async fn settle_and_finalize_receipt(
    active: &mut ActiveConn,
    identity: &Ed25519Identity,
    quote: &Quote,
    rail: &str,
    session_id: SessionId,
    buyer_nonce: Nonce16,
    accounting: &SessionAccounting,
    last_session_mac: Digest32,
) -> Result<Receipt, NodeError> {
    // 1. Ask host to execute net settlement on the highest verified voucher.
    write_control_msg(
        &mut active.ctrl_send,
        &ControlMessage::SettleSession { session_id },
    )
    .await?;
    let settlement_ref = match read_control_msg(&mut active.ctrl_recv).await? {
        Some(ControlMessage::SessionSettled(sr)) => sr,
        Some(ControlMessage::Error { code, message }) => {
            return Err(NodeError::RemoteError { code, message });
        }
        other => {
            return Err(NodeError::Wire(format!(
                "expected SessionSettled, got {other:?}"
            )));
        }
    };

    if settlement_ref.rail != rail || settlement_ref.amount != accounting.cumulative_units() {
        return Err(NodeError::Wire(
            "host SessionSettled rail or amount does not match buyer SessionAccounting".to_owned(),
        ));
    }

    // 2. Build ReceiptBody over host-settled reference and sign mandatory buyer_ack_sig.
    let final_bytes = accounting.cumulative_verified_bytes();
    let receipt_body = ReceiptBody {
        session_id,
        quote_id: quote.body.quote_id,
        content_id: quote.body.content_id,
        buyer_nonce,
        verified_slices: accounting.cumulative_verified_slices(),
        verified_bytes: final_bytes,
        verified_range: ByteRange {
            start: 0,
            end: final_bytes,
        },
        session_binding_mac: last_session_mac,
        settlement_ref,
    };
    let buyer_signed = identity.sign_receipt_as_buyer(receipt_body)?;

    // 3. Submit to host for strict session validation & countersignature.
    write_control_msg(
        &mut active.ctrl_send,
        &ControlMessage::FinalizeReceipt(buyer_signed),
    )
    .await?;
    match read_control_msg(&mut active.ctrl_recv).await? {
        Some(ControlMessage::ReceiptCountersigned(r)) => Ok(r),
        Some(ControlMessage::Error { code, message }) => {
            Err(NodeError::RemoteError { code, message })
        }
        other => Err(NodeError::Wire(format!(
            "expected ReceiptCountersigned, got {other:?}"
        ))),
    }
}

fn unix_now_ms() -> Result<u64, NodeError> {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| NodeError::Wire(format!("system clock error: {e}")))?;
    u64::try_from(dur.as_millis()).map_err(|_| NodeError::Wire("timestamp overflow".to_owned()))
}
