//! Live `iroh 1.7` QUIC buyer supporting both in-memory test fetches (`fetch_verified`) and
//! multi-GB constant-RAM disk-streaming fetches with persistent `.verq.resume` crash checkpoints
//! (`fetch_verified_to_file`), across both v0.1 per-slice and v0.2 scaled pricing.

use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use iroh::endpoint::{Connection, RecvStream, SendStream, presets};
use iroh::{Endpoint, EndpointAddr};
use serde::{Deserialize, Serialize};
use verq_core::accounting::{AimdCreditWindow, SessionAccounting};
use verq_core::{
    Digest32, Nonce16, SLICE_QUANTUM_BYTES, SessionId, compute_scaled_cumulative_units,
};
use verq_market::bao::{root_bytes_from_content_id, verify_and_decode_slice_range};
use verq_market::{
    ByteRange, Ed25519Identity, MarketError, Quote, RangeRequest, Receipt, ReceiptBody,
    SettlementAdapter, SliceAck, VerificationBundle, compute_slice_ack_mac, verify_quote_offline,
};

use crate::wire::{
    ControlMessage, derive_connection_exporter_secret, read_control_msg, read_data_stream_payload,
    write_control_msg,
};
use crate::{NodeError, VERQ_MARKET_ALPN};

const fn default_rate_unit_slices() -> u64 {
    1
}

/// Output returned after a completed in-memory verified transfer + single net settlement.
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

/// Live `iroh` QUIC buyer client.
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
    /// Creates a loopback `iroh` QUIC buyer endpoint.
    pub async fn bind(identity: Ed25519Identity) -> Result<Self, NodeError> {
        Self::bind_with_relays(identity, false).await
    }

    /// Creates an `iroh` QUIC buyer endpoint, optionally enabling `presets::N0` NAT relays.
    pub async fn bind_with_relays(
        identity: Ed25519Identity,
        use_relays: bool,
    ) -> Result<Self, NodeError> {
        let endpoint = if use_relays {
            Endpoint::builder(presets::N0)
                .bind()
                .await
                .map_err(|e| NodeError::Transport(format!("buyer relay bind failed: {e}")))?
        } else {
            let bind_addr: SocketAddr = ([127, 0, 0, 1], 0).into();
            Endpoint::builder(presets::Minimal)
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

    /// Connects to `host_addr`, validates `Quote`, downloads and verifies all 16 KiB slices
    /// into memory (used by in-memory unit & gate tests), settles once net, and returns `Receipt`.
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
        let mut active = self.open_connection(host_addr.clone()).await?;
        let mut exporter_secrets_used = vec![active.exporter_secret];

        let (quote, total_bytes, total_slices) =
            fetch_and_verify_quote(&mut active, host_pubkey).await?;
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
                    active = self.open_connection(host_addr.clone()).await?;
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

            adapter.authorize_voucher(session_id, new_units)?;
            let delta = accounting
                .apply_ack(new_slices, new_bytes, new_units)
                .map_err(MarketError::from)?;
            credit_window.on_flow_ack(delta.credit_release_bytes);
            verified_output.extend_from_slice(&verified_batch);

            last_session_mac = send_and_confirm_ack(
                &mut active,
                session_id,
                quote.body.content_id,
                new_slices,
                new_bytes,
                new_units,
            )
            .await?;
            acks_sent += 1;
        }

        let countersigned = finalize_and_countersign(
            &mut active,
            &self.identity,
            &quote,
            session_id,
            buyer_nonce,
            &accounting,
            last_session_mac,
            adapter,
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

    /// Streams a multi-GB verified download directly to `req.output_path` in constant RAM
    /// (~4 MiB peak window buffer), persisting `.verq.resume` after every acknowledged batch so
    /// interrupted CLI runs resume strictly at `cumulative_verified_bytes` with zero double-count.
    pub async fn fetch_verified_to_file(
        &self,
        req: FetchToFileRequest,
        adapter: &mut dyn SettlementAdapter,
    ) -> Result<FileTransferOutcome, NodeError> {
        let mut active = self.open_connection(req.host_addr.clone()).await?;
        let mut exporter_secrets_used = vec![active.exporter_secret];

        let (quote, total_bytes, total_slices) =
            fetch_and_verify_quote(&mut active, &req.host_pubkey).await?;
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
                adapter.authorize_voucher(cp.session_id, cp_units)?;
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
                    active = self.open_connection(req.host_addr.clone()).await?;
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

            adapter.authorize_voucher(session_id, new_units)?;
            let delta = accounting
                .apply_ack(new_slices, new_bytes, new_units)
                .map_err(MarketError::from)?;
            credit_window.on_flow_ack(delta.credit_release_bytes);

            last_session_mac = send_and_confirm_ack(
                &mut active,
                session_id,
                quote.body.content_id,
                new_slices,
                new_bytes,
                new_units,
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
        let countersigned = finalize_and_countersign(
            &mut active,
            &self.identity,
            &quote,
            session_id,
            buyer_nonce,
            &accounting,
            last_session_mac,
            adapter,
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

    /// Low-level helper used by Gate 3 tests to open a raw control connection without auto-acking.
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
) -> Result<(Quote, u64, u64), NodeError> {
    write_control_msg(&mut active.ctrl_send, &ControlMessage::GetQuote).await?;
    let (quote, total_bytes, total_slices) = match read_control_msg(&mut active.ctrl_recv).await? {
        Some(ControlMessage::Quote {
            quote,
            total_bytes,
            total_slices,
        }) => (quote, total_bytes, total_slices),
        Some(ControlMessage::Error { code, message }) => {
            return Err(NodeError::RemoteError { code, message });
        }
        other => {
            return Err(NodeError::Wire(format!(
                "expected Quote response, got {other:?}"
            )));
        }
    };
    verify_quote_offline(&quote, host_pubkey)?;
    Ok((quote, total_bytes, total_slices))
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

async fn send_and_confirm_ack(
    active: &mut ActiveConn,
    session_id: SessionId,
    content_id: verq_core::ContentId,
    cumulative_verified_slices: u64,
    cumulative_verified_bytes: u64,
    cumulative_billable_units: u128,
) -> Result<Digest32, NodeError> {
    let mac = compute_slice_ack_mac(
        &active.exporter_secret,
        &session_id,
        &content_id,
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
async fn finalize_and_countersign(
    active: &mut ActiveConn,
    identity: &Ed25519Identity,
    quote: &Quote,
    session_id: SessionId,
    buyer_nonce: Nonce16,
    accounting: &SessionAccounting,
    last_session_mac: Digest32,
    adapter: &mut dyn SettlementAdapter,
) -> Result<Receipt, NodeError> {
    let settlement_ref = adapter.settle_session(session_id, accounting.cumulative_units())?;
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
