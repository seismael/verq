//! Live `iroh 1.7` QUIC buyer verifying every 16 KiB `bao-tree` slice against `iroh_blobs::Hash`,
//! deriving `SliceAck` MACs from `Connection::export_keying_material()`, resuming cleanly across
//! real QUIC disconnects, and settling once net at session close.

use std::net::SocketAddr;

use iroh::endpoint::{Connection, RecvStream, SendStream, presets};
use iroh::{Endpoint, EndpointAddr};
use verq_core::accounting::{AimdCreditWindow, SessionAccounting};
use verq_core::{Digest32, Nonce16, SLICE_QUANTUM_BYTES, SessionId, compute_cumulative_units};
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

/// Output returned after a completed verified transfer + single net settlement.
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
    /// Produces a canonical CBOR `VerificationBundle` ready for `conformance/python/verify_receipt.py`.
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
        let bind_addr: SocketAddr = ([127, 0, 0, 1], 0).into();
        let endpoint = Endpoint::builder(presets::Minimal)
            .bind_addr(bind_addr)
            .map_err(|e| NodeError::Transport(format!("buyer bind_addr failed: {e}")))?
            .bind()
            .await
            .map_err(|e| NodeError::Transport(format!("buyer endpoint bind failed: {e}")))?;
        Ok(Self { identity, endpoint })
    }

    #[must_use]
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.identity.public_key_bytes()
    }

    /// Connects to `host_addr`, validates `Quote`, downloads and verifies all 16 KiB slices
    /// (reconnecting on hard QUIC severance and resuming at exact `cumulative_verified_bytes`),
    /// settles once net via `adapter`, and returns the countersigned `Receipt`.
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

        write_control_msg(&mut active.ctrl_send, &ControlMessage::GetQuote).await?;
        let (quote, total_bytes, total_slices) =
            match read_control_msg(&mut active.ctrl_recv).await? {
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
        let offer = quote.body.find_offer(rail).ok_or_else(|| {
            NodeError::Wire(format!("rail {rail} not advertised in verified Quote"))
        })?;

        let root_bytes = root_bytes_from_content_id(&quote.body.content_id);
        let mut credit_window = AimdCreditWindow::new(
            quote.body.credit_window.initial_bytes,
            quote.body.credit_window.max_bytes,
        );
        let mut accounting = SessionAccounting::new(offer.ask_rate_per_slice);
        let mut verified_output = Vec::with_capacity(total_bytes as usize);
        let mut acks_sent: u64 = 0;
        let mut reconnect_count: u32 = 0;
        let mut last_session_mac: Digest32 = [0u8; 32];

        while accounting.cumulative_verified_slices() < total_slices {
            let start_slice = accounting.cumulative_verified_slices();
            let max_slices_in_window = (u64::from(credit_window.active_window_bytes())
                / SLICE_QUANTUM_BYTES as u64)
                .max(1);
            let remaining = total_slices - start_slice;
            let slice_count = max_slices_in_window.min(remaining);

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

            let step_res: Result<Vec<u8>, NodeError> = async {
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
                let (rx_start, rx_count, encoded_bao) =
                    read_data_stream_payload(&mut data_recv).await?;
                if rx_start != start_slice || rx_count != slice_count {
                    return Err(NodeError::Wire(
                        "data stream slice bounds mismatch".to_owned(),
                    ));
                }

                verify_and_decode_slice_range(
                    &root_bytes,
                    total_bytes,
                    start_slice,
                    slice_count,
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
            .await;

            let verified_batch = match step_res {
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
            let new_units = compute_cumulative_units(new_slices, offer.ask_rate_per_slice);

            adapter.authorize_voucher(session_id, new_units)?;
            let delta = accounting
                .apply_ack(new_slices, new_bytes, new_units)
                .map_err(MarketError::from)?;
            credit_window.on_flow_ack(delta.credit_release_bytes);
            verified_output.extend_from_slice(&verified_batch);

            let mac = compute_slice_ack_mac(
                &active.exporter_secret,
                &session_id,
                &quote.body.content_id,
                new_slices,
                new_bytes,
                new_units,
            );
            last_session_mac = mac;

            let ack = SliceAck {
                session_id,
                content_id: quote.body.content_id,
                cumulative_verified_slices: new_slices,
                cumulative_verified_bytes: new_bytes,
                cumulative_billable_units: new_units,
                session_binding_mac: mac,
            };
            write_control_msg(&mut active.ctrl_send, &ControlMessage::SliceAck(ack)).await?;
            acks_sent += 1;

            match read_control_msg(&mut active.ctrl_recv).await? {
                Some(ControlMessage::AckAccepted { .. }) => {}
                Some(ControlMessage::Error { code, message }) => {
                    return Err(NodeError::RemoteError { code, message });
                }
                other => {
                    return Err(NodeError::Wire(format!(
                        "expected AckAccepted, got {other:?}"
                    )));
                }
            }
        }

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
        let buyer_signed = self.identity.sign_receipt_as_buyer(receipt_body)?;

        write_control_msg(
            &mut active.ctrl_send,
            &ControlMessage::FinalizeReceipt(buyer_signed),
        )
        .await?;
        let countersigned = match read_control_msg(&mut active.ctrl_recv).await? {
            Some(ControlMessage::ReceiptCountersigned(r)) => r,
            Some(ControlMessage::Error { code, message }) => {
                return Err(NodeError::RemoteError { code, message });
            }
            other => {
                return Err(NodeError::Wire(format!(
                    "expected ReceiptCountersigned, got {other:?}"
                )));
            }
        };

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
