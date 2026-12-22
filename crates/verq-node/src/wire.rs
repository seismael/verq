//! Async length-prefixed framing for Control Stream 0 and Data Streams 1..N over `iroh::endpoint::Connection`,
//! plus shared TLS exporter key extraction (`Connection::export_keying_material`).
//!
//! `ControlMessage::Quote` carries ONLY the signed `Quote` (whose `QuoteBody` commits to `total_bytes`);
//! no unsigned file lengths travel on the wire.

use iroh::endpoint::{Connection, RecvStream, SendStream};
use verq_core::SessionId;
use verq_market::cbor::{decode_exact_value, encode_canonical_value};
use verq_market::{Quote, RangeRequest, Receipt, SettlementRef, SliceAck};

use crate::{NodeError, TLS_EXPORTER_CONTEXT, TLS_EXPORTER_LABEL};

/// Hard upper bound for any single control message frame (1 MiB).
const MAX_CONTROL_MSG_BYTES: usize = 1024 * 1024;

/// Hard upper bound for a single windowed Bao range response (32 MiB).
const MAX_DATA_STREAM_BYTES: usize = 32 * 1024 * 1024;

const TAG_GET_QUOTE: u8 = 0x01;
const TAG_QUOTE: u8 = 0x02;
const TAG_RANGE_REQUEST: u8 = 0x03;
const TAG_RANGE_ACCEPTED: u8 = 0x04;
const TAG_SLICE_ACK: u8 = 0x05;
const TAG_ACK_ACCEPTED: u8 = 0x06;
const TAG_SETTLE_SESSION: u8 = 0x07;
const TAG_SESSION_SETTLED: u8 = 0x08;
const TAG_FINALIZE_RECEIPT: u8 = 0x09;
const TAG_RECEIPT_COUNTERSIGNED: u8 = 0x0A;
const TAG_ERROR: u8 = 0x7F;

/// Control-stream message exchanged on Stream 0 of the single `verq-market/0` QUIC connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlMessage {
    GetQuote,
    Quote(Quote),
    RangeRequest(RangeRequest),
    RangeAccepted {
        start_slice: u64,
        slice_count: u64,
    },
    SliceAck(SliceAck),
    AckAccepted {
        credit_release_bytes: u64,
        active_window_bytes: u32,
    },
    SettleSession {
        session_id: SessionId,
    },
    SessionSettled(SettlementRef),
    FinalizeReceipt(Receipt),
    ReceiptCountersigned(Receipt),
    Error {
        code: String,
        message: String,
    },
}

/// Derives the shared 32-byte TLS exporter secret bound to this specific `iroh` QUIC connection.
pub fn derive_connection_exporter_secret(conn: &Connection) -> Result<[u8; 32], NodeError> {
    let mut secret = [0u8; 32];
    conn.export_keying_material(&mut secret, TLS_EXPORTER_LABEL, TLS_EXPORTER_CONTEXT)
        .map_err(|e| NodeError::Transport(format!("export_keying_material failed: {e:?}")))?;
    Ok(secret)
}

/// Writes one length-prefixed `ControlMessage` onto `send`.
pub async fn write_control_msg(
    send: &mut SendStream,
    msg: &ControlMessage,
) -> Result<(), NodeError> {
    let (tag, payload) = encode_control_payload(msg)?;
    if payload.len() > MAX_CONTROL_MSG_BYTES {
        return Err(NodeError::Wire(
            "control frame exceeds 1 MiB cap".to_owned(),
        ));
    }

    let mut header = [0u8; 5];
    header[0] = tag;
    header[1..5].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    send.write_all(&header)
        .await
        .map_err(|e| NodeError::Transport(format!("control header write failed: {e}")))?;
    if !payload.is_empty() {
        send.write_all(&payload)
            .await
            .map_err(|e| NodeError::Transport(format!("control payload write failed: {e}")))?;
    }
    Ok(())
}

/// Reads one length-prefixed `ControlMessage` from `recv`. Returns `Ok(None)` on clean FIN.
pub async fn read_control_msg(recv: &mut RecvStream) -> Result<Option<ControlMessage>, NodeError> {
    let mut header = [0u8; 5];
    match recv.read_exact(&mut header).await {
        Ok(()) => {}
        Err(iroh::endpoint::ReadExactError::FinishedEarly(0)) => return Ok(None),
        Err(e) => {
            return Err(NodeError::Transport(format!(
                "control header read failed: {e}"
            )));
        }
    }

    let tag = header[0];
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if len > MAX_CONTROL_MSG_BYTES {
        return Err(NodeError::Wire(
            "incoming control frame exceeds 1 MiB cap".to_owned(),
        ));
    }

    let mut payload = vec![0u8; len];
    if len > 0 {
        recv.read_exact(&mut payload)
            .await
            .map_err(|e| NodeError::Transport(format!("control payload read failed: {e}")))?;
    }

    decode_control_payload(tag, &payload).map(Some)
}

/// Writes a length-prefixed `bao-tree` verified range payload onto a dedicated Data Stream `N`.
pub async fn write_data_stream_payload(
    send: &mut SendStream,
    start_slice: u64,
    slice_count: u64,
    encoded_bao: &[u8],
) -> Result<(), NodeError> {
    if encoded_bao.len() > MAX_DATA_STREAM_BYTES {
        return Err(NodeError::Wire(
            "data stream payload exceeds 32 MiB cap".to_owned(),
        ));
    }
    let mut header = [0u8; 20];
    header[0..8].copy_from_slice(&start_slice.to_be_bytes());
    header[8..16].copy_from_slice(&slice_count.to_be_bytes());
    header[16..20].copy_from_slice(&(encoded_bao.len() as u32).to_be_bytes());

    send.write_all(&header)
        .await
        .map_err(|e| NodeError::Transport(format!("data header write failed: {e}")))?;
    send.write_all(encoded_bao)
        .await
        .map_err(|e| NodeError::Transport(format!("data payload write failed: {e}")))?;
    send.finish()
        .map_err(|e| NodeError::Transport(format!("data stream finish failed: {e}")))?;
    Ok(())
}

/// Reads a complete `bao-tree` range stream from Data Stream `N`, reporting mid-stream
/// truncation cleanly as `NodeError::StreamSeveredMidSlice`.
pub async fn read_data_stream_payload(
    recv: &mut RecvStream,
) -> Result<(u64, u64, Vec<u8>), NodeError> {
    let mut header = [0u8; 20];
    if let Err(e) = recv.read_exact(&mut header).await {
        return Err(NodeError::StreamSeveredMidSlice {
            received_bytes: match e {
                iroh::endpoint::ReadExactError::FinishedEarly(n) => n,
                iroh::endpoint::ReadExactError::ReadError(_) => 0,
            },
        });
    }

    let start_slice = u64::from_be_bytes(header[0..8].try_into().expect("8 bytes"));
    let slice_count = u64::from_be_bytes(header[8..16].try_into().expect("8 bytes"));
    let expected_len = u32::from_be_bytes(header[16..20].try_into().expect("4 bytes")) as usize;
    if expected_len > MAX_DATA_STREAM_BYTES {
        return Err(NodeError::Wire(
            "incoming data stream exceeds 32 MiB cap".to_owned(),
        ));
    }

    let mut payload = vec![0u8; expected_len];
    match recv.read_exact(&mut payload).await {
        Ok(()) => Ok((start_slice, slice_count, payload)),
        Err(iroh::endpoint::ReadExactError::FinishedEarly(n)) => {
            Err(NodeError::StreamSeveredMidSlice { received_bytes: n })
        }
        Err(_) => Err(NodeError::StreamSeveredMidSlice { received_bytes: 0 }),
    }
}

fn encode_control_payload(msg: &ControlMessage) -> Result<(u8, Vec<u8>), NodeError> {
    match msg {
        ControlMessage::GetQuote => Ok((TAG_GET_QUOTE, Vec::new())),
        ControlMessage::Quote(quote) => Ok((TAG_QUOTE, quote.encode_canonical()?)),
        ControlMessage::RangeRequest(req) => Ok((TAG_RANGE_REQUEST, req.encode_canonical()?)),
        ControlMessage::RangeAccepted {
            start_slice,
            slice_count,
        } => {
            let mut buf = Vec::with_capacity(16);
            buf.extend_from_slice(&start_slice.to_be_bytes());
            buf.extend_from_slice(&slice_count.to_be_bytes());
            Ok((TAG_RANGE_ACCEPTED, buf))
        }
        ControlMessage::SliceAck(ack) => Ok((TAG_SLICE_ACK, ack.encode_canonical()?)),
        ControlMessage::AckAccepted {
            credit_release_bytes,
            active_window_bytes,
        } => {
            let mut buf = Vec::with_capacity(12);
            buf.extend_from_slice(&credit_release_bytes.to_be_bytes());
            buf.extend_from_slice(&active_window_bytes.to_be_bytes());
            Ok((TAG_ACK_ACCEPTED, buf))
        }
        ControlMessage::SettleSession { session_id } => {
            Ok((TAG_SETTLE_SESSION, session_id.to_vec()))
        }
        ControlMessage::SessionSettled(settlement_ref) => Ok((
            TAG_SESSION_SETTLED,
            encode_canonical_value(&settlement_ref.to_cbor_value())?,
        )),
        ControlMessage::FinalizeReceipt(receipt) => {
            Ok((TAG_FINALIZE_RECEIPT, receipt.encode_canonical()?))
        }
        ControlMessage::ReceiptCountersigned(receipt) => {
            Ok((TAG_RECEIPT_COUNTERSIGNED, receipt.encode_canonical()?))
        }
        ControlMessage::Error { code, message } => {
            let mut buf = Vec::with_capacity(4 + code.len() + message.len());
            buf.extend_from_slice(&(code.len() as u16).to_be_bytes());
            buf.extend_from_slice(code.as_bytes());
            buf.extend_from_slice(&(message.len() as u16).to_be_bytes());
            buf.extend_from_slice(message.as_bytes());
            Ok((TAG_ERROR, buf))
        }
    }
}

fn decode_control_payload(tag: u8, payload: &[u8]) -> Result<ControlMessage, NodeError> {
    match tag {
        TAG_GET_QUOTE => Ok(ControlMessage::GetQuote),
        TAG_QUOTE => Ok(ControlMessage::Quote(Quote::decode_canonical(payload)?)),
        TAG_RANGE_REQUEST => Ok(ControlMessage::RangeRequest(
            RangeRequest::decode_canonical(payload)?,
        )),
        TAG_RANGE_ACCEPTED => {
            if payload.len() != 16 {
                return Err(NodeError::Wire("invalid RangeAccepted length".to_owned()));
            }
            Ok(ControlMessage::RangeAccepted {
                start_slice: u64::from_be_bytes(payload[0..8].try_into().expect("8 bytes")),
                slice_count: u64::from_be_bytes(payload[8..16].try_into().expect("8 bytes")),
            })
        }
        TAG_SLICE_ACK => Ok(ControlMessage::SliceAck(SliceAck::decode_canonical(
            payload,
        )?)),
        TAG_ACK_ACCEPTED => {
            if payload.len() != 12 {
                return Err(NodeError::Wire("invalid AckAccepted length".to_owned()));
            }
            Ok(ControlMessage::AckAccepted {
                credit_release_bytes: u64::from_be_bytes(
                    payload[0..8].try_into().expect("8 bytes"),
                ),
                active_window_bytes: u32::from_be_bytes(
                    payload[8..12].try_into().expect("4 bytes"),
                ),
            })
        }
        TAG_SETTLE_SESSION => {
            let session_id: SessionId = payload
                .try_into()
                .map_err(|_| NodeError::Wire("SettleSession must be 16 bytes".to_owned()))?;
            Ok(ControlMessage::SettleSession { session_id })
        }
        TAG_SESSION_SETTLED => {
            let val = decode_exact_value(payload)?;
            Ok(ControlMessage::SessionSettled(
                SettlementRef::from_cbor_value(&val)?,
            ))
        }
        TAG_FINALIZE_RECEIPT => Ok(ControlMessage::FinalizeReceipt(Receipt::decode_canonical(
            payload,
        )?)),
        TAG_RECEIPT_COUNTERSIGNED => Ok(ControlMessage::ReceiptCountersigned(
            Receipt::decode_canonical(payload)?,
        )),
        TAG_ERROR => {
            if payload.len() < 4 {
                return Err(NodeError::Wire("truncated Error frame".to_owned()));
            }
            let code_len = u16::from_be_bytes([payload[0], payload[1]]) as usize;
            if payload.len() < 2 + code_len + 2 {
                return Err(NodeError::Wire("truncated Error code".to_owned()));
            }
            let code = String::from_utf8(payload[2..2 + code_len].to_vec())
                .map_err(|_| NodeError::Wire("non-UTF8 Error code".to_owned()))?;
            let msg_off = 2 + code_len;
            let msg_len = u16::from_be_bytes([payload[msg_off], payload[msg_off + 1]]) as usize;
            if payload.len() != msg_off + 2 + msg_len {
                return Err(NodeError::Wire("truncated Error message".to_owned()));
            }
            let message = String::from_utf8(payload[msg_off + 2..].to_vec())
                .map_err(|_| NodeError::Wire("non-UTF8 Error message".to_owned()))?;
            Ok(ControlMessage::Error { code, message })
        }
        other => Err(NodeError::Wire(format!(
            "unknown control frame tag 0x{other:02X}"
        ))),
    }
}
