//! Canonical 11-frame binary wire definitions and deterministic codec (`SPEC.md §4`).

use alloc::string::String;
use alloc::vec::Vec;
use verq_core::{
    ContentId, Digest32, ErrorCode, KeyId, MAX_BITFIELD_BYTES, MAX_CONCURRENT_DATA_STREAMS_CEILING,
    MAX_CONTROL_FRAME_BYTES, MAX_REASON_UTF8_BYTES, MAX_REFERRER_ENVELOPE_BYTES, Nonce16, QuoteId,
    ReceiptPolicy, SLICE_QUANTUM_BYTES, SessionId, is_critical_id,
};

use crate::codec::{Tlv, WireReader, WireWriter};

/// Canonical core frame identifiers (`0x01–0x0B`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FrameType {
    Hello = 0x01,
    KeyRegister = 0x02,
    QuoteReq = 0x03,
    QuoteRes = 0x04,
    SessionBind = 0x05,
    Bitfield = 0x06,
    RangeOpen = 0x07,
    FlowAck = 0x08,
    Meta = 0x09,
    ChallengeProbe = 0x0A,
    ErrorClose = 0x0B,
}

impl FrameType {
    /// Returns `true` if this frame is strictly forbidden in QUIC 0-RTT early data (`SPEC.md §3`).
    #[must_use]
    pub const fn is_forbidden_in_0rtt(self) -> bool {
        matches!(
            self,
            Self::SessionBind | Self::FlowAck | Self::ChallengeProbe
        )
    }

    /// Returns `true` if this frame rides on bidirectional Control Stream `0`.
    #[must_use]
    pub const fn is_control_stream_frame(self) -> bool {
        !matches!(self, Self::RangeOpen | Self::ChallengeProbe)
    }
}

/// Byte-range request tuple (`StartSlice`, `SliceCount`) used in `QUOTE_REQ (0x03)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SliceRange {
    pub start_slice: u64,
    pub slice_count: u64,
}

/// Strictly sorted, non-overlapping RLE interval used in `BITFIELD (0x06)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BitfieldInterval {
    pub start_slice: u64,
    pub run_len: u64,
}

/// `HELLO (0x01)` — Control Stream capability & policy negotiation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloFrame {
    pub proto_ver: u16,
    pub mti_flags: u16,
    pub integrity_profiles: Vec<u16>,
    pub receipt_policy: ReceiptPolicy,
    pub max_data_streams: u16,
    pub sender_key_id: KeyId,
    pub settlement_profiles: Vec<Vec<u8>>,
    pub tlvs: Vec<Tlv>,
}

/// `KEY_REGISTER (0x02)` — Post-validation `ML-DSA-65` key, capability chain, & transcript signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRegisterFrame {
    pub sig_alg_id: u16,
    pub raw_pub_key: Vec<u8>,
    pub revocation_epoch: u64,
    pub capability_chain: Vec<Vec<u8>>,
    pub transcript_sig: Vec<u8>,
}

/// `QUOTE_REQ (0x03)` — Client price & SLA discovery request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuoteReqFrame {
    pub req_id: u64,
    pub content_id: ContentId,
    pub ranges: Vec<SliceRange>,
    pub preferred_settlement: Vec<u8>,
    pub max_bid_per_slice: u128,
}

/// `QUOTE_RES (0x04)` — Host pricing, AIMD credit parameters, and SLA commitment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuoteResFrame {
    pub req_id: u64,
    pub quote_id: QuoteId,
    pub settlement_profile: Vec<u8>,
    pub ask_rate_per_slice: u128,
    pub initial_credit_window_bytes: u32,
    pub max_credit_window_bytes: u32,
    pub min_throughput_bps: u64,
    pub max_slice_latency_ms: u32,
    pub quote_expiry_unix_ms: u64,
    pub driver_params: Vec<u8>,
}

/// `SESSION_BIND (0x05)` — Binds or resumes (`IS_RESUME`) a metered/audited transfer session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionBindFrame {
    pub is_resume: bool,
    pub session_id: SessionId,
    pub quote_id: QuoteId,
    pub last_known_cumulative_units: u128,
    pub funding_proof: Vec<u8>,
    pub bind_sig: Vec<u8>,
}

/// `BITFIELD (0x06)` — Range-scoped RLE availability intervals (hard-capped at 64 KiB).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitfieldFrame {
    pub content_id: ContentId,
    pub intervals: Vec<BitfieldInterval>,
}

/// `RANGE_OPEN (0x07)` — Data Stream header preceding range-amortized Merkle/Bao bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RangeOpenFrame {
    pub session_id: SessionId,
    pub content_id: ContentId,
    pub start_slice: u64,
    pub slice_count: u64,
}

/// `FLOW_ACK (0x08)` — Cumulative verified slice & unit acknowledgment with symmetric MAC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowAckFrame {
    pub session_id: SessionId,
    pub cumulative_verified_slices: u64,
    pub cumulative_units: u128,
    pub session_mac: Digest32,
    pub driver_payload: Vec<u8>,
    pub optional_pq_sig: Option<Vec<u8>>,
}

/// `META_QUERY / RES (0x09)` — Detached `ML-DSA-65` signed `ReferrerEnvelope` exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetaFrame {
    pub is_response: bool,
    pub query_id: u64,
    pub subject: ContentId,
    pub issuer_key_ids: Vec<KeyId>,
    pub kind_filter: Vec<u8>,
    pub envelopes: Vec<Vec<u8>>,
}

/// `CHALLENGE_PROBE (0x0A)` — Lane B Pinning SLA Proof-of-Custody challenge & response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChallengeProbeFrame {
    pub is_response: bool,
    pub nonce: Nonce16,
    pub content_id: ContentId,
    pub target_slice_idx: u64,
    pub proof_nodes: Vec<u8>,
    pub slice_payload: Vec<u8>,
}

/// `ERROR / CLOSE (0x0B)` — Deterministic error reporting and graceful shutdown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorCloseFrame {
    pub error_code: u16,
    pub ref_stream_or_req_id: u64,
    pub reason_utf8: String,
}

/// Unified decoded VERQ wire frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    Hello(HelloFrame),
    KeyRegister(KeyRegisterFrame),
    QuoteReq(QuoteReqFrame),
    QuoteRes(QuoteResFrame),
    SessionBind(SessionBindFrame),
    Bitfield(BitfieldFrame),
    RangeOpen(RangeOpenFrame),
    FlowAck(FlowAckFrame),
    Meta(MetaFrame),
    ChallengeProbe(ChallengeProbeFrame),
    ErrorClose(ErrorCloseFrame),
    /// Unknown odd-ID extension frame (`0x81..=0xFF`), safely skipped per `SPEC.md §1.1`.
    UnknownIgnorableExtension {
        frame_type: u8,
        flags: u8,
        payload: Vec<u8>,
    },
}

impl Frame {
    /// Encodes `self` into the canonical `FrameEnvelope = FrameType || Flags || PayloadLen || Payload`.
    pub fn encode(&self) -> Result<Vec<u8>, ErrorCode> {
        let mut body = WireWriter::new();
        let (frame_type, flags, max_cap) = match self {
            Self::Hello(f) => {
                if f.max_data_streams > MAX_CONCURRENT_DATA_STREAMS_CEILING {
                    return Err(ErrorCode::LimitExceeded);
                }
                body.write_u16(f.proto_ver);
                body.write_u16(f.mti_flags);
                body.write_varint(f.integrity_profiles.len() as u64);
                for &p in &f.integrity_profiles {
                    body.write_u16(p);
                }
                body.write_u8(f.receipt_policy as u8);
                body.write_u16(f.max_data_streams);
                body.write_fixed(&f.sender_key_id);
                body.write_varint(f.settlement_profiles.len() as u64);
                for sp in &f.settlement_profiles {
                    body.write_bytes(sp);
                }
                body.write_varint(f.tlvs.len() as u64);
                for tlv in &f.tlvs {
                    body.write_tlv(tlv);
                }
                (FrameType::Hello as u8, 0u8, MAX_CONTROL_FRAME_BYTES)
            }
            Self::KeyRegister(f) => {
                body.write_u16(f.sig_alg_id);
                body.write_bytes(&f.raw_pub_key);
                body.write_u64(f.revocation_epoch);
                body.write_varint(f.capability_chain.len() as u64);
                for cap in &f.capability_chain {
                    body.write_bytes(cap);
                }
                body.write_bytes(&f.transcript_sig);
                (FrameType::KeyRegister as u8, 0u8, MAX_CONTROL_FRAME_BYTES)
            }
            Self::QuoteReq(f) => {
                body.write_varint(f.req_id);
                body.write_content_id(&f.content_id);
                body.write_varint(f.ranges.len() as u64);
                for r in &f.ranges {
                    body.write_varint(r.start_slice);
                    body.write_varint(r.slice_count);
                }
                body.write_bytes(&f.preferred_settlement);
                body.write_u128(f.max_bid_per_slice);
                (FrameType::QuoteReq as u8, 0u8, MAX_CONTROL_FRAME_BYTES)
            }
            Self::QuoteRes(f) => {
                body.write_varint(f.req_id);
                body.write_fixed(&f.quote_id);
                body.write_bytes(&f.settlement_profile);
                body.write_u128(f.ask_rate_per_slice);
                body.write_u32(f.initial_credit_window_bytes);
                body.write_u32(f.max_credit_window_bytes);
                body.write_u64(f.min_throughput_bps);
                body.write_u32(f.max_slice_latency_ms);
                body.write_u64(f.quote_expiry_unix_ms);
                body.write_bytes(&f.driver_params);
                (FrameType::QuoteRes as u8, 0u8, MAX_CONTROL_FRAME_BYTES)
            }
            Self::SessionBind(f) => {
                let flags = u8::from(f.is_resume);
                body.write_fixed(&f.session_id);
                body.write_fixed(&f.quote_id);
                body.write_u128(f.last_known_cumulative_units);
                body.write_bytes(&f.funding_proof);
                body.write_bytes(&f.bind_sig);
                (FrameType::SessionBind as u8, flags, MAX_CONTROL_FRAME_BYTES)
            }
            Self::Bitfield(f) => {
                validate_rle_intervals(&f.intervals)?;
                body.write_content_id(&f.content_id);
                body.write_varint(f.intervals.len() as u64);
                for iv in &f.intervals {
                    body.write_varint(iv.start_slice);
                    body.write_varint(iv.run_len);
                }
                (FrameType::Bitfield as u8, 0u8, MAX_BITFIELD_BYTES)
            }
            Self::RangeOpen(f) => {
                body.write_fixed(&f.session_id);
                body.write_content_id(&f.content_id);
                body.write_varint(f.start_slice);
                body.write_varint(f.slice_count);
                (FrameType::RangeOpen as u8, 0u8, MAX_CONTROL_FRAME_BYTES)
            }
            Self::FlowAck(f) => {
                let flags = u8::from(f.optional_pq_sig.is_some());
                body.write_fixed(&f.session_id);
                body.write_u64(f.cumulative_verified_slices);
                body.write_u128(f.cumulative_units);
                body.write_fixed(&f.session_mac);
                body.write_bytes(&f.driver_payload);
                if let Some(sig) = &f.optional_pq_sig {
                    body.write_bytes(sig);
                }
                (FrameType::FlowAck as u8, flags, MAX_CONTROL_FRAME_BYTES)
            }
            Self::Meta(f) => {
                let flags = u8::from(f.is_response);
                body.write_varint(f.query_id);
                body.write_content_id(&f.subject);
                body.write_varint(f.issuer_key_ids.len() as u64);
                for key_id in &f.issuer_key_ids {
                    body.write_fixed(key_id);
                }
                body.write_bytes(&f.kind_filter);
                body.write_varint(f.envelopes.len() as u64);
                for env in &f.envelopes {
                    if env.len() > MAX_REFERRER_ENVELOPE_BYTES {
                        return Err(ErrorCode::LimitExceeded);
                    }
                    body.write_bytes(env);
                }
                (FrameType::Meta as u8, flags, MAX_CONTROL_FRAME_BYTES)
            }
            Self::ChallengeProbe(f) => {
                let flags = u8::from(f.is_response);
                body.write_fixed(&f.nonce);
                body.write_content_id(&f.content_id);
                body.write_varint(f.target_slice_idx);
                if f.is_response {
                    if f.slice_payload.len() > SLICE_QUANTUM_BYTES {
                        return Err(ErrorCode::LimitExceeded);
                    }
                    body.write_bytes(&f.proof_nodes);
                    body.write_bytes(&f.slice_payload);
                }
                (
                    FrameType::ChallengeProbe as u8,
                    flags,
                    MAX_CONTROL_FRAME_BYTES,
                )
            }
            Self::ErrorClose(f) => {
                if f.reason_utf8.len() > MAX_REASON_UTF8_BYTES {
                    return Err(ErrorCode::LimitExceeded);
                }
                body.write_u16(f.error_code);
                body.write_varint(f.ref_stream_or_req_id);
                body.write_bytes(f.reason_utf8.as_bytes());
                (FrameType::ErrorClose as u8, 0u8, MAX_CONTROL_FRAME_BYTES)
            }
            Self::UnknownIgnorableExtension {
                frame_type,
                flags,
                payload,
            } => {
                body.write_fixed(payload);
                (*frame_type, *flags, MAX_CONTROL_FRAME_BYTES)
            }
        };

        let payload = body.into_bytes();
        if payload.len() > max_cap {
            return Err(ErrorCode::LimitExceeded);
        }

        let mut env = WireWriter::with_capacity(payload.len() + 12);
        env.write_u8(frame_type);
        env.write_u8(flags);
        env.write_varint(payload.len() as u64);
        env.write_fixed(&payload);
        Ok(env.into_bytes())
    }

    /// Decodes a single `FrameEnvelope` from `input`, returning `(Frame, bytes_consumed)`.
    ///
    /// Enforces all `SPEC.md §1.1, §1.4, §4` limits prior to allocation.
    pub fn decode(input: &[u8]) -> Result<(Self, usize), ErrorCode> {
        let mut outer = WireReader::new(input);
        let frame_type = outer.read_u8()?;
        let flags = outer.read_u8()?;

        // Reject reserved core frame IDs (0x00 and 0x0C..=0x7F) immediately.
        if frame_type == 0x00 || (0x0C..=0x7F).contains(&frame_type) {
            return Err(ErrorCode::ProtocolViolation);
        }

        // Enforce Extension Space parity (0x80..=0xFF): Even = Critical, Odd = Ignorable.
        if frame_type >= 0x80 && is_critical_id(u16::from(frame_type)) {
            return Err(ErrorCode::UnsupportedCritical);
        }

        let max_cap = if frame_type == FrameType::Bitfield as u8 {
            MAX_BITFIELD_BYTES
        } else {
            MAX_CONTROL_FRAME_BYTES
        };

        let payload_len = outer.read_len_bounded(max_cap)?;
        let payload_slice = outer.read_exact(payload_len)?;
        let consumed = input.len() - outer.remaining();

        if frame_type >= 0x80 {
            return Ok((
                Self::UnknownIgnorableExtension {
                    frame_type,
                    flags,
                    payload: payload_slice.to_vec(),
                },
                consumed,
            ));
        }

        let mut r = WireReader::new(payload_slice);
        let frame = match frame_type {
            0x01 => {
                let proto_ver = r.read_u16()?;
                let mti_flags = r.read_u16()?;
                let profile_count = r.read_len_bounded(256)?;
                let mut integrity_profiles = Vec::with_capacity(profile_count);
                for _ in 0..profile_count {
                    integrity_profiles.push(r.read_u16()?);
                }
                let receipt_policy = ReceiptPolicy::try_from(r.read_u8()?)?;
                let max_data_streams = r.read_u16()?;
                if max_data_streams > MAX_CONCURRENT_DATA_STREAMS_CEILING {
                    return Err(ErrorCode::LimitExceeded);
                }
                let sender_key_id = r.read_array::<32>()?;
                let sp_count = r.read_len_bounded(64)?;
                let mut settlement_profiles = Vec::with_capacity(sp_count);
                for _ in 0..sp_count {
                    settlement_profiles.push(r.read_bytes_bounded(256)?);
                }
                let tlv_count = r.read_len_bounded(256)?;
                let mut tlvs = Vec::with_capacity(tlv_count);
                for _ in 0..tlv_count {
                    tlvs.push(r.read_tlv(MAX_CONTROL_FRAME_BYTES, &[])?);
                }
                Self::Hello(HelloFrame {
                    proto_ver,
                    mti_flags,
                    integrity_profiles,
                    receipt_policy,
                    max_data_streams,
                    sender_key_id,
                    settlement_profiles,
                    tlvs,
                })
            }
            0x02 => {
                let sig_alg_id = r.read_u16()?;
                let raw_pub_key = r.read_bytes_bounded(MAX_CONTROL_FRAME_BYTES)?;
                let revocation_epoch = r.read_u64()?;
                let cap_count = r.read_len_bounded(64)?;
                let mut capability_chain = Vec::with_capacity(cap_count);
                for _ in 0..cap_count {
                    capability_chain.push(r.read_bytes_bounded(MAX_CONTROL_FRAME_BYTES)?);
                }
                let transcript_sig = r.read_bytes_bounded(MAX_CONTROL_FRAME_BYTES)?;
                Self::KeyRegister(KeyRegisterFrame {
                    sig_alg_id,
                    raw_pub_key,
                    revocation_epoch,
                    capability_chain,
                    transcript_sig,
                })
            }
            0x03 => {
                let req_id = r.read_varint()?;
                let content_id = r.read_content_id()?;
                let range_count = r.read_len_bounded(1024)?;
                let mut ranges = Vec::with_capacity(range_count);
                for _ in 0..range_count {
                    let start_slice = r.read_varint()?;
                    let slice_count = r.read_varint()?;
                    ranges.push(SliceRange {
                        start_slice,
                        slice_count,
                    });
                }
                let preferred_settlement = r.read_bytes_bounded(256)?;
                let max_bid_per_slice = r.read_u128()?;
                Self::QuoteReq(QuoteReqFrame {
                    req_id,
                    content_id,
                    ranges,
                    preferred_settlement,
                    max_bid_per_slice,
                })
            }
            0x04 => {
                let req_id = r.read_varint()?;
                let quote_id = r.read_array::<16>()?;
                let settlement_profile = r.read_bytes_bounded(256)?;
                let ask_rate_per_slice = r.read_u128()?;
                let initial_credit_window_bytes = r.read_u32()?;
                let max_credit_window_bytes = r.read_u32()?;
                let min_throughput_bps = r.read_u64()?;
                let max_slice_latency_ms = r.read_u32()?;
                let quote_expiry_unix_ms = r.read_u64()?;
                let driver_params = r.read_bytes_bounded(MAX_CONTROL_FRAME_BYTES)?;
                Self::QuoteRes(QuoteResFrame {
                    req_id,
                    quote_id,
                    settlement_profile,
                    ask_rate_per_slice,
                    initial_credit_window_bytes,
                    max_credit_window_bytes,
                    min_throughput_bps,
                    max_slice_latency_ms,
                    quote_expiry_unix_ms,
                    driver_params,
                })
            }
            0x05 => {
                let is_resume = (flags & 0x01) != 0;
                let session_id = r.read_array::<16>()?;
                let quote_id = r.read_array::<16>()?;
                let last_known_cumulative_units = r.read_u128()?;
                let funding_proof = r.read_bytes_bounded(MAX_CONTROL_FRAME_BYTES)?;
                let bind_sig = r.read_bytes_bounded(MAX_CONTROL_FRAME_BYTES)?;
                Self::SessionBind(SessionBindFrame {
                    is_resume,
                    session_id,
                    quote_id,
                    last_known_cumulative_units,
                    funding_proof,
                    bind_sig,
                })
            }
            0x06 => {
                let content_id = r.read_content_id()?;
                let interval_count = r.read_len_bounded(MAX_BITFIELD_BYTES / 2)?;
                let mut intervals = Vec::with_capacity(interval_count);
                for _ in 0..interval_count {
                    let start_slice = r.read_varint()?;
                    let run_len = r.read_varint()?;
                    intervals.push(BitfieldInterval {
                        start_slice,
                        run_len,
                    });
                }
                validate_rle_intervals(&intervals)?;
                Self::Bitfield(BitfieldFrame {
                    content_id,
                    intervals,
                })
            }
            0x07 => {
                let session_id = r.read_array::<16>()?;
                let content_id = r.read_content_id()?;
                let start_slice = r.read_varint()?;
                let slice_count = r.read_varint()?;
                Self::RangeOpen(RangeOpenFrame {
                    session_id,
                    content_id,
                    start_slice,
                    slice_count,
                })
            }
            0x08 => {
                let has_pq_checkpoint = (flags & 0x01) != 0;
                let session_id = r.read_array::<16>()?;
                let cumulative_verified_slices = r.read_u64()?;
                let cumulative_units = r.read_u128()?;
                let session_mac = r.read_array::<32>()?;
                let driver_payload = r.read_bytes_bounded(MAX_CONTROL_FRAME_BYTES)?;
                let optional_pq_sig = if has_pq_checkpoint {
                    Some(r.read_bytes_bounded(MAX_CONTROL_FRAME_BYTES)?)
                } else {
                    None
                };
                Self::FlowAck(FlowAckFrame {
                    session_id,
                    cumulative_verified_slices,
                    cumulative_units,
                    session_mac,
                    driver_payload,
                    optional_pq_sig,
                })
            }
            0x09 => {
                let is_response = (flags & 0x01) != 0;
                let query_id = r.read_varint()?;
                let subject = r.read_content_id()?;
                let issuer_count = r.read_len_bounded(256)?;
                let mut issuer_key_ids = Vec::with_capacity(issuer_count);
                for _ in 0..issuer_count {
                    issuer_key_ids.push(r.read_array::<32>()?);
                }
                let kind_filter = r.read_bytes_bounded(256)?;
                let env_count = r.read_len_bounded(64)?;
                let mut envelopes = Vec::with_capacity(env_count);
                for _ in 0..env_count {
                    envelopes.push(r.read_bytes_bounded(MAX_REFERRER_ENVELOPE_BYTES)?);
                }
                Self::Meta(MetaFrame {
                    is_response,
                    query_id,
                    subject,
                    issuer_key_ids,
                    kind_filter,
                    envelopes,
                })
            }
            0x0A => {
                let is_response = (flags & 0x01) != 0;
                let nonce = r.read_array::<16>()?;
                let content_id = r.read_content_id()?;
                let target_slice_idx = r.read_varint()?;
                let (proof_nodes, slice_payload) = if is_response {
                    let proof = r.read_bytes_bounded(MAX_CONTROL_FRAME_BYTES)?;
                    let slice = r.read_bytes_bounded(SLICE_QUANTUM_BYTES)?;
                    (proof, slice)
                } else {
                    (Vec::new(), Vec::new())
                };
                Self::ChallengeProbe(ChallengeProbeFrame {
                    is_response,
                    nonce,
                    content_id,
                    target_slice_idx,
                    proof_nodes,
                    slice_payload,
                })
            }
            0x0B => {
                let error_code = r.read_u16()?;
                let ref_stream_or_req_id = r.read_varint()?;
                let reason_bytes = r.read_bytes_bounded(MAX_REASON_UTF8_BYTES)?;
                let reason_utf8 =
                    String::from_utf8(reason_bytes).map_err(|_| ErrorCode::MalformedFrame)?;
                Self::ErrorClose(ErrorCloseFrame {
                    error_code,
                    ref_stream_or_req_id,
                    reason_utf8,
                })
            }
            _ => return Err(ErrorCode::ProtocolViolation),
        };

        r.ensure_eof()?;
        Ok((frame, consumed))
    }
}

/// Validates that RLE `BITFIELD (0x06)` intervals have `run_len > 0`, do not overflow `u64`,
/// and are strictly sorted and non-overlapping (`SPEC.md §4.1`).
pub fn validate_rle_intervals(intervals: &[BitfieldInterval]) -> Result<(), ErrorCode> {
    let mut prev_end: Option<u64> = None;
    for iv in intervals {
        if iv.run_len == 0 {
            return Err(ErrorCode::MalformedFrame);
        }
        let end = iv
            .start_slice
            .checked_add(iv.run_len)
            .ok_or(ErrorCode::MalformedFrame)?;
        if let Some(last_end) = prev_end {
            if iv.start_slice < last_end {
                return Err(ErrorCode::MalformedFrame);
            }
        }
        prev_end = Some(end);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use verq_core::{GREASE_TLV_IDS, IntegrityProfileId, ObjectKind, PROTOCOL_VERSION};

    fn sample_cid() -> ContentId {
        ContentId::new(
            IntegrityProfileId::Blake3Bao4,
            ObjectKind::RawBlob,
            [0x77; 32],
        )
    }

    #[test]
    fn hello_roundtrip_with_grease_tlvs_and_critical_rejection() {
        let frame = Frame::Hello(HelloFrame {
            proto_ver: PROTOCOL_VERSION,
            mti_flags: 0x0001,
            integrity_profiles: vec![0x0001, 0x0002],
            receipt_policy: ReceiptPolicy::AuditOnly,
            max_data_streams: 16,
            sender_key_id: [0x11; 32],
            settlement_profiles: vec![b"none/v1".to_vec()],
            tlvs: vec![Tlv {
                type_id: GREASE_TLV_IDS[0],
                value: vec![0xDE, 0xAD],
            }],
        });

        let encoded = frame.encode().expect("encode hello");
        let (decoded, consumed) = Frame::decode(&encoded).expect("decode hello");
        assert_eq!(consumed, encoded.len());
        assert_eq!(decoded, frame);

        // Unknown even (Critical) TLV 0x0400 must fail closed with UnsupportedCritical.
        let critical = Frame::Hello(HelloFrame {
            proto_ver: PROTOCOL_VERSION,
            mti_flags: 0,
            integrity_profiles: vec![0x0001],
            receipt_policy: ReceiptPolicy::None,
            max_data_streams: 16,
            sender_key_id: [0x22; 32],
            settlement_profiles: vec![b"none/v1".to_vec()],
            tlvs: vec![Tlv {
                type_id: 0x0400,
                value: vec![1, 2, 3],
            }],
        });
        let crit_bytes = critical.encode().expect("encode critical");
        assert_eq!(
            Frame::decode(&crit_bytes),
            Err(ErrorCode::UnsupportedCritical)
        );
    }

    #[test]
    fn rle_bitfield_represents_10_tib_in_tiny_frame_and_rejects_overlap() {
        // 10 TiB / 16 KiB = 671_088_640 slices.
        let bf = Frame::Bitfield(BitfieldFrame {
            content_id: sample_cid(),
            intervals: vec![BitfieldInterval {
                start_slice: 0,
                run_len: 671_088_640,
            }],
        });
        let encoded = bf.encode().expect("encode 10 TiB bitfield");
        assert!(encoded.len() < 64);
        let (decoded, _) = Frame::decode(&encoded).expect("decode bitfield");
        assert_eq!(decoded, bf);

        // Overlapping intervals must fail with MalformedFrame.
        let bad = validate_rle_intervals(&[
            BitfieldInterval {
                start_slice: 0,
                run_len: 10,
            },
            BitfieldInterval {
                start_slice: 9,
                run_len: 5,
            },
        ]);
        assert_eq!(bad, Err(ErrorCode::MalformedFrame));
    }

    #[test]
    fn enforces_reserved_frame_and_extension_parity() {
        // Reserved core frame 0x0C -> ProtocolViolation.
        assert_eq!(
            Frame::decode(&[0x0C, 0x00, 0x00]),
            Err(ErrorCode::ProtocolViolation)
        );
        // Even extension frame 0x80 -> UnsupportedCritical.
        assert_eq!(
            Frame::decode(&[0x80, 0x00, 0x00]),
            Err(ErrorCode::UnsupportedCritical)
        );
        // Odd extension frame 0x81 -> UnknownIgnorableExtension.
        let (ext, consumed) = Frame::decode(&[0x81, 0x00, 0x02, 0xAA, 0xBB]).expect("skip odd ext");
        assert_eq!(consumed, 5);
        assert_eq!(
            ext,
            Frame::UnknownIgnorableExtension {
                frame_type: 0x81,
                flags: 0x00,
                payload: vec![0xAA, 0xBB],
            }
        );
    }
}
