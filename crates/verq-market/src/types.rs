//! Canonical 4-message VERQ Market Vocabulary (`Quote`, `RangeRequest`, `SliceAck`, `Receipt`)
//! plus `VerificationBundle` for cross-language Gate 5 conformance testing.

use ciborium::value::Value;
use verq_core::{ContentId, Digest32, KeyId, Nonce16, QuoteId, SLICE_QUANTUM_BYTES, SessionId};

use crate::MarketError;
use crate::cbor::{
    cbor_u32, cbor_u64, cbor_u128, decode_exact_value, encode_canonical_value, expect_array,
    expect_bytes, expect_fixed, expect_text, expect_u32, expect_u64, expect_u128,
    parse_int_key_map, req_field,
};

/// Current market vocabulary schema version.
pub const MARKET_SCHEMA_VERSION: u64 = 1;

/// Per-rail pricing offer inside `QuoteBody`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RailOffer {
    pub rail: String,
    pub ask_rate_per_slice: u128,
    pub pay_to: Vec<u8>,
}

impl RailOffer {
    #[must_use]
    pub fn to_cbor_value(&self) -> Value {
        Value::Map(vec![
            (cbor_u64(1), Value::Text(self.rail.clone())),
            (cbor_u64(2), cbor_u128(self.ask_rate_per_slice)),
            (cbor_u64(3), Value::Bytes(self.pay_to.clone())),
        ])
    }

    pub fn from_cbor_value(v: &Value) -> Result<Self, MarketError> {
        let map = parse_int_key_map(v)?;
        if map.len() != 3 {
            return Err(MarketError::InvalidCbor("unexpected RailOffer field count"));
        }
        Ok(Self {
            rail: expect_text(req_field(&map, 1)?)?,
            ask_rate_per_slice: expect_u128(req_field(&map, 2)?)?,
            pay_to: expect_bytes(req_field(&map, 3)?)?.to_vec(),
        })
    }
}

/// Host credit-window parameters negotiated in `QuoteBody`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CreditWindowParams {
    pub initial_bytes: u32,
    pub max_bytes: u32,
}

impl CreditWindowParams {
    #[must_use]
    pub fn to_cbor_value(&self) -> Value {
        Value::Map(vec![
            (cbor_u64(1), cbor_u32(self.initial_bytes)),
            (cbor_u64(2), cbor_u32(self.max_bytes)),
        ])
    }

    pub fn from_cbor_value(v: &Value) -> Result<Self, MarketError> {
        let map = parse_int_key_map(v)?;
        if map.len() != 2 {
            return Err(MarketError::InvalidCbor(
                "unexpected CreditWindowParams field count",
            ));
        }
        Ok(Self {
            initial_bytes: expect_u32(req_field(&map, 1)?)?,
            max_bytes: expect_u32(req_field(&map, 2)?)?,
        })
    }
}

/// Host throughput/latency SLA commitment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlaCommitment {
    pub min_throughput_bps: u64,
    pub max_latency_ms: u32,
}

impl SlaCommitment {
    #[must_use]
    pub fn to_cbor_value(&self) -> Value {
        Value::Map(vec![
            (cbor_u64(1), cbor_u64(self.min_throughput_bps)),
            (cbor_u64(2), cbor_u32(self.max_latency_ms)),
        ])
    }

    pub fn from_cbor_value(v: &Value) -> Result<Self, MarketError> {
        let map = parse_int_key_map(v)?;
        if map.len() != 2 {
            return Err(MarketError::InvalidCbor(
                "unexpected SlaCommitment field count",
            ));
        }
        Ok(Self {
            min_throughput_bps: expect_u64(req_field(&map, 1)?)?,
            max_latency_ms: expect_u32(req_field(&map, 2)?)?,
        })
    }
}

/// Unix-millisecond validity window for a `Quote`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidityWindow {
    pub not_before_ms: u64,
    pub not_after_ms: u64,
}

impl ValidityWindow {
    #[must_use]
    pub fn to_cbor_value(&self) -> Value {
        Value::Map(vec![
            (cbor_u64(1), cbor_u64(self.not_before_ms)),
            (cbor_u64(2), cbor_u64(self.not_after_ms)),
        ])
    }

    pub fn from_cbor_value(v: &Value) -> Result<Self, MarketError> {
        let map = parse_int_key_map(v)?;
        if map.len() != 2 {
            return Err(MarketError::InvalidCbor(
                "unexpected ValidityWindow field count",
            ));
        }
        Ok(Self {
            not_before_ms: expect_u64(req_field(&map, 1)?)?,
            not_after_ms: expect_u64(req_field(&map, 2)?)?,
        })
    }
}

/// Signed body of Message 1 (`Quote`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuoteBody {
    pub version: u64,
    pub quote_id: QuoteId,
    pub content_id: ContentId,
    pub slice_size: u32,
    pub offers: Vec<RailOffer>,
    pub credit_window: CreditWindowParams,
    pub sla: SlaCommitment,
    pub validity: ValidityWindow,
    pub host_key_id: KeyId,
}

impl QuoteBody {
    #[must_use]
    pub fn to_cbor_value(&self) -> Value {
        let offers = self.offers.iter().map(RailOffer::to_cbor_value).collect();
        Value::Map(vec![
            (cbor_u64(1), cbor_u64(self.version)),
            (cbor_u64(2), Value::Bytes(self.quote_id.to_vec())),
            (
                cbor_u64(3),
                Value::Bytes(self.content_id.to_bytes().to_vec()),
            ),
            (cbor_u64(4), cbor_u32(self.slice_size)),
            (cbor_u64(5), Value::Array(offers)),
            (cbor_u64(6), self.credit_window.to_cbor_value()),
            (cbor_u64(7), self.sla.to_cbor_value()),
            (cbor_u64(8), self.validity.to_cbor_value()),
            (cbor_u64(9), Value::Bytes(self.host_key_id.to_vec())),
        ])
    }

    pub fn encode_canonical(&self) -> Result<Vec<u8>, MarketError> {
        encode_canonical_value(&self.to_cbor_value())
    }

    pub fn from_cbor_value(v: &Value) -> Result<Self, MarketError> {
        let map = parse_int_key_map(v)?;
        if map.len() != 9 {
            return Err(MarketError::InvalidCbor("unexpected QuoteBody field count"));
        }
        let version = expect_u64(req_field(&map, 1)?)?;
        if version != MARKET_SCHEMA_VERSION {
            return Err(MarketError::InvalidField("unsupported QuoteBody version"));
        }
        let quote_id = expect_fixed::<16>(req_field(&map, 2)?)?;
        let cid_raw = expect_fixed::<35>(req_field(&map, 3)?)?;
        let content_id = ContentId::from_bytes(&cid_raw)
            .map_err(|_| MarketError::InvalidField("invalid ContentId in QuoteBody"))?;
        let slice_size = expect_u32(req_field(&map, 4)?)?;
        if slice_size as usize != SLICE_QUANTUM_BYTES {
            return Err(MarketError::InvalidField("slice_size must be 16384"));
        }
        let offers_arr = expect_array(req_field(&map, 5)?)?;
        let mut offers = Vec::with_capacity(offers_arr.len());
        for item in offers_arr {
            offers.push(RailOffer::from_cbor_value(item)?);
        }
        let credit_window = CreditWindowParams::from_cbor_value(req_field(&map, 6)?)?;
        let sla = SlaCommitment::from_cbor_value(req_field(&map, 7)?)?;
        let validity = ValidityWindow::from_cbor_value(req_field(&map, 8)?)?;
        let host_key_id = expect_fixed::<32>(req_field(&map, 9)?)?;

        Ok(Self {
            version,
            quote_id,
            content_id,
            slice_size,
            offers,
            credit_window,
            sla,
            validity,
            host_key_id,
        })
    }

    /// Finds the pricing offer matching `rail`, if advertised by the host.
    #[must_use]
    pub fn find_offer(&self, rail: &str) -> Option<&RailOffer> {
        self.offers.iter().find(|o| o.rail == rail)
    }
}

/// Message 1: Host-signed `Quote`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Quote {
    pub body: QuoteBody,
    pub host_sig: Vec<u8>,
}

impl Quote {
    #[must_use]
    pub fn to_cbor_value(&self) -> Value {
        Value::Map(vec![
            (cbor_u64(1), self.body.to_cbor_value()),
            (cbor_u64(2), Value::Bytes(self.host_sig.clone())),
        ])
    }

    pub fn encode_canonical(&self) -> Result<Vec<u8>, MarketError> {
        encode_canonical_value(&self.to_cbor_value())
    }

    pub fn decode_canonical(bytes: &[u8]) -> Result<Self, MarketError> {
        let v = decode_exact_value(bytes)?;
        let map = parse_int_key_map(&v)?;
        if map.len() != 2 {
            return Err(MarketError::InvalidCbor("unexpected Quote field count"));
        }
        Ok(Self {
            body: QuoteBody::from_cbor_value(req_field(&map, 1)?)?,
            host_sig: expect_bytes(req_field(&map, 2)?)?.to_vec(),
        })
    }
}

/// Message 2: Batched `RangeRequest` aligned to `iroh-blobs` / credit-window stream boundaries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RangeRequest {
    pub session_id: SessionId,
    pub quote_id: QuoteId,
    pub content_id: ContentId,
    pub start_slice: u64,
    pub slice_count: u64,
    pub buyer_nonce: Nonce16,
    pub selected_rail: String,
    pub buyer_key_id: KeyId,
}

impl RangeRequest {
    #[must_use]
    pub fn to_cbor_value(&self) -> Value {
        Value::Map(vec![
            (cbor_u64(1), Value::Bytes(self.session_id.to_vec())),
            (cbor_u64(2), Value::Bytes(self.quote_id.to_vec())),
            (
                cbor_u64(3),
                Value::Bytes(self.content_id.to_bytes().to_vec()),
            ),
            (cbor_u64(4), cbor_u64(self.start_slice)),
            (cbor_u64(5), cbor_u64(self.slice_count)),
            (cbor_u64(6), Value::Bytes(self.buyer_nonce.to_vec())),
            (cbor_u64(7), Value::Text(self.selected_rail.clone())),
            (cbor_u64(8), Value::Bytes(self.buyer_key_id.to_vec())),
        ])
    }

    pub fn encode_canonical(&self) -> Result<Vec<u8>, MarketError> {
        encode_canonical_value(&self.to_cbor_value())
    }

    pub fn decode_canonical(bytes: &[u8]) -> Result<Self, MarketError> {
        let v = decode_exact_value(bytes)?;
        let map = parse_int_key_map(&v)?;
        if map.len() != 8 {
            return Err(MarketError::InvalidCbor(
                "unexpected RangeRequest field count",
            ));
        }
        let cid_raw = expect_fixed::<35>(req_field(&map, 3)?)?;
        let content_id = ContentId::from_bytes(&cid_raw)
            .map_err(|_| MarketError::InvalidField("invalid ContentId in RangeRequest"))?;
        Ok(Self {
            session_id: expect_fixed::<16>(req_field(&map, 1)?)?,
            quote_id: expect_fixed::<16>(req_field(&map, 2)?)?,
            content_id,
            start_slice: expect_u64(req_field(&map, 4)?)?,
            slice_count: expect_u64(req_field(&map, 5)?)?,
            buyer_nonce: expect_fixed::<16>(req_field(&map, 6)?)?,
            selected_rail: expect_text(req_field(&map, 7)?)?,
            buyer_key_id: expect_fixed::<32>(req_field(&map, 8)?)?,
        })
    }
}

/// Message 3: Cumulative, symmetric-MAC-authenticated `SliceAck`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SliceAck {
    pub session_id: SessionId,
    pub content_id: ContentId,
    pub cumulative_verified_slices: u64,
    pub cumulative_verified_bytes: u64,
    pub cumulative_billable_units: u128,
    pub session_binding_mac: Digest32,
}

impl SliceAck {
    #[must_use]
    pub fn to_cbor_value(&self) -> Value {
        Value::Map(vec![
            (cbor_u64(1), Value::Bytes(self.session_id.to_vec())),
            (
                cbor_u64(2),
                Value::Bytes(self.content_id.to_bytes().to_vec()),
            ),
            (cbor_u64(3), cbor_u64(self.cumulative_verified_slices)),
            (cbor_u64(4), cbor_u64(self.cumulative_verified_bytes)),
            (cbor_u64(5), cbor_u128(self.cumulative_billable_units)),
            (cbor_u64(6), Value::Bytes(self.session_binding_mac.to_vec())),
        ])
    }

    pub fn encode_canonical(&self) -> Result<Vec<u8>, MarketError> {
        encode_canonical_value(&self.to_cbor_value())
    }

    pub fn decode_canonical(bytes: &[u8]) -> Result<Self, MarketError> {
        let v = decode_exact_value(bytes)?;
        let map = parse_int_key_map(&v)?;
        if map.len() != 6 {
            return Err(MarketError::InvalidCbor("unexpected SliceAck field count"));
        }
        let cid_raw = expect_fixed::<35>(req_field(&map, 2)?)?;
        let content_id = ContentId::from_bytes(&cid_raw)
            .map_err(|_| MarketError::InvalidField("invalid ContentId in SliceAck"))?;
        Ok(Self {
            session_id: expect_fixed::<16>(req_field(&map, 1)?)?,
            content_id,
            cumulative_verified_slices: expect_u64(req_field(&map, 3)?)?,
            cumulative_verified_bytes: expect_u64(req_field(&map, 4)?)?,
            cumulative_billable_units: expect_u128(req_field(&map, 5)?)?,
            session_binding_mac: expect_fixed::<32>(req_field(&map, 6)?)?,
        })
    }
}

/// Half-open byte range `[start, end)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteRange {
    pub start: u64,
    pub end: u64,
}

impl ByteRange {
    #[must_use]
    pub fn to_cbor_value(&self) -> Value {
        Value::Map(vec![
            (cbor_u64(1), cbor_u64(self.start)),
            (cbor_u64(2), cbor_u64(self.end)),
        ])
    }

    pub fn from_cbor_value(v: &Value) -> Result<Self, MarketError> {
        let map = parse_int_key_map(v)?;
        if map.len() != 2 {
            return Err(MarketError::InvalidCbor("unexpected ByteRange field count"));
        }
        Ok(Self {
            start: expect_u64(req_field(&map, 1)?)?,
            end: expect_u64(req_field(&map, 2)?)?,
        })
    }
}

/// Rail-agnostic settlement reference carried inside `ReceiptBody`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettlementRef {
    pub rail: String,
    pub reference: Vec<u8>,
    pub amount: u128,
}

impl SettlementRef {
    #[must_use]
    pub fn to_cbor_value(&self) -> Value {
        Value::Map(vec![
            (cbor_u64(1), Value::Text(self.rail.clone())),
            (cbor_u64(2), Value::Bytes(self.reference.clone())),
            (cbor_u64(3), cbor_u128(self.amount)),
        ])
    }

    pub fn from_cbor_value(v: &Value) -> Result<Self, MarketError> {
        let map = parse_int_key_map(v)?;
        if map.len() != 3 {
            return Err(MarketError::InvalidCbor(
                "unexpected SettlementRef field count",
            ));
        }
        Ok(Self {
            rail: expect_text(req_field(&map, 1)?)?,
            reference: expect_bytes(req_field(&map, 2)?)?.to_vec(),
            amount: expect_u128(req_field(&map, 3)?)?,
        })
    }
}

/// Signed body of Message 4 (`Receipt`).
///
/// Signatures (`buyer_ack_sig`, optional `host_sig`) are computed strictly over the
/// canonical CBOR encoding of `ReceiptBody`, never over the outer `Receipt` wrapper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptBody {
    pub session_id: SessionId,
    pub quote_id: QuoteId,
    pub content_id: ContentId,
    pub buyer_nonce: Nonce16,
    pub verified_slices: u64,
    pub verified_bytes: u64,
    pub verified_range: ByteRange,
    pub session_binding_mac: Digest32,
    pub settlement_ref: SettlementRef,
}

impl ReceiptBody {
    #[must_use]
    pub fn to_cbor_value(&self) -> Value {
        Value::Map(vec![
            (cbor_u64(1), Value::Bytes(self.session_id.to_vec())),
            (cbor_u64(2), Value::Bytes(self.quote_id.to_vec())),
            (
                cbor_u64(3),
                Value::Bytes(self.content_id.to_bytes().to_vec()),
            ),
            (cbor_u64(4), Value::Bytes(self.buyer_nonce.to_vec())),
            (cbor_u64(5), cbor_u64(self.verified_slices)),
            (cbor_u64(6), cbor_u64(self.verified_bytes)),
            (cbor_u64(7), self.verified_range.to_cbor_value()),
            (cbor_u64(8), Value::Bytes(self.session_binding_mac.to_vec())),
            (cbor_u64(9), self.settlement_ref.to_cbor_value()),
        ])
    }

    pub fn encode_canonical(&self) -> Result<Vec<u8>, MarketError> {
        encode_canonical_value(&self.to_cbor_value())
    }

    pub fn from_cbor_value(v: &Value) -> Result<Self, MarketError> {
        let map = parse_int_key_map(v)?;
        if map.len() != 9 {
            return Err(MarketError::InvalidCbor(
                "unexpected ReceiptBody field count",
            ));
        }
        let cid_raw = expect_fixed::<35>(req_field(&map, 3)?)?;
        let content_id = ContentId::from_bytes(&cid_raw)
            .map_err(|_| MarketError::InvalidField("invalid ContentId in ReceiptBody"))?;
        Ok(Self {
            session_id: expect_fixed::<16>(req_field(&map, 1)?)?,
            quote_id: expect_fixed::<16>(req_field(&map, 2)?)?,
            content_id,
            buyer_nonce: expect_fixed::<16>(req_field(&map, 4)?)?,
            verified_slices: expect_u64(req_field(&map, 5)?)?,
            verified_bytes: expect_u64(req_field(&map, 6)?)?,
            verified_range: ByteRange::from_cbor_value(req_field(&map, 7)?)?,
            session_binding_mac: expect_fixed::<32>(req_field(&map, 8)?)?,
            settlement_ref: SettlementRef::from_cbor_value(req_field(&map, 9)?)?,
        })
    }
}

/// Message 4: Offline-verifiable `Receipt` with mandatory `buyer_ack_sig` and optional `host_sig`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    pub body: ReceiptBody,
    pub buyer_ack_sig: Vec<u8>,
    pub host_sig: Option<Vec<u8>>,
}

impl Receipt {
    #[must_use]
    pub fn to_cbor_value(&self) -> Value {
        let mut fields = vec![
            (cbor_u64(1), self.body.to_cbor_value()),
            (cbor_u64(2), Value::Bytes(self.buyer_ack_sig.clone())),
        ];
        if let Some(sig) = &self.host_sig {
            fields.push((cbor_u64(3), Value::Bytes(sig.clone())));
        }
        Value::Map(fields)
    }

    pub fn encode_canonical(&self) -> Result<Vec<u8>, MarketError> {
        encode_canonical_value(&self.to_cbor_value())
    }

    pub fn decode_canonical(bytes: &[u8]) -> Result<Self, MarketError> {
        let v = decode_exact_value(bytes)?;
        let map = parse_int_key_map(&v)?;
        if map.len() != 2 && map.len() != 3 {
            return Err(MarketError::InvalidCbor("unexpected Receipt field count"));
        }
        let body = ReceiptBody::from_cbor_value(req_field(&map, 1)?)?;
        let buyer_ack_sig = expect_bytes(req_field(&map, 2)?)?.to_vec();
        let host_sig = match map.get(&3) {
            Some(val) => Some(expect_bytes(val)?.to_vec()),
            None => None,
        };
        if map.len() == 3 && host_sig.is_none() {
            return Err(MarketError::InvalidCbor(
                "unexpected unknown key in Receipt",
            ));
        }
        Ok(Self {
            body,
            buyer_ack_sig,
            host_sig,
        })
    }
}

/// Portable verification bundle emitted for Gate 5 Python `cbor2` cross-language verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationBundle {
    pub quote_cbor: Vec<u8>,
    pub receipt_cbor: Vec<u8>,
    pub receipt_body_cbor: Vec<u8>,
    pub host_pubkey: [u8; 32],
    pub buyer_pubkey: [u8; 32],
}

impl VerificationBundle {
    pub fn encode_canonical(&self) -> Result<Vec<u8>, MarketError> {
        let value = Value::Map(vec![
            (cbor_u64(1), Value::Bytes(self.quote_cbor.clone())),
            (cbor_u64(2), Value::Bytes(self.receipt_cbor.clone())),
            (cbor_u64(3), Value::Bytes(self.receipt_body_cbor.clone())),
            (cbor_u64(4), Value::Bytes(self.host_pubkey.to_vec())),
            (cbor_u64(5), Value::Bytes(self.buyer_pubkey.to_vec())),
        ]);
        encode_canonical_value(&value)
    }

    pub fn decode_canonical(bytes: &[u8]) -> Result<Self, MarketError> {
        let v = decode_exact_value(bytes)?;
        let map = parse_int_key_map(&v)?;
        if map.len() != 5 {
            return Err(MarketError::InvalidCbor(
                "unexpected VerificationBundle field count",
            ));
        }
        Ok(Self {
            quote_cbor: expect_bytes(req_field(&map, 1)?)?.to_vec(),
            receipt_cbor: expect_bytes(req_field(&map, 2)?)?.to_vec(),
            receipt_body_cbor: expect_bytes(req_field(&map, 3)?)?.to_vec(),
            host_pubkey: expect_fixed::<32>(req_field(&map, 4)?)?,
            buyer_pubkey: expect_fixed::<32>(req_field(&map, 5)?)?,
        })
    }
}
