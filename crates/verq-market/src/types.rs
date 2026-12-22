//! Canonical 4-message VERQ Market Vocabulary (`Quote`, `RangeRequest`, `SliceAck`, `Receipt`)
//! with signed `QuoteBody.total_bytes` (key `10`), `v0.2` optional `RailOffer.rate_unit_slices`
//! (key `4`), optional `SliceAck.payment_voucher` (key `7`), and `VerificationBundle`.

use ciborium::value::Value;
use verq_core::{
    ContentId, Digest32, KeyId, Nonce16, QuoteId, SLICE_QUANTUM_BYTES, SessionId,
    compute_scaled_cumulative_units, slice_count_for_bytes,
};

use crate::MarketError;
use crate::cbor::{
    cbor_u32, cbor_u64, cbor_u128, decode_exact_value, encode_canonical_value, expect_array,
    expect_bytes, expect_fixed, expect_text, expect_u32, expect_u64, expect_u128,
    parse_int_key_map, req_field,
};

/// v0.1 schema version (per-slice pricing only; `RailOffer` omits key `4`).
pub const MARKET_SCHEMA_VERSION_V1: u64 = 1;

/// v0.2 schema version (allows optional `RailOffer` key `4: rate_unit_slices >= 2`).
pub const MARKET_SCHEMA_VERSION_V2: u64 = 2;

/// Default v0.1 schema version alias.
pub const MARKET_SCHEMA_VERSION: u64 = MARKET_SCHEMA_VERSION_V1;

/// Per-rail pricing offer inside `QuoteBody`.
///
/// Canonical CBOR rules:
/// - `rate_unit_slices == 1` (default) MUST omit key `4` from the CBOR map.
/// - `rate_unit_slices >= 2` emits key `4`, requires `QuoteBody.version == 2`, and requires
///   `ask_rate_per_slice > 0`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RailOffer {
    pub rail: String,
    pub ask_rate_per_slice: u128,
    pub pay_to: Vec<u8>,
    pub rate_unit_slices: u64,
}

impl RailOffer {
    /// Creates a standard v0.1 per-slice offer (`rate_unit_slices = 1`).
    #[must_use]
    pub fn per_slice(rail: impl Into<String>, ask_rate_per_slice: u128, pay_to: Vec<u8>) -> Self {
        Self {
            rail: rail.into(),
            ask_rate_per_slice,
            pay_to,
            rate_unit_slices: 1,
        }
    }

    /// Creates a v0.2 scaled offer (`ask_rate` atomic units per `rate_unit_slices` 16 KiB slices).
    pub fn scaled(
        rail: impl Into<String>,
        ask_rate: u128,
        pay_to: Vec<u8>,
        rate_unit_slices: u64,
    ) -> Result<Self, MarketError> {
        let offer = Self {
            rail: rail.into(),
            ask_rate_per_slice: ask_rate,
            pay_to,
            rate_unit_slices,
        };
        let target_version = if rate_unit_slices > 1 {
            MARKET_SCHEMA_VERSION_V2
        } else {
            MARKET_SCHEMA_VERSION_V1
        };
        offer.validate(target_version)?;
        Ok(offer)
    }

    /// Validates canonical `RailOffer` invariants against `quote_version`.
    pub fn validate(&self, quote_version: u64) -> Result<(), MarketError> {
        if self.rate_unit_slices == 0 {
            return Err(MarketError::InvalidField(
                "RailOffer.rate_unit_slices must be >= 1",
            ));
        }
        if self.ask_rate_per_slice == 0 && self.rate_unit_slices != 1 {
            return Err(MarketError::InvalidField(
                "free RailOffer (ask_rate == 0) must use rate_unit_slices = 1",
            ));
        }
        if quote_version == MARKET_SCHEMA_VERSION_V1 && self.rate_unit_slices != 1 {
            return Err(MarketError::InvalidField(
                "QuoteBody v1 forbids RailOffer.rate_unit_slices > 1",
            ));
        }
        Ok(())
    }

    /// Computes cumulative billable atomic units for `verified_slices` under this offer.
    #[must_use]
    pub const fn compute_units(&self, verified_slices: u64) -> u128 {
        compute_scaled_cumulative_units(
            verified_slices,
            self.ask_rate_per_slice,
            self.rate_unit_slices,
        )
    }

    #[must_use]
    pub fn to_cbor_value(&self) -> Value {
        let mut fields = vec![
            (cbor_u64(1), Value::Text(self.rail.clone())),
            (cbor_u64(2), cbor_u128(self.ask_rate_per_slice)),
            (cbor_u64(3), Value::Bytes(self.pay_to.clone())),
        ];
        if self.rate_unit_slices > 1 {
            fields.push((cbor_u64(4), cbor_u64(self.rate_unit_slices)));
        }
        Value::Map(fields)
    }

    pub fn from_cbor_value(v: &Value) -> Result<Self, MarketError> {
        let map = parse_int_key_map(v)?;
        if map.len() != 3 && map.len() != 4 {
            return Err(MarketError::InvalidCbor("unexpected RailOffer field count"));
        }
        let rail = expect_text(req_field(&map, 1)?)?;
        let ask_rate_per_slice = expect_u128(req_field(&map, 2)?)?;
        let pay_to = expect_bytes(req_field(&map, 3)?)?.to_vec();

        let rate_unit_slices = if map.len() == 4 {
            let denom = expect_u64(req_field(&map, 4)?)?;
            if denom < 2 {
                return Err(MarketError::InvalidCbor(
                    "canonical CBOR requires RailOffer key 4 (rate_unit_slices) >= 2 when present",
                ));
            }
            if ask_rate_per_slice == 0 {
                return Err(MarketError::InvalidCbor(
                    "free RailOffer (ask_rate == 0) must omit key 4 (rate_unit_slices)",
                ));
            }
            denom
        } else {
            1
        };

        Ok(Self {
            rail,
            ask_rate_per_slice,
            pay_to,
            rate_unit_slices,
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

/// Signed body of Message 1 (`Quote`), committing to exact artifact length via key `10: total_bytes`.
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
    pub total_bytes: u64,
}

impl QuoteBody {
    /// Validates `QuoteBody` schema version, `slice_size`, non-zero `total_bytes`, and every `RailOffer`.
    pub fn validate(&self) -> Result<(), MarketError> {
        if self.version != MARKET_SCHEMA_VERSION_V1 && self.version != MARKET_SCHEMA_VERSION_V2 {
            return Err(MarketError::InvalidField("unsupported QuoteBody version"));
        }
        if self.slice_size as usize != SLICE_QUANTUM_BYTES {
            return Err(MarketError::InvalidField("slice_size must be 16384"));
        }
        if self.total_bytes == 0 {
            return Err(MarketError::InvalidField(
                "QuoteBody.total_bytes must be >= 1",
            ));
        }
        for offer in &self.offers {
            offer.validate(self.version)?;
        }
        Ok(())
    }

    /// Derives total 16 KiB slices deterministically from the signed `total_bytes`.
    #[must_use]
    pub const fn total_slices(&self) -> u64 {
        slice_count_for_bytes(self.total_bytes)
    }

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
            (cbor_u64(10), cbor_u64(self.total_bytes)),
        ])
    }

    pub fn encode_canonical(&self) -> Result<Vec<u8>, MarketError> {
        self.validate()?;
        encode_canonical_value(&self.to_cbor_value())
    }

    pub fn from_cbor_value(v: &Value) -> Result<Self, MarketError> {
        let map = parse_int_key_map(v)?;
        if map.len() != 10 {
            return Err(MarketError::InvalidCbor("unexpected QuoteBody field count"));
        }
        let version = expect_u64(req_field(&map, 1)?)?;
        if version != MARKET_SCHEMA_VERSION_V1 && version != MARKET_SCHEMA_VERSION_V2 {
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
            let offer = RailOffer::from_cbor_value(item)?;
            offer.validate(version)?;
            offers.push(offer);
        }
        let credit_window = CreditWindowParams::from_cbor_value(req_field(&map, 6)?)?;
        let sla = SlaCommitment::from_cbor_value(req_field(&map, 7)?)?;
        let validity = ValidityWindow::from_cbor_value(req_field(&map, 8)?)?;
        let host_key_id = expect_fixed::<32>(req_field(&map, 9)?)?;
        let total_bytes = expect_u64(req_field(&map, 10)?)?;
        if total_bytes == 0 {
            return Err(MarketError::InvalidField(
                "QuoteBody.total_bytes must be >= 1",
            ));
        }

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
            total_bytes,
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
        self.body.validate()?;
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

/// Message 3: Cumulative, symmetric-MAC-authenticated `SliceAck` with optional `payment_voucher`
/// (omitted on free rails; mandatory non-empty rail voucher on paid rails).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SliceAck {
    pub session_id: SessionId,
    pub content_id: ContentId,
    pub cumulative_verified_slices: u64,
    pub cumulative_verified_bytes: u64,
    pub cumulative_billable_units: u128,
    pub session_binding_mac: Digest32,
    pub payment_voucher: Option<Vec<u8>>,
}

impl SliceAck {
    /// Validates canonical `SliceAck` encoding rules (`payment_voucher`, if present, must be non-empty).
    pub fn validate(&self) -> Result<(), MarketError> {
        if let Some(voucher) = &self.payment_voucher
            && voucher.is_empty()
        {
            return Err(MarketError::InvalidCbor(
                "canonical CBOR forbids empty SliceAck key 7 (payment_voucher)",
            ));
        }
        Ok(())
    }

    #[must_use]
    pub fn to_cbor_value(&self) -> Value {
        let mut fields = vec![
            (cbor_u64(1), Value::Bytes(self.session_id.to_vec())),
            (
                cbor_u64(2),
                Value::Bytes(self.content_id.to_bytes().to_vec()),
            ),
            (cbor_u64(3), cbor_u64(self.cumulative_verified_slices)),
            (cbor_u64(4), cbor_u64(self.cumulative_verified_bytes)),
            (cbor_u64(5), cbor_u128(self.cumulative_billable_units)),
            (cbor_u64(6), Value::Bytes(self.session_binding_mac.to_vec())),
        ];
        if let Some(voucher) = &self.payment_voucher {
            fields.push((cbor_u64(7), Value::Bytes(voucher.clone())));
        }
        Value::Map(fields)
    }

    pub fn encode_canonical(&self) -> Result<Vec<u8>, MarketError> {
        self.validate()?;
        encode_canonical_value(&self.to_cbor_value())
    }

    pub fn decode_canonical(bytes: &[u8]) -> Result<Self, MarketError> {
        let v = decode_exact_value(bytes)?;
        let map = parse_int_key_map(&v)?;
        if map.len() != 6 && map.len() != 7 {
            return Err(MarketError::InvalidCbor("unexpected SliceAck field count"));
        }
        let cid_raw = expect_fixed::<35>(req_field(&map, 2)?)?;
        let content_id = ContentId::from_bytes(&cid_raw)
            .map_err(|_| MarketError::InvalidField("invalid ContentId in SliceAck"))?;
        let payment_voucher = if map.len() == 7 {
            let raw = expect_bytes(req_field(&map, 7)?)?.to_vec();
            if raw.is_empty() {
                return Err(MarketError::InvalidCbor(
                    "canonical CBOR forbids empty SliceAck key 7 (payment_voucher)",
                ));
            }
            Some(raw)
        } else {
            None
        };
        Ok(Self {
            session_id: expect_fixed::<16>(req_field(&map, 1)?)?,
            content_id,
            cumulative_verified_slices: expect_u64(req_field(&map, 3)?)?,
            cumulative_verified_bytes: expect_u64(req_field(&map, 4)?)?,
            cumulative_billable_units: expect_u128(req_field(&map, 5)?)?,
            session_binding_mac: expect_fixed::<32>(req_field(&map, 6)?)?,
            payment_voucher,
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

/// Portable verification bundle emitted for offline `verq verify` and Python `cbor2` conformance.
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
