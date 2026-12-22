//! Deterministic RFC 8949 §4.2.1 CBOR helpers guaranteeing byte-for-byte parity with Python `cbor2`.
//!
//! All structs encode as integer-keyed CBOR maps (`1, 2, 3, ...`) in strictly ascending key order.
//! `u128` values `<= u64::MAX` encode as minimal CBOR unsigned integers; values `> u64::MAX`
//! encode as CBOR Tag 2 positive bignums with minimal big-endian byte strings.

use std::collections::BTreeMap;

use ciborium::value::{Integer, Value};

use crate::MarketError;

/// Encodes a `ciborium::Value` into canonical CBOR bytes.
pub fn encode_canonical_value(value: &Value) -> Result<Vec<u8>, MarketError> {
    let mut out = Vec::new();
    ciborium::into_writer(value, &mut out)
        .map_err(|_| MarketError::InvalidCbor("CBOR serialization failed"))?;
    Ok(out)
}

/// Decodes a single CBOR item and rejects any trailing unconsumed bytes.
pub fn decode_exact_value(bytes: &[u8]) -> Result<Value, MarketError> {
    let mut cursor = bytes;
    let value: Value = ciborium::from_reader(&mut cursor)
        .map_err(|_| MarketError::InvalidCbor("CBOR deserialization failed"))?;
    if !cursor.is_empty() {
        return Err(MarketError::InvalidCbor("trailing bytes after CBOR item"));
    }
    Ok(value)
}

#[must_use]
pub fn cbor_u64(v: u64) -> Value {
    Value::Integer(Integer::from(v))
}

#[must_use]
pub fn cbor_u32(v: u32) -> Value {
    Value::Integer(Integer::from(u64::from(v)))
}

#[must_use]
pub fn cbor_u128(v: u128) -> Value {
    if let Ok(small) = u64::try_from(v) {
        Value::Integer(Integer::from(small))
    } else {
        let be = v.to_be_bytes();
        let first_nonzero = be.iter().position(|&b| b != 0).unwrap_or(be.len());
        Value::Tag(2, Box::new(Value::Bytes(be[first_nonzero..].to_vec())))
    }
}

pub fn expect_u64(v: &Value) -> Result<u64, MarketError> {
    match v {
        Value::Integer(int) => {
            u64::try_from(i128::from(*int)).map_err(|_| MarketError::InvalidCbor("expected u64"))
        }
        _ => Err(MarketError::InvalidCbor("expected unsigned integer")),
    }
}

pub fn expect_u32(v: &Value) -> Result<u32, MarketError> {
    u32::try_from(expect_u64(v)?).map_err(|_| MarketError::InvalidCbor("expected u32"))
}

pub fn expect_u128(v: &Value) -> Result<u128, MarketError> {
    match v {
        Value::Integer(int) => u64::try_from(i128::from(*int))
            .map(u128::from)
            .map_err(|_| MarketError::InvalidCbor("expected non-negative integer")),
        Value::Tag(2, inner) => {
            let bytes = expect_bytes(inner)?;
            if bytes.is_empty() || bytes.len() > 16 || bytes[0] == 0 {
                return Err(MarketError::InvalidCbor("non-canonical Tag 2 bignum"));
            }
            let mut padded = [0u8; 16];
            padded[16 - bytes.len()..].copy_from_slice(bytes);
            let value = u128::from_be_bytes(padded);
            if value <= u128::from(u64::MAX) {
                return Err(MarketError::InvalidCbor(
                    "Tag 2 bignum must exceed u64::MAX in canonical CBOR",
                ));
            }
            Ok(value)
        }
        _ => Err(MarketError::InvalidCbor("expected u128")),
    }
}

pub fn expect_bytes(v: &Value) -> Result<&[u8], MarketError> {
    match v {
        Value::Bytes(b) => Ok(b.as_slice()),
        _ => Err(MarketError::InvalidCbor("expected byte string")),
    }
}

pub fn expect_fixed<const N: usize>(v: &Value) -> Result<[u8; N], MarketError> {
    let slice = expect_bytes(v)?;
    slice
        .try_into()
        .map_err(|_| MarketError::InvalidCbor("unexpected fixed byte-array length"))
}

pub fn expect_text(v: &Value) -> Result<String, MarketError> {
    match v {
        Value::Text(s) => Ok(s.clone()),
        _ => Err(MarketError::InvalidCbor("expected UTF-8 text string")),
    }
}

pub fn expect_array(v: &Value) -> Result<&[Value], MarketError> {
    match v {
        Value::Array(items) => Ok(items.as_slice()),
        _ => Err(MarketError::InvalidCbor("expected CBOR array")),
    }
}

/// Parses an integer-keyed CBOR map and enforces strictly ascending canonical key order.
pub fn parse_int_key_map(v: &Value) -> Result<BTreeMap<u64, &Value>, MarketError> {
    let entries = match v {
        Value::Map(entries) => entries,
        _ => return Err(MarketError::InvalidCbor("expected CBOR map")),
    };

    let mut map = BTreeMap::new();
    let mut prev_key: Option<u64> = None;
    for (k, val) in entries {
        let key = expect_u64(k)?;
        if let Some(prev) = prev_key
            && key <= prev
        {
            return Err(MarketError::InvalidCbor(
                "map keys must be unique and strictly ascending",
            ));
        }
        prev_key = Some(key);
        map.insert(key, val);
    }
    Ok(map)
}

/// Extracts a required field by integer key from a parsed canonical map.
pub fn req_field<'a>(map: &BTreeMap<u64, &'a Value>, key: u64) -> Result<&'a Value, MarketError> {
    map.get(&key)
        .copied()
        .ok_or(MarketError::InvalidCbor("missing required CBOR map field"))
}
