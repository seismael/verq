//! Canonical unsigned LEB128 varint encoding and decoding (`SPEC.md §1.1`).
//!
//! Encoders always emit the minimal byte representation. Decoders reject overlong/non-minimal
//! encodings (e.g., `0x80 0x00` for `0`) and >64-bit overflows with `ErrorCode::MalformedFrame`.

use alloc::vec::Vec;
use verq_core::ErrorCode;

/// Maximum encoded length of a `u64` in unsigned LEB128 (`ceil(64 / 7) = 10` bytes).
pub const MAX_VARINT_LEN: usize = 10;

/// Returns the exact canonical byte length of `value` when encoded as unsigned LEB128.
#[must_use]
pub const fn varint_len(mut value: u64) -> usize {
    let mut len = 1;
    while value >= 0x80 {
        value >>= 7;
        len += 1;
    }
    len
}

/// Appends the canonical unsigned LEB128 encoding of `value` to `out`.
pub fn encode_varint(mut value: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

/// Decodes a canonical unsigned LEB128 `u64` from `input`, returning `(value, bytes_consumed)`.
///
/// Returns `Err(ErrorCode::MalformedFrame)` on truncation, 64-bit overflow, or non-minimal encoding.
pub fn decode_varint(input: &[u8]) -> Result<(u64, usize), ErrorCode> {
    let mut result: u64 = 0;
    let mut shift: u32 = 0;

    for (idx, &byte) in input.iter().enumerate() {
        if idx >= MAX_VARINT_LEN {
            return Err(ErrorCode::MalformedFrame);
        }

        let low = u64::from(byte & 0x7F);

        // On the 10th byte (shift == 63), only bit 0 is valid for a 64-bit unsigned integer.
        if shift == 63 && low > 1 {
            return Err(ErrorCode::MalformedFrame);
        }

        result |= low << shift;

        if (byte & 0x80) == 0 {
            let consumed = idx + 1;
            // Reject non-minimal (overlong) encodings such as [0x80, 0x00] for 0.
            if consumed > 1 && low == 0 {
                return Err(ErrorCode::MalformedFrame);
            }
            return Ok((result, consumed));
        }

        shift += 7;
    }

    Err(ErrorCode::MalformedFrame)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn canonical_varint_roundtrip_boundaries() {
        let cases = [0u64, 1, 127, 128, 16_383, 16_384, u32::MAX as u64, u64::MAX];
        for val in cases {
            let mut buf = Vec::new();
            encode_varint(val, &mut buf);
            assert_eq!(buf.len(), varint_len(val));
            assert_eq!(decode_varint(&buf), Ok((val, buf.len())));
        }
    }

    #[test]
    fn rejects_non_minimal_overflow_and_truncated_varints() {
        // Non-minimal zero: 0x80 0x00
        assert_eq!(decode_varint(&[0x80, 0x00]), Err(ErrorCode::MalformedFrame));
        // Non-minimal 1: 0x81 0x00
        assert_eq!(decode_varint(&[0x81, 0x00]), Err(ErrorCode::MalformedFrame));
        // Truncated continuation bit
        assert_eq!(decode_varint(&[0x80]), Err(ErrorCode::MalformedFrame));
        // Empty slice
        assert_eq!(decode_varint(&[]), Err(ErrorCode::MalformedFrame));
        // 64-bit overflow on 10th byte (0x02 << 63)
        let mut overflow = vec![0x80; 9];
        overflow.push(0x02);
        assert_eq!(decode_varint(&overflow), Err(ErrorCode::MalformedFrame));
    }
}
