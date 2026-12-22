//! Big-endian binary reader/writer primitives and TLV parity/GREASE helpers (`SPEC.md §1.1`).

use alloc::vec::Vec;
use verq_core::{ContentId, ErrorCode, is_critical_id};

use crate::varint::{decode_varint, encode_varint};

/// Generic wire TLV extension (`TypeID (u16) || Len (varint) || Value ([u8; Len])`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tlv {
    pub type_id: u16,
    pub value: Vec<u8>,
}

/// Deterministic big-endian wire encoder.
#[derive(Debug, Default)]
pub struct WireWriter {
    buf: Vec<u8>,
}

impl WireWriter {
    #[must_use]
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: Vec::with_capacity(capacity),
        }
    }

    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    pub fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn write_u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn write_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn write_u128(&mut self, v: u128) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn write_varint(&mut self, v: u64) {
        encode_varint(v, &mut self.buf);
    }

    pub fn write_fixed(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    pub fn write_bytes(&mut self, data: &[u8]) {
        self.write_varint(data.len() as u64);
        self.buf.extend_from_slice(data);
    }

    pub fn write_content_id(&mut self, cid: &ContentId) {
        self.buf.extend_from_slice(&cid.to_bytes());
    }

    pub fn write_tlv(&mut self, tlv: &Tlv) {
        self.write_u16(tlv.type_id);
        self.write_bytes(&tlv.value);
    }
}

/// Deterministic big-endian wire decoder with pre-allocation bounds checking.
#[derive(Debug)]
pub struct WireReader<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    #[must_use]
    pub const fn new(input: &'a [u8]) -> Self {
        Self { input, pos: 0 }
    }

    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.input.len().saturating_sub(self.pos)
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    pub fn ensure_eof(&self) -> Result<(), ErrorCode> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(ErrorCode::MalformedFrame)
        }
    }

    pub fn read_exact(&mut self, len: usize) -> Result<&'a [u8], ErrorCode> {
        if self.remaining() < len {
            return Err(ErrorCode::MalformedFrame);
        }
        let slice = &self.input[self.pos..self.pos + len];
        self.pos += len;
        Ok(slice)
    }

    pub fn read_array<const N: usize>(&mut self) -> Result<[u8; N], ErrorCode> {
        let slice = self.read_exact(N)?;
        let mut arr = [0u8; N];
        arr.copy_from_slice(slice);
        Ok(arr)
    }

    pub fn read_u8(&mut self) -> Result<u8, ErrorCode> {
        Ok(self.read_array::<1>()?[0])
    }

    pub fn read_u16(&mut self) -> Result<u16, ErrorCode> {
        Ok(u16::from_be_bytes(self.read_array::<2>()?))
    }

    pub fn read_u32(&mut self) -> Result<u32, ErrorCode> {
        Ok(u32::from_be_bytes(self.read_array::<4>()?))
    }

    pub fn read_u64(&mut self) -> Result<u64, ErrorCode> {
        Ok(u64::from_be_bytes(self.read_array::<8>()?))
    }

    pub fn read_u128(&mut self) -> Result<u128, ErrorCode> {
        Ok(u128::from_be_bytes(self.read_array::<16>()?))
    }

    pub fn read_varint(&mut self) -> Result<u64, ErrorCode> {
        let (val, consumed) = decode_varint(&self.input[self.pos..])?;
        self.pos += consumed;
        Ok(val)
    }

    pub fn read_len_bounded(&mut self, max_len: usize) -> Result<usize, ErrorCode> {
        let raw = self.read_varint()?;
        let len = usize::try_from(raw).map_err(|_| ErrorCode::LimitExceeded)?;
        if len > max_len {
            return Err(ErrorCode::LimitExceeded);
        }
        Ok(len)
    }

    pub fn read_bytes_bounded(&mut self, max_len: usize) -> Result<Vec<u8>, ErrorCode> {
        let len = self.read_len_bounded(max_len)?;
        Ok(self.read_exact(len)?.to_vec())
    }

    pub fn read_content_id(&mut self) -> Result<ContentId, ErrorCode> {
        let raw = self.read_array::<35>()?;
        ContentId::from_bytes(&raw).map_err(|_| ErrorCode::MalformedFrame)
    }

    /// Reads a TLV and enforces `SPEC.md §1.1` parity rules against `known_critical_ids`.
    ///
    /// Unknown even (Critical) TLV IDs immediately return `Err(ErrorCode::UnsupportedCritical)`.
    /// Unknown odd (Ignorable / GREASE) TLV IDs are parsed and returned cleanly for callers to skip.
    pub fn read_tlv(
        &mut self,
        max_value_len: usize,
        known_critical_ids: &[u16],
    ) -> Result<Tlv, ErrorCode> {
        let type_id = self.read_u16()?;
        let value = self.read_bytes_bounded(max_value_len)?;
        if is_critical_id(type_id) && !known_critical_ids.contains(&type_id) {
            return Err(ErrorCode::UnsupportedCritical);
        }
        Ok(Tlv { type_id, value })
    }
}
