//! Deterministic binary wire codec and AIMD state machine for **VERQ** (`verq/1`).
//!
//! Implements `SPEC.md §1, §4, §5`:
//! - Canonical minimal unsigned LEB128 varints (non-minimal rejected with `ERR_MALFORMED_FRAME`).
//! - All 11 canonical wire frames (`0x01–0x0B`) with strict hard-cap enforcement prior to allocation.
//! - TLV & Extension Frame parity rules (Even = Critical, Odd = Ignorable, GREASE tolerant).
//! - Pipelined AIMD credit window (`256 KiB -> 4 MiB`), monotonic accounting, and 0-RTT mutation bans.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

pub mod codec;
pub mod frames;
pub mod state;
pub mod varint;

pub use codec::{Tlv, WireReader, WireWriter};
pub use frames::{
    BitfieldFrame, BitfieldInterval, ChallengeProbeFrame, ErrorCloseFrame, FlowAckFrame, Frame,
    FrameType, HelloFrame, KeyRegisterFrame, MetaFrame, QuoteReqFrame, QuoteResFrame,
    RangeOpenFrame, SessionBindFrame, SliceRange,
};
pub use state::{AimdCreditWindow, SessionAccounting, check_0rtt_allowed};
pub use varint::{decode_varint, encode_varint, varint_len};
