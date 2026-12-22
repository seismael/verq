//! Deterministic AIMD credit-window controller and verified-byte vs. slice-unit accounting
//! state machine (`docs/MARKET_SPEC.md §5`).
//!
//! Provides the single authoritative `#![no_std]` accounting engine shared by `verq-market`
//! and `verq-node`.

use crate::constants::{
    DEFAULT_CREDIT_WINDOW_STEP_BYTES, DEFAULT_INITIAL_CREDIT_WINDOW_BYTES,
    DEFAULT_MAX_CREDIT_WINDOW_BYTES, MIN_CREDIT_WINDOW_FLOOR_BYTES, SLICE_QUANTUM_BYTES,
};
use crate::error::ErrorCode;
use crate::types::compute_cumulative_units;

/// Host-side AIMD credit-window controller bounding unpaid in-flight exposure.
///
/// Credit is debited and released strictly in **actual verified bytes** (never `slices * 16 KiB`)
/// so short final trailing slices never over-release credit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AimdCreditWindow {
    active_window_bytes: u32,
    max_window_bytes: u32,
    step_bytes: u32,
    unpaid_bytes_in_flight: u64,
}

impl Default for AimdCreditWindow {
    fn default() -> Self {
        Self::new(
            DEFAULT_INITIAL_CREDIT_WINDOW_BYTES,
            DEFAULT_MAX_CREDIT_WINDOW_BYTES,
        )
    }
}

impl AimdCreditWindow {
    /// Initializes an AIMD window clamped safely to `[64 KiB, max_window_bytes]`.
    #[must_use]
    pub const fn new(initial_window_bytes: u32, max_window_bytes: u32) -> Self {
        let max_clamped = if max_window_bytes < MIN_CREDIT_WINDOW_FLOOR_BYTES {
            MIN_CREDIT_WINDOW_FLOOR_BYTES
        } else {
            max_window_bytes
        };
        let init_clamped = if initial_window_bytes < MIN_CREDIT_WINDOW_FLOOR_BYTES {
            MIN_CREDIT_WINDOW_FLOOR_BYTES
        } else if initial_window_bytes > max_clamped {
            max_clamped
        } else {
            initial_window_bytes
        };

        Self {
            active_window_bytes: init_clamped,
            max_window_bytes: max_clamped,
            step_bytes: DEFAULT_CREDIT_WINDOW_STEP_BYTES,
            unpaid_bytes_in_flight: 0,
        }
    }

    #[must_use]
    pub const fn active_window_bytes(&self) -> u32 {
        self.active_window_bytes
    }

    #[must_use]
    pub const fn unpaid_bytes_in_flight(&self) -> u64 {
        self.unpaid_bytes_in_flight
    }

    /// Returns remaining byte headroom available before hitting `active_window_bytes`.
    #[must_use]
    pub const fn available_credit_bytes(&self) -> u64 {
        (self.active_window_bytes as u64).saturating_sub(self.unpaid_bytes_in_flight)
    }

    /// Returns `true` if `payload_bytes` fits inside the remaining unpaid exposure cap.
    #[must_use]
    pub const fn can_send(&self, payload_bytes: u64) -> bool {
        self.unpaid_bytes_in_flight.saturating_add(payload_bytes) <= self.active_window_bytes as u64
    }

    /// Records newly transmitted bytes; fails closed with `ErrorCode::CreditExhausted` if capped.
    pub fn record_sent(&mut self, payload_bytes: u64) -> Result<(), ErrorCode> {
        if !self.can_send(payload_bytes) {
            return Err(ErrorCode::CreditExhausted);
        }
        self.unpaid_bytes_in_flight = self.unpaid_bytes_in_flight.saturating_add(payload_bytes);
        Ok(())
    }

    /// Releases `acked_verified_bytes` from unpaid in-flight exposure and grows the window
    /// additively (`+256 KiB`, capped at `max_window_bytes`) when `acked >= active / 2`.
    pub fn on_flow_ack(&mut self, acked_verified_bytes: u64) {
        self.unpaid_bytes_in_flight = self
            .unpaid_bytes_in_flight
            .saturating_sub(acked_verified_bytes);
        let threshold = (self.active_window_bytes as u64) / 2;
        if acked_verified_bytes >= threshold {
            self.active_window_bytes = self
                .active_window_bytes
                .saturating_add(self.step_bytes)
                .min(self.max_window_bytes);
        }
    }

    /// Halves `active_window_bytes` on timeout or partial acknowledgment (floor `64 KiB`).
    pub fn on_timeout_or_partial_ack(&mut self) {
        let halved = self.active_window_bytes / 2;
        self.active_window_bytes = halved.max(MIN_CREDIT_WINDOW_FLOOR_BYTES);
    }
}

/// Verified delta returned by `SessionAccounting::apply_ack`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedAckDelta {
    /// Exact newly verified payload bytes to release from `AimdCreditWindow`.
    pub credit_release_bytes: u64,
    /// Newly verified 16 KiB slices (including a final partial slice if verified).
    pub delta_slices: u64,
    /// Newly owed atomic settlement units (`delta_slices * ask_rate_per_slice`).
    pub delta_units: u128,
}

/// Monotonic cumulative session accounting separating **verified bytes** (credit release)
/// from **verified slices** (billable atomic units).
///
/// Invariants:
/// - `credit released = actual verified bytes acknowledged`
/// - `units owed = verified slices * ask_rate_per_slice`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionAccounting {
    ask_rate_per_slice: u128,
    cumulative_verified_slices: u64,
    cumulative_verified_bytes: u64,
    cumulative_units: u128,
}

impl SessionAccounting {
    #[must_use]
    pub const fn new(ask_rate_per_slice: u128) -> Self {
        Self {
            ask_rate_per_slice,
            cumulative_verified_slices: 0,
            cumulative_verified_bytes: 0,
            cumulative_units: 0,
        }
    }

    /// Reconstructs monotonic accounting state on mid-transfer resumption.
    pub fn resume(
        ask_rate_per_slice: u128,
        last_verified_slices: u64,
        last_verified_bytes: u64,
        last_cumulative_units: u128,
    ) -> Result<Self, ErrorCode> {
        validate_slice_byte_bounds(last_verified_slices, last_verified_bytes)?;
        let expected_units = compute_cumulative_units(last_verified_slices, ask_rate_per_slice);
        if last_cumulative_units != expected_units {
            return Err(ErrorCode::ProtocolViolation);
        }
        Ok(Self {
            ask_rate_per_slice,
            cumulative_verified_slices: last_verified_slices,
            cumulative_verified_bytes: last_verified_bytes,
            cumulative_units: expected_units,
        })
    }

    #[must_use]
    pub const fn ask_rate_per_slice(&self) -> u128 {
        self.ask_rate_per_slice
    }

    #[must_use]
    pub const fn cumulative_verified_slices(&self) -> u64 {
        self.cumulative_verified_slices
    }

    #[must_use]
    pub const fn cumulative_verified_bytes(&self) -> u64 {
        self.cumulative_verified_bytes
    }

    #[must_use]
    pub const fn cumulative_units(&self) -> u128 {
        self.cumulative_units
    }

    /// Validates and applies an incoming cumulative `SliceAck`, returning the exact verified-byte
    /// credit release and atomic unit delta.
    pub fn apply_ack(
        &mut self,
        new_verified_slices: u64,
        new_verified_bytes: u64,
        reported_cumulative_units: u128,
    ) -> Result<VerifiedAckDelta, ErrorCode> {
        if new_verified_slices < self.cumulative_verified_slices
            || new_verified_bytes < self.cumulative_verified_bytes
        {
            return Err(ErrorCode::ProtocolViolation);
        }

        let delta_slices = new_verified_slices - self.cumulative_verified_slices;
        let delta_bytes = new_verified_bytes - self.cumulative_verified_bytes;
        validate_slice_byte_bounds(delta_slices, delta_bytes)?;
        validate_slice_byte_bounds(new_verified_slices, new_verified_bytes)?;

        let expected_units = compute_cumulative_units(new_verified_slices, self.ask_rate_per_slice);
        if reported_cumulative_units != expected_units {
            return Err(ErrorCode::ProtocolViolation);
        }

        let delta_units = expected_units - self.cumulative_units;
        self.cumulative_verified_slices = new_verified_slices;
        self.cumulative_verified_bytes = new_verified_bytes;
        self.cumulative_units = expected_units;

        Ok(VerifiedAckDelta {
            credit_release_bytes: delta_bytes,
            delta_slices,
            delta_units,
        })
    }
}

/// Validates that `bytes` physically matches `slices` of `SLICE_QUANTUM_BYTES` (16 KiB),
/// permitting at most one trailing partial slice (`1..=16_384` bytes).
const fn validate_slice_byte_bounds(slices: u64, bytes: u64) -> Result<(), ErrorCode> {
    let quantum = SLICE_QUANTUM_BYTES as u64;
    if slices == 0 {
        return if bytes == 0 {
            Ok(())
        } else {
            Err(ErrorCode::ProtocolViolation)
        };
    }

    let max_bytes = slices.saturating_mul(quantum);
    let min_bytes = (slices - 1).saturating_mul(quantum).saturating_add(1);
    if bytes < min_bytes || bytes > max_bytes {
        return Err(ErrorCode::ProtocolViolation);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aimd_enforces_bounded_host_risk_and_backoff_floor() {
        let mut win = AimdCreditWindow::default();
        assert_eq!(win.active_window_bytes(), 262_144);
        assert_eq!(win.available_credit_bytes(), 262_144);

        assert_eq!(win.record_sent(262_144), Ok(()));
        assert_eq!(win.available_credit_bytes(), 0);
        assert_eq!(win.record_sent(1), Err(ErrorCode::CreditExhausted));

        win.on_flow_ack(131_072);
        assert_eq!(win.active_window_bytes(), 524_288);

        for _ in 0..10 {
            win.on_timeout_or_partial_ack();
        }
        assert_eq!(win.active_window_bytes(), 65_536);
    }

    #[test]
    fn monotonic_accounting_rejects_regressions_and_mismatches() {
        let mut acct = SessionAccounting::new(100);
        let delta = acct
            .apply_ack(16, 16 * 16_384, 1600)
            .expect("valid full-slice ack");
        assert_eq!(delta.credit_release_bytes, 16 * 16_384);
        assert_eq!(delta.delta_slices, 16);
        assert_eq!(delta.delta_units, 1600);

        assert_eq!(
            acct.apply_ack(15, 15 * 16_384, 1500),
            Err(ErrorCode::ProtocolViolation)
        );
        assert_eq!(
            acct.apply_ack(20, 20 * 16_384, 1999),
            Err(ErrorCode::ProtocolViolation)
        );
        assert_eq!(
            acct.apply_ack(17, 17 * 16_384 + 1, 1700),
            Err(ErrorCode::ProtocolViolation)
        );
    }

    #[test]
    fn partial_slice_credit_and_resume_64_mib_plus_1_byte() {
        const TOTAL_BYTES: u64 = 64 * 1024 * 1024 + 1;
        const HALF_SLICES: u64 = 2048;
        const HALF_BYTES: u64 = HALF_SLICES * 16_384;
        const RATE_PER_SLICE: u128 = 50;

        let mut pre_drop = SessionAccounting::new(RATE_PER_SLICE);
        let mut win = AimdCreditWindow::default();

        for batch in 1..=128u64 {
            win.record_sent(16 * 16_384).expect("within window");
            let slices = batch * 16;
            let bytes = slices * 16_384;
            let units = (slices as u128) * RATE_PER_SLICE;
            let d = pre_drop.apply_ack(slices, bytes, units).expect("ack ok");
            win.on_flow_ack(d.credit_release_bytes);
        }

        assert_eq!(pre_drop.cumulative_verified_slices(), HALF_SLICES);
        assert_eq!(pre_drop.cumulative_verified_bytes(), HALF_BYTES);
        assert_eq!(win.unpaid_bytes_in_flight(), 0);

        let mut resumed = SessionAccounting::resume(
            RATE_PER_SLICE,
            pre_drop.cumulative_verified_slices(),
            pre_drop.cumulative_verified_bytes(),
            pre_drop.cumulative_units(),
        )
        .expect("resume valid");
        let mut resumed_win = AimdCreditWindow::default();

        for batch in 1..=128u64 {
            resumed_win.record_sent(16 * 16_384).expect("within window");
            let slices = HALF_SLICES + batch * 16;
            let bytes = slices * 16_384;
            let units = (slices as u128) * RATE_PER_SLICE;
            let d = resumed.apply_ack(slices, bytes, units).expect("ack ok");
            resumed_win.on_flow_ack(d.credit_release_bytes);
        }

        // Send 1-byte final partial slice + 100 unrelated bytes; final ack MUST release 1 byte only.
        resumed_win.record_sent(1).expect("send 1-byte tail");
        resumed_win.record_sent(100).expect("send unrelated");
        let tail_delta = resumed
            .apply_ack(4097, TOTAL_BYTES, 4097 * RATE_PER_SLICE)
            .expect("tail ack ok");

        assert_eq!(tail_delta.credit_release_bytes, 1);
        assert_eq!(tail_delta.delta_slices, 1);
        assert_eq!(tail_delta.delta_units, RATE_PER_SLICE);

        resumed_win.on_flow_ack(tail_delta.credit_release_bytes);
        assert_eq!(resumed_win.unpaid_bytes_in_flight(), 100);
        assert_eq!(resumed.cumulative_verified_bytes(), TOTAL_BYTES);
        assert_eq!(resumed.cumulative_verified_slices(), 4097);
    }
}
