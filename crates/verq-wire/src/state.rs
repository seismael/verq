//! Pipelined AIMD credit-window controller, monotonic accounting, and 0-RTT guardrails
//! (`SPEC.md §3, §5.1`, `VERIFICATION_PLAN.md §2.2`).

use verq_core::{
    DEFAULT_CREDIT_WINDOW_STEP_BYTES, DEFAULT_INITIAL_CREDIT_WINDOW_BYTES,
    DEFAULT_MAX_CREDIT_WINDOW_BYTES, ErrorCode, MIN_CREDIT_WINDOW_FLOOR_BYTES, SLICE_QUANTUM_BYTES,
    compute_cumulative_units,
};

use crate::frames::FrameType;

/// Enforces `INV-04` (`NoZeroRttMutation`): rejects `SESSION_BIND`, `FLOW_ACK`, and
/// `CHALLENGE_PROBE` whenever the transport is still processing QUIC 0-RTT early data.
pub const fn check_0rtt_allowed(
    frame_type: FrameType,
    is_early_data_0rtt: bool,
) -> Result<(), ErrorCode> {
    if is_early_data_0rtt && frame_type.is_forbidden_in_0rtt() {
        Err(ErrorCode::ProtocolViolation)
    } else {
        Ok(())
    }
}

/// Host-side pipelined AIMD credit-window controller enforcing `INV-01` (`BoundedHostRisk`).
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

    /// Returns `true` if the host can legally transmit `slice_bytes` without breaching `INV-01`.
    #[must_use]
    pub const fn can_send(&self, slice_bytes: u64) -> bool {
        self.unpaid_bytes_in_flight.saturating_add(slice_bytes) <= self.active_window_bytes as u64
    }

    /// Records outbound bytes placed on a Data Stream; fails closed if `ActiveCreditWindow` would be exceeded.
    pub fn record_sent(&mut self, slice_bytes: u64) -> Result<(), ErrorCode> {
        if !self.can_send(slice_bytes) {
            return Err(ErrorCode::CreditExhausted);
        }
        self.unpaid_bytes_in_flight = self.unpaid_bytes_in_flight.saturating_add(slice_bytes);
        Ok(())
    }

    /// Applies a verified `FLOW_ACK` byte delta. Increases `ActiveCreditWindow` additively
    /// (`+256 KiB`, capped at `max_window_bytes`) when `acked_bytes >= 50%` of the active window.
    pub fn on_flow_ack(&mut self, acked_bytes: u64) {
        self.unpaid_bytes_in_flight = self.unpaid_bytes_in_flight.saturating_sub(acked_bytes);
        let threshold = (self.active_window_bytes as u64) / 2;
        if acked_bytes >= threshold {
            self.active_window_bytes = self
                .active_window_bytes
                .saturating_add(self.step_bytes)
                .min(self.max_window_bytes);
        }
    }

    /// Halves `ActiveCreditWindow` on timeout or partial acknowledgment (floor `64 KiB`).
    pub fn on_timeout_or_partial_ack(&mut self) {
        let halved = self.active_window_bytes / 2;
        self.active_window_bytes = halved.max(MIN_CREDIT_WINDOW_FLOOR_BYTES);
    }
}

/// Monotonic cumulative session accounting enforcing `INV-03` (`MonotonicAccounting`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionAccounting {
    ask_rate_per_slice: u128,
    cumulative_verified_slices: u64,
    cumulative_units: u128,
}

impl SessionAccounting {
    #[must_use]
    pub const fn new(ask_rate_per_slice: u128) -> Self {
        Self {
            ask_rate_per_slice,
            cumulative_verified_slices: 0,
            cumulative_units: 0,
        }
    }

    #[must_use]
    pub const fn cumulative_verified_slices(&self) -> u64 {
        self.cumulative_verified_slices
    }

    #[must_use]
    pub const fn cumulative_units(&self) -> u128 {
        self.cumulative_units
    }

    /// Validates and applies an incoming `FLOW_ACK`, returning the newly acknowledged byte delta.
    ///
    /// Rejects non-monotonic regressions or mismatched atomic unit arithmetic with `ProtocolViolation`.
    pub fn apply_ack(
        &mut self,
        new_verified_slices: u64,
        reported_cumulative_units: u128,
    ) -> Result<u64, ErrorCode> {
        if new_verified_slices < self.cumulative_verified_slices {
            return Err(ErrorCode::ProtocolViolation);
        }
        let expected_units = compute_cumulative_units(new_verified_slices, self.ask_rate_per_slice);
        if reported_cumulative_units != expected_units {
            return Err(ErrorCode::ProtocolViolation);
        }
        let delta_slices = new_verified_slices - self.cumulative_verified_slices;
        self.cumulative_verified_slices = new_verified_slices;
        self.cumulative_units = expected_units;
        Ok(delta_slices.saturating_mul(SLICE_QUANTUM_BYTES as u64))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aimd_enforces_bounded_host_risk_and_scales_to_4_mib() {
        let mut win = AimdCreditWindow::default();
        assert_eq!(win.active_window_bytes(), 262_144);

        // Sending exactly 256 KiB succeeds; 1 more byte fails closed.
        assert_eq!(win.record_sent(262_144), Ok(()));
        assert_eq!(win.record_sent(1), Err(ErrorCode::CreditExhausted));

        // Acking >= 50% scales additively by +256 KiB.
        win.on_flow_ack(131_072);
        assert_eq!(win.active_window_bytes(), 524_288);

        // Timeout halves down to floor 64 KiB.
        for _ in 0..10 {
            win.on_timeout_or_partial_ack();
        }
        assert_eq!(win.active_window_bytes(), 65_536);
    }

    #[test]
    fn monotonic_accounting_and_0rtt_ban() {
        assert_eq!(
            check_0rtt_allowed(FrameType::SessionBind, true),
            Err(ErrorCode::ProtocolViolation)
        );
        assert_eq!(
            check_0rtt_allowed(FrameType::FlowAck, true),
            Err(ErrorCode::ProtocolViolation)
        );
        assert_eq!(check_0rtt_allowed(FrameType::QuoteReq, true), Ok(()));

        let mut acct = SessionAccounting::new(100);
        assert_eq!(acct.apply_ack(16, 1600), Ok(16 * 16_384));
        // Regression rejected.
        assert_eq!(acct.apply_ack(15, 1500), Err(ErrorCode::ProtocolViolation));
        // Wrong unit math rejected.
        assert_eq!(acct.apply_ack(20, 1999), Err(ErrorCode::ProtocolViolation));
    }
}
