//! Rail-agnostic settlement adapters (`none/v1`, `x402 upto` / `MPP session` cumulative vouchers).

use core::fmt;

use verq_core::SessionId;

use crate::MarketError;
use crate::types::SettlementRef;

/// Pluggable rail adapter invoked by the buyer session for off-chain voucher updates and net settlement.
pub trait SettlementAdapter: fmt::Debug + Send + Sync {
    /// Canonical rail identifier (e.g., `"none/v1"`, `"x402:eip155:8453:USDC"`, `"mpp:session:usd"`).
    fn rail_id(&self) -> &str;

    /// Authorizes a cumulative off-chain voucher up to `cumulative_units` without executing on-chain settlement.
    fn authorize_voucher(
        &mut self,
        session_id: SessionId,
        cumulative_units: u128,
    ) -> Result<(), MarketError>;

    /// Executes the single net settlement for `final_units` at session close.
    fn settle_session(
        &mut self,
        session_id: SessionId,
        final_units: u128,
    ) -> Result<SettlementRef, MarketError>;

    /// Total number of on-chain / rail settlement transactions executed so far.
    fn settlement_tx_count(&self) -> u64;
}

/// Free retrieval adapter (`none/v1`, `ask_rate_per_slice = 0`).
#[derive(Debug, Default, Clone)]
pub struct FreeRailAdapter {
    settled_sessions: u64,
}

impl SettlementAdapter for FreeRailAdapter {
    fn rail_id(&self) -> &str {
        "none/v1"
    }

    fn authorize_voucher(
        &mut self,
        _session_id: SessionId,
        cumulative_units: u128,
    ) -> Result<(), MarketError> {
        if cumulative_units != 0 {
            return Err(MarketError::InvalidField(
                "FreeRailAdapter cannot authorize non-zero units",
            ));
        }
        Ok(())
    }

    fn settle_session(
        &mut self,
        session_id: SessionId,
        final_units: u128,
    ) -> Result<SettlementRef, MarketError> {
        if final_units != 0 {
            return Err(MarketError::InvalidField(
                "FreeRailAdapter cannot settle non-zero units",
            ));
        }
        self.settled_sessions += 1;
        Ok(SettlementRef {
            rail: self.rail_id().to_owned(),
            reference: session_id.to_vec(),
            amount: 0,
        })
    }

    fn settlement_tx_count(&self) -> u64 {
        self.settled_sessions
    }
}

/// Funded session-voucher adapter modeling `x402 upto` or `MPP session` channels.
///
/// Accumulates off-chain vouchers per verified window (zero on-chain tx per window), enforces
/// the pre-funded `deposit_cap` (Gotcha #5), and settles **once** net at session close.
#[derive(Debug, Clone)]
pub struct SessionVoucherAdapter {
    rail: String,
    deposit_cap: u128,
    highest_voucher_units: u128,
    voucher_updates: u64,
    settlement_tx_count: u64,
}

impl SessionVoucherAdapter {
    #[must_use]
    pub fn new(rail: impl Into<String>, deposit_cap: u128) -> Self {
        Self {
            rail: rail.into(),
            deposit_cap,
            highest_voucher_units: 0,
            voucher_updates: 0,
            settlement_tx_count: 0,
        }
    }

    #[must_use]
    pub const fn deposit_cap(&self) -> u128 {
        self.deposit_cap
    }

    #[must_use]
    pub const fn highest_voucher_units(&self) -> u128 {
        self.highest_voucher_units
    }

    #[must_use]
    pub const fn voucher_updates(&self) -> u64 {
        self.voucher_updates
    }
}

impl SettlementAdapter for SessionVoucherAdapter {
    fn rail_id(&self) -> &str {
        &self.rail
    }

    fn authorize_voucher(
        &mut self,
        _session_id: SessionId,
        cumulative_units: u128,
    ) -> Result<(), MarketError> {
        if cumulative_units > self.deposit_cap {
            return Err(MarketError::DepositCapExceeded {
                cumulative_units,
                deposit_cap: self.deposit_cap,
            });
        }
        if cumulative_units < self.highest_voucher_units {
            return Err(MarketError::InvalidField(
                "cumulative voucher regression rejected",
            ));
        }
        self.highest_voucher_units = cumulative_units;
        self.voucher_updates += 1;
        Ok(())
    }

    fn settle_session(
        &mut self,
        session_id: SessionId,
        final_units: u128,
    ) -> Result<SettlementRef, MarketError> {
        if final_units > self.deposit_cap {
            return Err(MarketError::DepositCapExceeded {
                cumulative_units: final_units,
                deposit_cap: self.deposit_cap,
            });
        }
        self.settlement_tx_count += 1;

        // Deterministic settlement reference hash (models tx hash / MPP Payment-Receipt ID).
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"verq-market-v1-settlement-tx");
        hasher.update(self.rail.as_bytes());
        hasher.update(&session_id);
        hasher.update(&final_units.to_be_bytes());
        let tx_ref = hasher.finalize().as_bytes().to_vec();

        Ok(SettlementRef {
            rail: self.rail.clone(),
            reference: tx_ref,
            amount: final_units,
        })
    }

    fn settlement_tx_count(&self) -> u64 {
        self.settlement_tx_count
    }
}
