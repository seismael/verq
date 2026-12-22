//! Testnet settlement hook implementing `verq_market::SettlementAdapter` for `x402 upto`
//! (`x402:eip155:84532:USDC` Base Sepolia / `x402:eip155:421614:USDC` Arbitrum Sepolia)
//! and `MPP` streaming session vouchers.

use core::fmt;

use ed25519_dalek::{Signer, SigningKey};
use verq_core::SessionId;
use verq_market::{MarketError, SettlementAdapter, SettlementRef};

const DST_TESTNET_VOUCHER: &[u8] = b"verq-market-v1-testnet-voucher";

/// Settlement execution mode for `TestnetSettlementHook`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettlementMode {
    /// Deterministic local testnet voucher signing (offline CI & local cluster runs).
    LocalSignedVoucher,
    /// Records an externally settled testnet transaction hash or x402 `PAYMENT-RESPONSE`
    /// receipt reference (e.g., Base Sepolia `0x...` tx hash passed via `VERQ_TESTNET_SETTLEMENT_TX`).
    ExternalTestnetTx(Vec<u8>),
}

/// Cumulative session-voucher adapter executing **one** net settlement at session close.
pub struct TestnetSettlementHook {
    rail: String,
    pay_to: Vec<u8>,
    deposit_cap: u128,
    highest_voucher_units: u128,
    voucher_updates: u64,
    settlement_tx_count: u64,
    signer: SigningKey,
    mode: SettlementMode,
    last_voucher_signature: Option<[u8; 64]>,
}

impl fmt::Debug for TestnetSettlementHook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TestnetSettlementHook")
            .field("rail", &self.rail)
            .field("deposit_cap", &self.deposit_cap)
            .field("highest_voucher_units", &self.highest_voucher_units)
            .field("voucher_updates", &self.voucher_updates)
            .field("settlement_tx_count", &self.settlement_tx_count)
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
}

impl TestnetSettlementHook {
    /// Creates a new testnet voucher adapter. Automatically picks up `VERQ_TESTNET_SETTLEMENT_TX`
    /// from the environment when present; otherwise signs deterministic local testnet vouchers.
    #[must_use]
    pub fn new(
        rail: impl Into<String>,
        pay_to: Vec<u8>,
        deposit_cap: u128,
        voucher_signer_seed: [u8; 32],
    ) -> Self {
        let mode = match std::env::var("VERQ_TESTNET_SETTLEMENT_TX") {
            Ok(tx) if !tx.trim().is_empty() => {
                SettlementMode::ExternalTestnetTx(tx.trim().as_bytes().to_vec())
            }
            _ => SettlementMode::LocalSignedVoucher,
        };
        Self {
            rail: rail.into(),
            pay_to,
            deposit_cap,
            highest_voucher_units: 0,
            voucher_updates: 0,
            settlement_tx_count: 0,
            signer: SigningKey::from_bytes(&voucher_signer_seed),
            mode,
            last_voucher_signature: None,
        }
    }

    #[must_use]
    pub const fn voucher_updates(&self) -> u64 {
        self.voucher_updates
    }

    #[must_use]
    pub const fn highest_voucher_units(&self) -> u128 {
        self.highest_voucher_units
    }

    #[must_use]
    pub const fn last_voucher_signature(&self) -> Option<[u8; 64]> {
        self.last_voucher_signature
    }

    fn sign_voucher_bytes(&self, session_id: SessionId, cumulative_units: u128) -> [u8; 64] {
        let mut preimage = Vec::with_capacity(
            DST_TESTNET_VOUCHER.len() + self.rail.len() + self.pay_to.len() + 32,
        );
        preimage.extend_from_slice(DST_TESTNET_VOUCHER);
        preimage.extend_from_slice(self.rail.as_bytes());
        preimage.extend_from_slice(&self.pay_to);
        preimage.extend_from_slice(&session_id);
        preimage.extend_from_slice(&cumulative_units.to_be_bytes());
        self.signer.sign(&preimage).to_bytes()
    }
}

impl SettlementAdapter for TestnetSettlementHook {
    fn rail_id(&self) -> &str {
        &self.rail
    }

    fn authorize_voucher(
        &mut self,
        session_id: SessionId,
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
                "cumulative testnet voucher regression rejected",
            ));
        }
        self.last_voucher_signature = Some(self.sign_voucher_bytes(session_id, cumulative_units));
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

        let reference = match &self.mode {
            SettlementMode::ExternalTestnetTx(tx_bytes) => tx_bytes.clone(),
            SettlementMode::LocalSignedVoucher => {
                let sig = self.sign_voucher_bytes(session_id, final_units);
                self.last_voucher_signature = Some(sig);
                let mut hasher = blake3::Hasher::new();
                hasher.update(b"verq-testnet-settlement-ref");
                hasher.update(self.rail.as_bytes());
                hasher.update(&session_id);
                hasher.update(&final_units.to_be_bytes());
                hasher.update(&sig);
                hasher.finalize().as_bytes().to_vec()
            }
        };

        Ok(SettlementRef {
            rail: self.rail.clone(),
            reference,
            amount: final_units,
        })
    }

    fn settlement_tx_count(&self) -> u64 {
        self.settlement_tx_count
    }
}
