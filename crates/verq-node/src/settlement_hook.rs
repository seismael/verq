//! Local/testnet signed voucher buyer adapter (`TestnetSettlementHook`) and matching host
//! verifier (`TestnetHostVerifier`), using the canonical 112-byte Ed25519 voucher format.

use verq_core::SessionId;
use verq_market::{
    HostVoucherVerifier, MarketError, SessionVoucherAdapter, SettlementAdapter, SettlementRef,
    SignedVoucherHostVerifier,
};

/// Buyer-side cumulative Ed25519 session-voucher adapter emitting 112-byte vouchers on `SliceAck`.
#[derive(Debug)]
pub struct TestnetSettlementHook {
    inner: SessionVoucherAdapter,
}

impl TestnetSettlementHook {
    #[must_use]
    pub fn new(
        rail: impl Into<String>,
        pay_to: Vec<u8>,
        deposit_cap: u128,
        voucher_signer_seed: [u8; 32],
    ) -> Self {
        Self {
            inner: SessionVoucherAdapter::new(rail, pay_to, deposit_cap, voucher_signer_seed),
        }
    }

    #[must_use]
    pub fn verifying_key_bytes(&self) -> [u8; 32] {
        self.inner.verifying_key_bytes()
    }

    #[must_use]
    pub const fn voucher_updates(&self) -> u64 {
        self.inner.voucher_updates()
    }

    #[must_use]
    pub const fn highest_voucher_units(&self) -> u128 {
        self.inner.highest_voucher_units()
    }
}

impl SettlementAdapter for TestnetSettlementHook {
    fn rail_id(&self) -> &str {
        self.inner.rail_id()
    }

    fn authorize_voucher(
        &mut self,
        session_id: SessionId,
        cumulative_units: u128,
    ) -> Result<Option<Vec<u8>>, MarketError> {
        self.inner.authorize_voucher(session_id, cumulative_units)
    }

    fn settle_session(
        &mut self,
        session_id: SessionId,
        final_units: u128,
    ) -> Result<SettlementRef, MarketError> {
        self.inner.settle_session(session_id, final_units)
    }

    fn settlement_tx_count(&self) -> u64 {
        self.inner.settlement_tx_count()
    }
}

/// Host-side verifier paired with `TestnetSettlementHook` (verifies every 112-byte Ed25519
/// cumulative voucher before releasing credit, with optional `VERQ_TESTNET_SETTLEMENT_TX`
/// override on settlement).
#[derive(Debug, Default)]
pub struct TestnetHostVerifier {
    inner: SignedVoucherHostVerifier,
    external_tx_override: Option<Vec<u8>>,
}

impl TestnetHostVerifier {
    #[must_use]
    pub fn new() -> Self {
        let external_tx_override = std::env::var("VERQ_TESTNET_SETTLEMENT_TX")
            .ok()
            .and_then(|v| {
                let t = v.trim();
                if t.is_empty() {
                    None
                } else {
                    Some(t.as_bytes().to_vec())
                }
            });
        Self {
            inner: SignedVoucherHostVerifier::new(),
            external_tx_override,
        }
    }
}

impl HostVoucherVerifier for TestnetHostVerifier {
    fn verify_voucher(
        &mut self,
        session_id: SessionId,
        rail: &str,
        pay_to: &[u8],
        required_units: u128,
        voucher: Option<&[u8]>,
    ) -> Result<(), MarketError> {
        self.inner
            .verify_voucher(session_id, rail, pay_to, required_units, voucher)
    }

    fn verified_units(&self, session_id: &SessionId) -> u128 {
        self.inner.verified_units(session_id)
    }

    fn settle_session(
        &mut self,
        session_id: SessionId,
        rail: &str,
        pay_to: &[u8],
    ) -> Result<SettlementRef, MarketError> {
        let mut settled = self.inner.settle_session(session_id, rail, pay_to)?;
        if let Some(ref tx_override) = self.external_tx_override {
            settled.reference = tx_override.clone();
        }
        Ok(settled)
    }

    fn settlement_tx_count(&self) -> u64 {
        self.inner.settlement_tx_count()
    }
}
