//! Rail-agnostic buyer (`SettlementAdapter`) and host (`HostVoucherVerifier`) payment traits,
//! plus free-rail and Ed25519-signed cumulative session-voucher implementations.

use core::fmt;
use std::collections::HashMap;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use verq_core::SessionId;

use crate::MarketError;
use crate::types::SettlementRef;

/// Domain Separation Tag for Ed25519 signed session vouchers (`SessionVoucherAdapter` <-> `SignedVoucherHostVerifier`).
pub const DST_SESSION_VOUCHER: &[u8] = b"verq-market-v1-session-voucher";

/// Buyer-side rail adapter generating cumulative payment vouchers attached to `SliceAck`.
pub trait SettlementAdapter: fmt::Debug + Send + Sync {
    /// Canonical rail identifier (e.g., `"none/v1"`, `"x402:eip155:84532:USDC"`, `"mpp:session:usd"`).
    fn rail_id(&self) -> &str;

    /// Authorizes a cumulative off-chain voucher up to `cumulative_units`.
    ///
    /// Returns `Ok(None)` for free rails (`cumulative_units == 0`) and `Ok(Some(voucher_bytes))`
    /// for paid rails (`cumulative_units > 0`), which MUST be attached to `SliceAck.payment_voucher`.
    fn authorize_voucher(
        &mut self,
        session_id: SessionId,
        cumulative_units: u128,
    ) -> Result<Option<Vec<u8>>, MarketError>;

    /// Executes net settlement for `final_units` when buyer-side settlement is used directly.
    fn settle_session(
        &mut self,
        session_id: SessionId,
        final_units: u128,
    ) -> Result<SettlementRef, MarketError>;

    /// Total number of on-chain / rail settlement transactions executed by this adapter.
    fn settlement_tx_count(&self) -> u64;
}

/// Host-side payment verifier & settler gating `AimdCreditWindow` credit release on `SliceAck`.
pub trait HostVoucherVerifier: fmt::Debug + Send + Sync {
    /// Cryptographically verifies `voucher` attached to `SliceAck` before the host releases credit.
    ///
    /// MUST fail closed if:
    /// - `required_units > 0` and `voucher` is `None`,
    /// - `required_units == 0` and `voucher` is `Some(_)`,
    /// - the voucher signature, rail, `pay_to`, or authorized amount (`< required_units`) is invalid.
    fn verify_voucher(
        &mut self,
        session_id: SessionId,
        rail: &str,
        pay_to: &[u8],
        required_units: u128,
        voucher: Option<&[u8]>,
    ) -> Result<(), MarketError>;

    /// Returns the highest cryptographically verified cumulative units recorded for `session_id`.
    fn verified_units(&self, session_id: &SessionId) -> u128;

    /// Settles the highest verified voucher stored for `session_id` (callable at clean close OR
    /// unilaterally by the host if the buyer disconnects mid-transfer).
    fn settle_session(
        &mut self,
        session_id: SessionId,
        rail: &str,
        pay_to: &[u8],
    ) -> Result<SettlementRef, MarketError>;

    /// Total number of net settlement transactions executed by this host verifier.
    fn settlement_tx_count(&self) -> u64;
}

/// Free retrieval buyer adapter (`none/v1`, `ask_rate = 0`).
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
    ) -> Result<Option<Vec<u8>>, MarketError> {
        if cumulative_units != 0 {
            return Err(MarketError::InvalidField(
                "FreeRailAdapter cannot authorize non-zero units",
            ));
        }
        Ok(None)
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

/// Free retrieval host verifier (`ask_rate = 0`): rejects any non-zero units or unexpected voucher bytes.
#[derive(Debug, Default, Clone)]
pub struct FreeHostVerifier {
    settled_sessions: u64,
}

impl HostVoucherVerifier for FreeHostVerifier {
    fn verify_voucher(
        &mut self,
        _session_id: SessionId,
        _rail: &str,
        _pay_to: &[u8],
        required_units: u128,
        voucher: Option<&[u8]>,
    ) -> Result<(), MarketError> {
        if required_units != 0 {
            return Err(MarketError::PaymentVoucherInvalid(
                "FreeHostVerifier cannot accept paid non-zero units".to_owned(),
            ));
        }
        if voucher.is_some() {
            return Err(MarketError::PaymentVoucherInvalid(
                "free rail SliceAck must omit payment_voucher".to_owned(),
            ));
        }
        Ok(())
    }

    fn verified_units(&self, _session_id: &SessionId) -> u128 {
        0
    }

    fn settle_session(
        &mut self,
        session_id: SessionId,
        rail: &str,
        _pay_to: &[u8],
    ) -> Result<SettlementRef, MarketError> {
        self.settled_sessions += 1;
        Ok(SettlementRef {
            rail: rail.to_owned(),
            reference: session_id.to_vec(),
            amount: 0,
        })
    }

    fn settlement_tx_count(&self) -> u64 {
        self.settled_sessions
    }
}

/// Buyer-side signed session-voucher adapter (Ed25519 cumulative vouchers for reference tests & local rails).
///
/// Voucher wire format (`112` bytes):
/// `buyer_voucher_pubkey (32 B) || u128_be(cumulative_units) (16 B) || ed25519_sig (64 B)`
/// where `ed25519_sig` signs `DST_SESSION_VOUCHER || rail || pay_to || session_id || u128_be(cumulative_units)`.
pub struct SessionVoucherAdapter {
    rail: String,
    pay_to: Vec<u8>,
    deposit_cap: u128,
    signing_key: SigningKey,
    highest_voucher_units: u128,
    voucher_updates: u64,
    settlement_tx_count: u64,
}

impl fmt::Debug for SessionVoucherAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionVoucherAdapter")
            .field("rail", &self.rail)
            .field("deposit_cap", &self.deposit_cap)
            .field("highest_voucher_units", &self.highest_voucher_units)
            .field("voucher_updates", &self.voucher_updates)
            .field("settlement_tx_count", &self.settlement_tx_count)
            .finish_non_exhaustive()
    }
}

impl SessionVoucherAdapter {
    #[must_use]
    pub fn new(
        rail: impl Into<String>,
        pay_to: Vec<u8>,
        deposit_cap: u128,
        signer_seed: [u8; 32],
    ) -> Self {
        Self {
            rail: rail.into(),
            pay_to,
            deposit_cap,
            signing_key: SigningKey::from_bytes(&signer_seed),
            highest_voucher_units: 0,
            voucher_updates: 0,
            settlement_tx_count: 0,
        }
    }

    #[must_use]
    pub fn verifying_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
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

    fn sign_voucher(&self, session_id: SessionId, cumulative_units: u128) -> Vec<u8> {
        let preimage =
            build_voucher_preimage(&self.rail, &self.pay_to, session_id, cumulative_units);
        let sig = self.signing_key.sign(&preimage).to_bytes();
        let mut out = Vec::with_capacity(112);
        out.extend_from_slice(&self.verifying_key_bytes());
        out.extend_from_slice(&cumulative_units.to_be_bytes());
        out.extend_from_slice(&sig);
        out
    }
}

impl SettlementAdapter for SessionVoucherAdapter {
    fn rail_id(&self) -> &str {
        &self.rail
    }

    fn authorize_voucher(
        &mut self,
        session_id: SessionId,
        cumulative_units: u128,
    ) -> Result<Option<Vec<u8>>, MarketError> {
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
        if cumulative_units == 0 {
            Ok(None)
        } else {
            Ok(Some(self.sign_voucher(session_id, cumulative_units)))
        }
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
        let voucher_bytes = if final_units == 0 {
            Vec::new()
        } else {
            self.sign_voucher(session_id, final_units)
        };
        Ok(SettlementRef {
            rail: self.rail.clone(),
            reference: deterministic_settlement_ref(
                &self.rail,
                session_id,
                final_units,
                &voucher_bytes,
            ),
            amount: final_units,
        })
    }

    fn settlement_tx_count(&self) -> u64 {
        self.settlement_tx_count
    }
}

#[derive(Debug, Clone)]
struct StoredSignedVoucher {
    payer_pubkey: [u8; 32],
    amount: u128,
    raw_voucher: Vec<u8>,
}

/// Host-side verifier for `SessionVoucherAdapter`'s Ed25519 cumulative vouchers.
///
/// Enforces signature validity, exact `rail` and `pay_to` binding, monotonic `payer_pubkey`
/// consistency per `SessionId`, and `amount >= required_units` before releasing host credit.
#[derive(Debug, Default, Clone)]
pub struct SignedVoucherHostVerifier {
    expected_payer_pubkey: Option<[u8; 32]>,
    latest_vouchers: HashMap<SessionId, StoredSignedVoucher>,
    settlement_tx_count: u64,
}

impl SignedVoucherHostVerifier {
    /// Creates a verifier accepting any valid buyer Ed25519 voucher key (locked on first voucher per session).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a verifier pinned to one expected buyer voucher public key.
    #[must_use]
    pub fn pinned_to_payer(payer_pubkey: [u8; 32]) -> Self {
        Self {
            expected_payer_pubkey: Some(payer_pubkey),
            latest_vouchers: HashMap::new(),
            settlement_tx_count: 0,
        }
    }
}

impl HostVoucherVerifier for SignedVoucherHostVerifier {
    fn verify_voucher(
        &mut self,
        session_id: SessionId,
        rail: &str,
        pay_to: &[u8],
        required_units: u128,
        voucher: Option<&[u8]>,
    ) -> Result<(), MarketError> {
        if required_units == 0 {
            return if voucher.is_none() {
                Ok(())
            } else {
                Err(MarketError::PaymentVoucherInvalid(
                    "zero-unit ack must omit payment_voucher".to_owned(),
                ))
            };
        }

        let raw = voucher.ok_or_else(|| {
            MarketError::PaymentVoucherInvalid(
                "paid SliceAck missing mandatory payment_voucher".to_owned(),
            )
        })?;
        if raw.len() != 112 {
            return Err(MarketError::PaymentVoucherInvalid(format!(
                "signed voucher must be 112 bytes, got {}",
                raw.len()
            )));
        }

        let payer_pubkey: [u8; 32] = raw[0..32].try_into().expect("32 bytes");
        let amount = u128::from_be_bytes(raw[32..48].try_into().expect("16 bytes"));
        let sig_bytes: [u8; 64] = raw[48..112].try_into().expect("64 bytes");

        if let Some(pinned) = self.expected_payer_pubkey
            && payer_pubkey != pinned
        {
            return Err(MarketError::PaymentVoucherInvalid(
                "voucher payer public key does not match pinned key".to_owned(),
            ));
        }

        if let Some(prev) = self.latest_vouchers.get(&session_id) {
            if prev.payer_pubkey != payer_pubkey {
                return Err(MarketError::PaymentVoucherInvalid(
                    "voucher payer key changed mid-session".to_owned(),
                ));
            }
            if amount < prev.amount {
                return Err(MarketError::PaymentVoucherInvalid(
                    "voucher amount regressed below previous verified voucher".to_owned(),
                ));
            }
        }

        if amount < required_units {
            return Err(MarketError::PaymentVoucherInvalid(format!(
                "voucher amount ({amount}) < required billable units ({required_units})"
            )));
        }

        let vk = VerifyingKey::from_bytes(&payer_pubkey).map_err(|_| {
            MarketError::PaymentVoucherInvalid("invalid Ed25519 payer key in voucher".to_owned())
        })?;
        let sig = Signature::from_bytes(&sig_bytes);
        let preimage = build_voucher_preimage(rail, pay_to, session_id, amount);
        vk.verify_strict(&preimage, &sig).map_err(|_| {
            MarketError::PaymentVoucherInvalid("voucher Ed25519 signature invalid".to_owned())
        })?;

        self.latest_vouchers.insert(
            session_id,
            StoredSignedVoucher {
                payer_pubkey,
                amount,
                raw_voucher: raw.to_vec(),
            },
        );
        Ok(())
    }

    fn verified_units(&self, session_id: &SessionId) -> u128 {
        self.latest_vouchers.get(session_id).map_or(0, |v| v.amount)
    }

    fn settle_session(
        &mut self,
        session_id: SessionId,
        rail: &str,
        _pay_to: &[u8],
    ) -> Result<SettlementRef, MarketError> {
        let stored = self.latest_vouchers.get(&session_id).ok_or_else(|| {
            MarketError::SettlementFailed("no verified voucher stored for session_id".to_owned())
        })?;
        self.settlement_tx_count += 1;
        Ok(SettlementRef {
            rail: rail.to_owned(),
            reference: deterministic_settlement_ref(
                rail,
                session_id,
                stored.amount,
                &stored.raw_voucher,
            ),
            amount: stored.amount,
        })
    }

    fn settlement_tx_count(&self) -> u64 {
        self.settlement_tx_count
    }
}

fn build_voucher_preimage(
    rail: &str,
    pay_to: &[u8],
    session_id: SessionId,
    cumulative_units: u128,
) -> Vec<u8> {
    let mut preimage =
        Vec::with_capacity(DST_SESSION_VOUCHER.len() + rail.len() + pay_to.len() + 36);
    preimage.extend_from_slice(DST_SESSION_VOUCHER);
    preimage.extend_from_slice(&(rail.len() as u16).to_be_bytes());
    preimage.extend_from_slice(rail.as_bytes());
    preimage.extend_from_slice(&(pay_to.len() as u16).to_be_bytes());
    preimage.extend_from_slice(pay_to);
    preimage.extend_from_slice(&session_id);
    preimage.extend_from_slice(&cumulative_units.to_be_bytes());
    preimage
}

fn deterministic_settlement_ref(
    rail: &str,
    session_id: SessionId,
    amount: u128,
    voucher_bytes: &[u8],
) -> Vec<u8> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"verq-market-v1-settlement-tx");
    hasher.update(rail.as_bytes());
    hasher.update(&session_id);
    hasher.update(&amount.to_be_bytes());
    hasher.update(voucher_bytes);
    hasher.finalize().as_bytes().to_vec()
}
