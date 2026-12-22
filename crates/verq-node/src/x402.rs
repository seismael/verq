//! Live Base Sepolia & Base Mainnet x402 v2 EIP-3009 payment vouchers (buyer-signed) and
//! host-side HTTP facilitator verification & settlement (`X402HostVerifier`).
//!
//! Protocol flow:
//! 1. On each verified `SliceAck`, `X402BuyerVoucherAdapter` signs an EIP-3009
//!    `TransferWithAuthorization` (`ExactEvmPayload`) for `cumulative_billable_units` using
//!    one fixed deterministic 32-byte EIP-3009 nonce per `SessionId`.
//! 2. `X402HostVerifier` verifies the secp256k1 EIP-712 signature, `to == pay_to`,
//!    `value >= required_units`, time window, and single-nonce consistency locally BEFORE
//!    releasing `AimdCreditWindow` credit (and optionally calls `POST /verify` on window 1).
//! 3. At session close (or unilaterally if the buyer ghosts mid-transfer), `X402HostVerifier`
//!    submits the highest verified voucher to `POST /verify` + `POST /settle`, embedding the
//!    returned 32-byte Ethereum tx hash into `SettlementRef`. Because every voucher in the
//!    session shares one EIP-3009 nonce, settling the final voucher permanently invalidates
//!    all earlier vouchers on-chain.

use core::fmt;
use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use tiny_keccak::{Hasher, Keccak};
use verq_core::SessionId;
use verq_market::{MarketError, SettlementAdapter, SettlementRef};

const VOUCHER_SHARDS: usize = 64;

/// Default community x402 v2 testnet facilitator endpoint.
pub const DEFAULT_FACILITATOR_URL: &str = "https://x402.org/facilitator";

/// Base Sepolia CAIP-2 / VERQ rail constants.
pub const BASE_SEPOLIA_CHAIN_ID: u64 = 84532;
pub const BASE_SEPOLIA_NETWORK: &str = "eip155:84532";
pub const BASE_SEPOLIA_RAIL: &str = "x402:eip155:84532:USDC";
pub const BASE_SEPOLIA_USDC_ASSET: &str = "0x036CbD53842c5426634e7929541eC2318f3dCF7e";
pub const BASE_SEPOLIA_USDC_NAME: &str = "USDC";

/// Base Mainnet CAIP-2 / VERQ rail constants.
pub const BASE_MAINNET_CHAIN_ID: u64 = 8453;
pub const BASE_MAINNET_NETWORK: &str = "eip155:8453";
pub const BASE_MAINNET_RAIL: &str = "x402:eip155:8453:USDC";
pub const BASE_MAINNET_USDC_ASSET: &str = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
pub const BASE_MAINNET_USDC_NAME: &str = "USD Coin";

/// Circle FiatTokenV2_2 EIP-712 domain version on Base Sepolia & Base Mainnet.
pub const USDC_EIP712_VERSION: &str = "2";

/// Default x402 authorization timeout window (10 minutes).
const DEFAULT_MAX_TIMEOUT_SECONDS: u64 = 600;

/// Clock-skew tolerance subtracted from `validAfter` (60 seconds).
const VALID_AFTER_SKEW_SECONDS: u64 = 60;

/// HTTP timeout for facilitator `/verify` and `/settle` requests.
const HTTP_TIMEOUT_SECONDS: u64 = 45;

/// DST for deriving one deterministic, unpredictable 32-byte EIP-3009 nonce per `(payer_key, session_id)`.
const DST_EIP3009_SESSION_NONCE: &[u8] = b"verq-x402-eip3009-session-nonce-v1";

/// x402 v2 `ResourceInfo` descriptor embedded in `PaymentPayload`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct X402ResourceInfo {
    pub url: String,
    pub description: String,
    pub mime_type: String,
}

/// Token EIP-712 domain hints inside `PaymentRequirements.extra`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct X402Extra {
    pub name: String,
    pub version: String,
}

/// x402 v2 `PaymentRequirements` object.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct X402PaymentRequirements {
    pub scheme: String,
    pub network: String,
    pub amount: String,
    pub asset: String,
    pub pay_to: String,
    pub max_timeout_seconds: u64,
    pub extra: X402Extra,
}

/// EIP-3009 `TransferWithAuthorization` parameters serialized inside `paymentPayload.payload.authorization`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Eip3009Authorization {
    pub from: String,
    pub to: String,
    pub value: String,
    pub valid_after: String,
    pub valid_before: String,
    pub nonce: String,
}

/// EVM `exact` scheme inner payload carried as JSON bytes in `SliceAck.payment_voucher`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ExactEvmPayload {
    pub signature: String,
    pub authorization: Eip3009Authorization,
}

/// x402 v2 `PaymentPayload` object.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct X402PaymentPayload {
    pub x402_version: u8,
    pub resource: X402ResourceInfo,
    pub accepted: X402PaymentRequirements,
    pub payload: ExactEvmPayload,
}

/// Standard x402 v2 HTTP facilitator request body for `POST /verify` and `POST /settle`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct X402SettleRequest {
    pub x402_version: u8,
    pub payment_payload: X402PaymentPayload,
    pub payment_requirements: X402PaymentRequirements,
}

/// Standard x402 v2 `POST /verify` response.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct X402VerifyResponse {
    pub is_valid: bool,
    #[serde(default)]
    pub invalid_reason: Option<String>,
    #[serde(default)]
    pub payer: Option<String>,
}

/// Standard x402 v2 `POST /settle` response.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct X402SettleResponse {
    pub success: bool,
    #[serde(default)]
    pub transaction: Option<String>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub payer: Option<String>,
    #[serde(default)]
    pub error_reason: Option<String>,
}

/// Buyer configuration for signing cumulative EIP-3009 vouchers attached to `SliceAck`.
#[derive(Clone)]
pub struct X402BuyerConfig {
    pub rail: String,
    pub network: String,
    pub chain_id: u64,
    pub asset_address: [u8; 20],
    pub token_name: String,
    pub token_version: String,
    pub pay_to: [u8; 20],
    pub deposit_cap: u128,
    pub payer_private_key: [u8; 32],
    pub max_timeout_seconds: u64,
}

impl fmt::Debug for X402BuyerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("X402BuyerConfig")
            .field("rail", &self.rail)
            .field("network", &self.network)
            .field("chain_id", &self.chain_id)
            .field("asset_address", &format_eip55_address(&self.asset_address))
            .field("pay_to", &format_eip55_address(&self.pay_to))
            .field("deposit_cap", &self.deposit_cap)
            .field("max_timeout_seconds", &self.max_timeout_seconds)
            .finish_non_exhaustive()
    }
}

impl X402BuyerConfig {
    pub fn base_sepolia(
        pay_to: [u8; 20],
        deposit_cap: u128,
        payer_private_key: [u8; 32],
    ) -> Result<Self, MarketError> {
        Self::for_rail(BASE_SEPOLIA_RAIL, pay_to, deposit_cap, payer_private_key)
    }

    pub fn for_rail(
        rail: &str,
        pay_to: [u8; 20],
        deposit_cap: u128,
        payer_private_key: [u8; 32],
    ) -> Result<Self, MarketError> {
        let (network, chain_id, asset_str, token_name) = resolve_evm_rail(rail)?;
        Ok(Self {
            rail: rail.to_owned(),
            network: network.to_owned(),
            chain_id,
            asset_address: parse_evm_address(asset_str)?,
            token_name: token_name.to_owned(),
            token_version: USDC_EIP712_VERSION.to_owned(),
            pay_to,
            deposit_cap,
            payer_private_key,
            max_timeout_seconds: DEFAULT_MAX_TIMEOUT_SECONDS,
        })
    }
}

/// Buyer-side x402 adapter producing cumulative EIP-3009 `ExactEvmPayload` vouchers on `SliceAck`.
pub struct X402BuyerVoucherAdapter {
    config: X402BuyerConfig,
    signing_key: SigningKey,
    payer_address: [u8; 20],
    highest_voucher_units: u128,
    voucher_updates: u64,
}

impl fmt::Debug for X402BuyerVoucherAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("X402BuyerVoucherAdapter")
            .field("config", &self.config)
            .field("payer_address", &format_eip55_address(&self.payer_address))
            .field("highest_voucher_units", &self.highest_voucher_units)
            .field("voucher_updates", &self.voucher_updates)
            .finish()
    }
}

impl X402BuyerVoucherAdapter {
    pub fn new(config: X402BuyerConfig) -> Result<Self, MarketError> {
        let signing_key = SigningKey::from_slice(&config.payer_private_key).map_err(|_| {
            MarketError::CryptoFailed("invalid 32-byte secp256k1 payer private key")
        })?;
        let payer_address = evm_address_from_verifying_key(signing_key.verifying_key());
        Ok(Self {
            config,
            signing_key,
            payer_address,
            highest_voucher_units: 0,
            voucher_updates: 0,
        })
    }

    #[must_use]
    pub const fn payer_address(&self) -> [u8; 20] {
        self.payer_address
    }

    #[must_use]
    pub fn payer_address_eip55(&self) -> String {
        format_eip55_address(&self.payer_address)
    }

    #[must_use]
    pub const fn voucher_updates(&self) -> u64 {
        self.voucher_updates
    }

    /// Derives the single per-session 32-byte EIP-3009 nonce (stable across crashes & `.verq.resume`).
    #[must_use]
    pub fn session_eip3009_nonce(&self, session_id: SessionId) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new_keyed(&self.config.payer_private_key);
        hasher.update(DST_EIP3009_SESSION_NONCE);
        hasher.update(&session_id);
        *hasher.finalize().as_bytes()
    }

    /// Signs an EIP-3009 `ExactEvmPayload` for `(session_id, amount)` at `now_unix_secs`.
    pub fn sign_eip3009_payload(
        &self,
        session_id: SessionId,
        amount: u128,
        now_unix_secs: u64,
    ) -> Result<ExactEvmPayload, MarketError> {
        let nonce = self.session_eip3009_nonce(session_id);
        let valid_after = now_unix_secs.saturating_sub(VALID_AFTER_SKEW_SECONDS);
        let valid_before = now_unix_secs.saturating_add(self.config.max_timeout_seconds);

        let digest = compute_eip3009_signing_digest(
            &self.config.token_name,
            &self.config.token_version,
            self.config.chain_id,
            &self.config.asset_address,
            &self.payer_address,
            &self.config.pay_to,
            amount,
            valid_after,
            valid_before,
            &nonce,
        );

        let (sig, recid) = self.signing_key.sign_prehash_recoverable(&digest);

        let mut sig_bytes = [0u8; 65];
        sig_bytes[..64].copy_from_slice(&sig.to_bytes());
        sig_bytes[64] = recid.to_byte() + 27;

        Ok(ExactEvmPayload {
            signature: format!("0x{}", hex::encode(sig_bytes)),
            authorization: Eip3009Authorization {
                from: format_eip55_address(&self.payer_address),
                to: format_eip55_address(&self.config.pay_to),
                value: amount.to_string(),
                valid_after: valid_after.to_string(),
                valid_before: valid_before.to_string(),
                nonce: format!("0x{}", hex::encode(nonce)),
            },
        })
    }
}

impl SettlementAdapter for X402BuyerVoucherAdapter {
    fn rail_id(&self) -> &str {
        &self.config.rail
    }

    fn authorize_voucher(
        &mut self,
        session_id: SessionId,
        cumulative_units: u128,
    ) -> Result<Option<Vec<u8>>, MarketError> {
        if cumulative_units > self.config.deposit_cap {
            return Err(MarketError::DepositCapExceeded {
                cumulative_units,
                deposit_cap: self.config.deposit_cap,
            });
        }
        if cumulative_units < self.highest_voucher_units {
            return Err(MarketError::InvalidField(
                "cumulative x402 voucher regression rejected",
            ));
        }
        self.highest_voucher_units = cumulative_units;
        self.voucher_updates += 1;

        if cumulative_units == 0 {
            return Ok(None);
        }

        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| {
                MarketError::SettlementFailed("system clock before UNIX_EPOCH".to_owned())
            })?
            .as_secs();
        let payload = self.sign_eip3009_payload(session_id, cumulative_units, now_secs)?;
        let bytes = serde_json::to_vec(&payload).map_err(|e| {
            MarketError::SettlementFailed(format!("failed serializing ExactEvmPayload: {e}"))
        })?;
        Ok(Some(bytes))
    }

    fn settle_session(
        &mut self,
        _session_id: SessionId,
        _final_units: u128,
    ) -> Result<SettlementRef, MarketError> {
        Err(MarketError::SettlementFailed(
            "x402 v2 settlement is host-executed via X402HostVerifier".to_owned(),
        ))
    }

    fn settlement_tx_count(&self) -> u64 {
        0
    }
}

/// Host-side configuration for verifying incoming EIP-3009 `SliceAck` vouchers and settling
/// via an x402 v2 HTTP facilitator (`POST /verify` + `POST /settle`).
#[derive(Clone)]
pub struct X402HostConfig {
    pub facilitator_url: String,
    pub bearer_token: Option<String>,
    pub rail: String,
    pub network: String,
    pub chain_id: u64,
    pub asset_address: [u8; 20],
    pub token_name: String,
    pub token_version: String,
    pub pay_to: [u8; 20],
    pub max_timeout_seconds: u64,
    /// When `true`, submits `POST /verify` on the very first voucher of a session to check
    /// payer on-chain balance before releasing the initial credit window.
    pub verify_on_first_voucher: bool,
    /// When `true`, runs `POST /verify` immediately before `POST /settle`.
    pub verify_before_settle: bool,
}

impl fmt::Debug for X402HostConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("X402HostConfig")
            .field("facilitator_url", &self.facilitator_url)
            .field("has_bearer_token", &self.bearer_token.is_some())
            .field("rail", &self.rail)
            .field("network", &self.network)
            .field("chain_id", &self.chain_id)
            .field("asset_address", &format_eip55_address(&self.asset_address))
            .field("pay_to", &format_eip55_address(&self.pay_to))
            .field("verify_on_first_voucher", &self.verify_on_first_voucher)
            .field("verify_before_settle", &self.verify_before_settle)
            .finish_non_exhaustive()
    }
}

impl X402HostConfig {
    pub fn base_sepolia(
        facilitator_url: impl Into<String>,
        pay_to: [u8; 20],
    ) -> Result<Self, MarketError> {
        Self::for_rail(BASE_SEPOLIA_RAIL, facilitator_url, pay_to)
    }

    pub fn for_rail(
        rail: &str,
        facilitator_url: impl Into<String>,
        pay_to: [u8; 20],
    ) -> Result<Self, MarketError> {
        let (network, chain_id, asset_str, token_name) = resolve_evm_rail(rail)?;
        Ok(Self {
            facilitator_url: facilitator_url.into(),
            bearer_token: None,
            rail: rail.to_owned(),
            network: network.to_owned(),
            chain_id,
            asset_address: parse_evm_address(asset_str)?,
            token_name: token_name.to_owned(),
            token_version: USDC_EIP712_VERSION.to_owned(),
            pay_to,
            max_timeout_seconds: DEFAULT_MAX_TIMEOUT_SECONDS,
            verify_on_first_voucher: false,
            verify_before_settle: true,
        })
    }
}

#[derive(Debug, Clone)]
struct StoredX402Voucher {
    payer: [u8; 20],
    nonce: [u8; 32],
    amount: u128,
    payload: ExactEvmPayload,
    remote_verified: bool,
}

#[derive(Debug, Default)]
struct VoucherShard {
    vouchers: HashMap<SessionId, StoredX402Voucher>,
}

/// Parsed and locally EIP-712 verified EIP-3009 voucher fields (before remote `/verify`).
#[derive(Debug, Clone)]
struct ParsedX402Voucher {
    payer: [u8; 20],
    nonce: [u8; 32],
    amount: u128,
    payload: ExactEvmPayload,
}

/// Async, 64-shard host-side x402 v2 voucher verifier and HTTP facilitator settler.
///
/// Uses `reqwest::Client` (`rustls`, zero blocking client or OS thread spawns) and drops
/// per-session shard locks before every network `.await`.
#[derive(Debug)]
pub struct X402HostVerifier {
    config: X402HostConfig,
    http: Client,
    shards: Box<[Mutex<VoucherShard>]>,
    settlement_tx_count: AtomicU64,
    last_tx_hash: Mutex<Option<[u8; 32]>>,
}

impl X402HostVerifier {
    pub fn new(config: X402HostConfig) -> Result<Self, MarketError> {
        let url = config.facilitator_url.trim();
        if !url.starts_with("http://") && !url.starts_with("https://") {
            return Err(MarketError::SettlementFailed(
                "facilitator_url must start with http:// or https://".to_owned(),
            ));
        }
        let http = Client::builder()
            .timeout(Duration::from_secs(HTTP_TIMEOUT_SECONDS))
            .user_agent("verq-node/0.2-x402-host")
            .build()
            .map_err(|e| MarketError::SettlementFailed(format!("HTTP client init failed: {e}")))?;

        let shards: Vec<Mutex<VoucherShard>> = (0..VOUCHER_SHARDS)
            .map(|_| Mutex::new(VoucherShard::default()))
            .collect();

        Ok(Self {
            config,
            http,
            shards: shards.into_boxed_slice(),
            settlement_tx_count: AtomicU64::new(0),
            last_tx_hash: Mutex::new(None),
        })
    }

    fn shard_for(&self, session_id: &SessionId) -> &Mutex<VoucherShard> {
        let idx = (session_id[0] as usize) & (VOUCHER_SHARDS - 1);
        &self.shards[idx]
    }

    #[must_use]
    pub fn last_tx_hash(&self) -> Option<[u8; 32]> {
        *self.last_tx_hash.lock().expect("tx hash lock")
    }

    #[must_use]
    pub fn verified_units(&self, session_id: &SessionId) -> u128 {
        self.shard_for(session_id)
            .lock()
            .expect("voucher shard lock")
            .vouchers
            .get(session_id)
            .map_or(0, |v| v.amount)
    }

    #[must_use]
    pub fn settlement_tx_count(&self) -> u64 {
        self.settlement_tx_count.load(Ordering::Relaxed)
    }

    fn build_settle_request(
        &self,
        session_id: SessionId,
        amount: u128,
        payload: ExactEvmPayload,
    ) -> X402SettleRequest {
        let requirements = X402PaymentRequirements {
            scheme: "exact".to_owned(),
            network: self.config.network.clone(),
            amount: amount.to_string(),
            asset: format_eip55_address(&self.config.asset_address),
            pay_to: format_eip55_address(&self.config.pay_to),
            max_timeout_seconds: self.config.max_timeout_seconds,
            extra: X402Extra {
                name: self.config.token_name.clone(),
                version: self.config.token_version.clone(),
            },
        };
        let payment_payload = X402PaymentPayload {
            x402_version: 2,
            resource: X402ResourceInfo {
                url: format!("verq://{}/{}", self.config.rail, hex::encode(session_id)),
                description: "VERQ verified 16 KiB bulk transfer net settlement".to_owned(),
                mime_type: "application/octet-stream".to_owned(),
            },
            accepted: requirements.clone(),
            payload,
        };
        X402SettleRequest {
            x402_version: 2,
            payment_payload,
            payment_requirements: requirements,
        }
    }

    fn parse_and_verify_local(
        &self,
        rail: &str,
        pay_to: &[u8],
        required_units: u128,
        voucher: Option<&[u8]>,
    ) -> Result<Option<ParsedX402Voucher>, MarketError> {
        if rail != self.config.rail {
            return Err(MarketError::PaymentVoucherInvalid(format!(
                "rail mismatch: expected '{}', got '{rail}'",
                self.config.rail
            )));
        }
        if pay_to != self.config.pay_to {
            return Err(MarketError::PaymentVoucherInvalid(
                "pay_to does not match host configured EVM beneficiary".to_owned(),
            ));
        }
        if required_units == 0 {
            return if voucher.is_none() {
                Ok(None)
            } else {
                Err(MarketError::PaymentVoucherInvalid(
                    "zero-unit ack must omit payment_voucher".to_owned(),
                ))
            };
        }

        let raw = voucher.ok_or_else(|| {
            MarketError::PaymentVoucherInvalid(
                "paid SliceAck missing mandatory EIP-3009 payment_voucher".to_owned(),
            )
        })?;
        let payload: ExactEvmPayload = serde_json::from_slice(raw).map_err(|e| {
            MarketError::PaymentVoucherInvalid(format!("invalid ExactEvmPayload JSON: {e}"))
        })?;

        let auth = &payload.authorization;
        let from = parse_evm_address(&auth.from).map_err(|_| {
            MarketError::PaymentVoucherInvalid("invalid authorization.from".to_owned())
        })?;
        let to = parse_evm_address(&auth.to).map_err(|_| {
            MarketError::PaymentVoucherInvalid("invalid authorization.to".to_owned())
        })?;
        if to != self.config.pay_to {
            return Err(MarketError::PaymentVoucherInvalid(
                "authorization.to does not pay host beneficiary".to_owned(),
            ));
        }

        let value = auth.value.parse::<u128>().map_err(|_| {
            MarketError::PaymentVoucherInvalid("invalid authorization.value".to_owned())
        })?;
        if value < required_units {
            return Err(MarketError::PaymentVoucherInvalid(format!(
                "EIP-3009 voucher value ({value}) < required billable units ({required_units})"
            )));
        }

        let valid_after = auth.valid_after.parse::<u64>().map_err(|_| {
            MarketError::PaymentVoucherInvalid("invalid authorization.validAfter".to_owned())
        })?;
        let valid_before = auth.valid_before.parse::<u64>().map_err(|_| {
            MarketError::PaymentVoucherInvalid("invalid authorization.validBefore".to_owned())
        })?;
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| {
                MarketError::SettlementFailed("system clock before UNIX_EPOCH".to_owned())
            })?
            .as_secs();
        if now_secs < valid_after || now_secs >= valid_before {
            return Err(MarketError::PaymentVoucherInvalid(
                "EIP-3009 voucher outside validAfter..validBefore window".to_owned(),
            ));
        }

        let nonce = parse_tx_hash(&auth.nonce).map_err(|_| {
            MarketError::PaymentVoucherInvalid("authorization.nonce must be 32 bytes".to_owned())
        })?;

        let digest = compute_eip3009_signing_digest(
            &self.config.token_name,
            &self.config.token_version,
            self.config.chain_id,
            &self.config.asset_address,
            &from,
            &to,
            value,
            valid_after,
            valid_before,
            &nonce,
        );
        let recovered = recover_eip3009_signer(&digest, &payload.signature).map_err(|e| {
            MarketError::PaymentVoucherInvalid(format!("EIP-3009 signature recovery failed: {e}"))
        })?;
        if recovered != from {
            return Err(MarketError::PaymentVoucherInvalid(
                "EIP-3009 recovered signer does not match authorization.from".to_owned(),
            ));
        }

        Ok(Some(ParsedX402Voucher {
            payer: from,
            nonce,
            amount: value,
            payload,
        }))
    }

    /// Verifies an incoming `SliceAck` EIP-3009 voucher asynchronously without holding any
    /// shard lock across network I/O.
    pub async fn verify_voucher_async(
        &self,
        session_id: SessionId,
        rail: &str,
        pay_to: &[u8],
        required_units: u128,
        voucher: Option<&[u8]>,
    ) -> Result<(), MarketError> {
        let Some(parsed) = self.parse_and_verify_local(rail, pay_to, required_units, voucher)?
        else {
            return Ok(());
        };

        let already_remote_verified = {
            let guard = self
                .shard_for(&session_id)
                .lock()
                .expect("voucher shard lock");
            if let Some(prev) = guard.vouchers.get(&session_id) {
                if prev.payer != parsed.payer {
                    return Err(MarketError::PaymentVoucherInvalid(
                        "EIP-3009 payer address changed mid-session".to_owned(),
                    ));
                }
                if prev.nonce != parsed.nonce {
                    return Err(MarketError::PaymentVoucherInvalid(
                        "EIP-3009 session nonce changed mid-session (single-nonce replacement required)"
                            .to_owned(),
                    ));
                }
                if parsed.amount < prev.amount {
                    return Err(MarketError::PaymentVoucherInvalid(
                        "EIP-3009 voucher value regressed below previous verified voucher"
                            .to_owned(),
                    ));
                }
                prev.remote_verified
            } else {
                false
            }
        }; // Shard lock dropped before any .await.

        let needs_remote_verify = self.config.verify_on_first_voucher && !already_remote_verified;
        if needs_remote_verify {
            let verify_req =
                self.build_settle_request(session_id, parsed.amount, parsed.payload.clone());
            self.post_verify_async(&verify_req).await?;
        }

        let mut guard = self
            .shard_for(&session_id)
            .lock()
            .expect("voucher shard lock");
        if let Some(prev) = guard.vouchers.get(&session_id)
            && (prev.payer != parsed.payer
                || prev.nonce != parsed.nonce
                || parsed.amount < prev.amount)
        {
            return Err(MarketError::PaymentVoucherInvalid(
                "concurrent EIP-3009 voucher conflict".to_owned(),
            ));
        }

        let remote_verified = needs_remote_verify
            || guard
                .vouchers
                .get(&session_id)
                .is_some_and(|v| v.remote_verified);
        guard.vouchers.insert(
            session_id,
            StoredX402Voucher {
                payer: parsed.payer,
                nonce: parsed.nonce,
                amount: parsed.amount,
                payload: parsed.payload,
                remote_verified,
            },
        );
        Ok(())
    }

    /// Settles the highest verified EIP-3009 voucher for `session_id` asynchronously without
    /// holding any shard lock across facilitator HTTP calls.
    pub async fn settle_session_async(
        &self,
        session_id: SessionId,
        rail: &str,
        pay_to: &[u8],
    ) -> Result<SettlementRef, MarketError> {
        if rail != self.config.rail || pay_to != self.config.pay_to {
            return Err(MarketError::SettlementFailed(
                "settle_session rail or pay_to mismatch".to_owned(),
            ));
        }

        let stored = {
            let guard = self
                .shard_for(&session_id)
                .lock()
                .expect("voucher shard lock");
            guard.vouchers.get(&session_id).cloned().ok_or_else(|| {
                MarketError::SettlementFailed(
                    "no verified EIP-3009 voucher stored for session_id".to_owned(),
                )
            })?
        }; // Shard lock dropped before HTTP /verify and /settle.

        if stored.amount == 0 {
            return Err(MarketError::SettlementFailed(
                "EIP-3009 on-chain USDC settlement requires amount > 0".to_owned(),
            ));
        }

        let settle_req =
            self.build_settle_request(session_id, stored.amount, stored.payload.clone());
        if self.config.verify_before_settle {
            self.post_verify_async(&settle_req)
                .await
                .map_err(|e| MarketError::SettlementFailed(e.to_string()))?;
        }
        let settle_resp = self.post_settle_async(&settle_req).await?;

        if !settle_resp.success {
            let reason = settle_resp
                .error_reason
                .unwrap_or_else(|| "unknown_settlement_failure".to_owned());
            let tx_hint = settle_resp
                .transaction
                .map(|t| format!(" (pending tx: {t})"))
                .unwrap_or_default();
            return Err(MarketError::SettlementFailed(format!(
                "facilitator rejected settlement: {reason}{tx_hint}"
            )));
        }

        if let Some(ref resp_net) = settle_resp.network
            && resp_net != &self.config.network
        {
            return Err(MarketError::SettlementFailed(format!(
                "facilitator settled on unexpected network '{resp_net}' (expected '{}')",
                self.config.network
            )));
        }

        let tx_hex = settle_resp.transaction.ok_or_else(|| {
            MarketError::SettlementFailed(
                "facilitator returned success=true without transaction hash".to_owned(),
            )
        })?;
        let tx_hash = parse_tx_hash(&tx_hex)?;

        self.settlement_tx_count.fetch_add(1, Ordering::Relaxed);
        *self.last_tx_hash.lock().expect("tx hash lock") = Some(tx_hash);

        Ok(SettlementRef {
            rail: self.config.rail.clone(),
            reference: tx_hash.to_vec(),
            amount: stored.amount,
        })
    }

    async fn post_verify_async(&self, payload: &X402SettleRequest) -> Result<(), MarketError> {
        let base_url = self.config.facilitator_url.trim_end_matches('/');
        let verify_url = format!("{base_url}/verify");
        let mut req = self.http.post(&verify_url).json(payload);
        if let Some(tok) = self.config.bearer_token.as_deref() {
            req = req.bearer_auth(tok);
        }
        let resp = req.send().await.map_err(|e| {
            MarketError::PaymentVoucherInvalid(format!("POST {verify_url} transport error: {e}"))
        })?;
        let status = resp.status();
        let body = resp.text().await.map_err(|e| {
            MarketError::PaymentVoucherInvalid(format!("failed reading /verify body: {e}"))
        })?;
        if !status.is_success() {
            return Err(MarketError::PaymentVoucherInvalid(format!(
                "POST {verify_url} returned HTTP {status}: {body}"
            )));
        }
        let parsed: X402VerifyResponse = serde_json::from_str(&body).map_err(|e| {
            MarketError::PaymentVoucherInvalid(format!("invalid /verify JSON ({e}): {body}"))
        })?;
        if !parsed.is_valid {
            return Err(MarketError::PaymentVoucherInvalid(format!(
                "facilitator /verify returned isValid=false: {}",
                parsed
                    .invalid_reason
                    .unwrap_or_else(|| "unspecified".to_owned())
            )));
        }
        Ok(())
    }

    async fn post_settle_async(
        &self,
        payload: &X402SettleRequest,
    ) -> Result<X402SettleResponse, MarketError> {
        let base_url = self.config.facilitator_url.trim_end_matches('/');
        let settle_url = format!("{base_url}/settle");
        let mut req = self.http.post(&settle_url).json(payload);
        if let Some(tok) = self.config.bearer_token.as_deref() {
            req = req.bearer_auth(tok);
        }
        let resp = req.send().await.map_err(|e| {
            MarketError::SettlementFailed(format!("POST {settle_url} transport error: {e}"))
        })?;
        let status = resp.status();
        let body = resp.text().await.map_err(|e| {
            MarketError::SettlementFailed(format!("failed reading /settle body: {e}"))
        })?;
        if !status.is_success() {
            return Err(MarketError::SettlementFailed(format!(
                "POST {settle_url} returned HTTP {status}: {body}"
            )));
        }
        serde_json::from_str::<X402SettleResponse>(&body).map_err(|e| {
            MarketError::SettlementFailed(format!("invalid /settle JSON response ({e}): {body}"))
        })
    }
}

fn resolve_evm_rail(
    rail: &str,
) -> Result<(&'static str, u64, &'static str, &'static str), MarketError> {
    match rail {
        BASE_SEPOLIA_RAIL => Ok((
            BASE_SEPOLIA_NETWORK,
            BASE_SEPOLIA_CHAIN_ID,
            BASE_SEPOLIA_USDC_ASSET,
            BASE_SEPOLIA_USDC_NAME,
        )),
        BASE_MAINNET_RAIL => Ok((
            BASE_MAINNET_NETWORK,
            BASE_MAINNET_CHAIN_ID,
            BASE_MAINNET_USDC_ASSET,
            BASE_MAINNET_USDC_NAME,
        )),
        other => Err(MarketError::SettlementFailed(format!(
            "unsupported x402 EVM rail '{other}' (expected '{BASE_SEPOLIA_RAIL}' or '{BASE_MAINNET_RAIL}')"
        ))),
    }
}

/// Computes the exact EIP-712 digest for EIP-3009 `TransferWithAuthorization`.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn compute_eip3009_signing_digest(
    token_name: &str,
    token_version: &str,
    chain_id: u64,
    verifying_contract: &[u8; 20],
    from: &[u8; 20],
    to: &[u8; 20],
    value: u128,
    valid_after: u64,
    valid_before: u64,
    nonce: &[u8; 32],
) -> [u8; 32] {
    let domain_typehash = keccak256(
        b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)",
    );
    let name_hash = keccak256(token_name.as_bytes());
    let version_hash = keccak256(token_version.as_bytes());

    let mut domain_enc = [0u8; 160];
    domain_enc[0..32].copy_from_slice(&domain_typehash);
    domain_enc[32..64].copy_from_slice(&name_hash);
    domain_enc[64..96].copy_from_slice(&version_hash);
    domain_enc[120..128].copy_from_slice(&chain_id.to_be_bytes());
    domain_enc[140..160].copy_from_slice(verifying_contract);
    let domain_separator = keccak256(&domain_enc);

    let transfer_typehash = keccak256(
        b"TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)",
    );

    let mut struct_enc = [0u8; 224];
    struct_enc[0..32].copy_from_slice(&transfer_typehash);
    struct_enc[44..64].copy_from_slice(from);
    struct_enc[76..96].copy_from_slice(to);
    struct_enc[112..128].copy_from_slice(&value.to_be_bytes());
    struct_enc[152..160].copy_from_slice(&valid_after.to_be_bytes());
    struct_enc[184..192].copy_from_slice(&valid_before.to_be_bytes());
    struct_enc[192..224].copy_from_slice(nonce);
    let struct_hash = keccak256(&struct_enc);

    let mut preimage = [0u8; 66];
    preimage[0] = 0x19;
    preimage[1] = 0x01;
    preimage[2..34].copy_from_slice(&domain_separator);
    preimage[34..66].copy_from_slice(&struct_hash);
    keccak256(&preimage)
}

/// Cryptographically recovers the 20-byte EVM signer address from a 65-byte EIP-3009 signature.
pub fn recover_eip3009_signer(
    digest: &[u8; 32],
    signature_hex: &str,
) -> Result<[u8; 20], MarketError> {
    let raw = hex::decode(
        signature_hex
            .trim()
            .strip_prefix("0x")
            .unwrap_or(signature_hex.trim()),
    )
    .map_err(|_| MarketError::CryptoFailed("invalid hex in EIP-3009 signature"))?;
    if raw.len() != 65 {
        return Err(MarketError::CryptoFailed(
            "EIP-3009 signature must be 65 bytes",
        ));
    }
    let sig = Signature::from_slice(&raw[..64])
        .map_err(|_| MarketError::CryptoFailed("invalid secp256k1 signature bytes"))?;
    let v = raw[64];
    let recid_byte = match v {
        0 | 1 => v,
        27 | 28 => v - 27,
        _ => {
            return Err(MarketError::CryptoFailed(
                "invalid EIP-3009 recovery byte v",
            ));
        }
    };
    let recid = RecoveryId::try_from(recid_byte)
        .map_err(|_| MarketError::CryptoFailed("invalid secp256k1 RecoveryId"))?;
    let vk = VerifyingKey::recover_from_prehash(digest, &sig, recid)
        .map_err(|_| MarketError::CryptoFailed("secp256k1 public key recovery failed"))?;
    Ok(evm_address_from_verifying_key(&vk))
}

/// Parses a 20-byte EVM address from a `0x`-prefixed or raw 40-char hex string.
pub fn parse_evm_address(input: &str) -> Result<[u8; 20], MarketError> {
    let stripped = input.trim().strip_prefix("0x").unwrap_or(input.trim());
    let decoded =
        hex::decode(stripped).map_err(|_| MarketError::InvalidField("invalid hex EVM address"))?;
    decoded
        .try_into()
        .map_err(|_| MarketError::InvalidField("EVM address must be exactly 20 bytes"))
}

/// Parses a 32-byte Ethereum transaction hash from a `0x`-prefixed or raw 64-char hex string.
pub fn parse_tx_hash(input: &str) -> Result<[u8; 32], MarketError> {
    let stripped = input.trim().strip_prefix("0x").unwrap_or(input.trim());
    let decoded = hex::decode(stripped)
        .map_err(|_| MarketError::SettlementFailed(format!("invalid tx hash hex: {input}")))?;
    decoded.try_into().map_err(|_| {
        MarketError::SettlementFailed(format!(
            "facilitator transaction hash must be 32 bytes, got '{input}'"
        ))
    })
}

/// Formats a 20-byte EVM address using EIP-55 mixed-case checksum encoding (`0x...`).
#[must_use]
pub fn format_eip55_address(addr: &[u8; 20]) -> String {
    let lower = hex::encode(addr);
    let hash = keccak256(lower.as_bytes());
    let mut out = String::with_capacity(42);
    out.push_str("0x");

    for (idx, ch) in lower.chars().enumerate() {
        let nibble = if idx % 2 == 0 {
            hash[idx / 2] >> 4
        } else {
            hash[idx / 2] & 0x0F
        };
        if ch.is_ascii_alphabetic() && nibble >= 8 {
            out.push(ch.to_ascii_uppercase());
        } else {
            out.push(ch);
        }
    }
    out
}

fn evm_address_from_verifying_key(vk: &VerifyingKey) -> [u8; 20] {
    let uncompressed = vk.to_sec1_point(false);
    let bytes = uncompressed.as_bytes();
    let hash = keccak256(&bytes[1..65]);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&hash[12..32]);
    addr
}

fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    hasher.update(data);
    let mut out = [0u8; 32];
    hasher.finalize(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eip55_checksum_matches_official_base_sepolia_usdc_contract() {
        let addr = parse_evm_address(BASE_SEPOLIA_USDC_ASSET).expect("parse base sepolia usdc");
        assert_eq!(format_eip55_address(&addr), BASE_SEPOLIA_USDC_ASSET);
    }

    #[tokio::test]
    async fn buyer_eip3009_voucher_verifies_on_host_and_rejects_underpayment() {
        let pay_to =
            parse_evm_address("0x209693Bc6afc0C5328bA36FaF03C514EF312287C").expect("payTo");
        let mut buyer = X402BuyerVoucherAdapter::new(
            X402BuyerConfig::base_sepolia(pay_to, 10_000, [0x42; 32]).expect("buyer cfg"),
        )
        .expect("buyer adapter");
        let host = X402HostVerifier::new(
            X402HostConfig::base_sepolia(DEFAULT_FACILITATOR_URL, pay_to).expect("host cfg"),
        )
        .expect("host verifier");

        let sid = [0xAA; 16];
        let v1 = buyer
            .authorize_voucher(sid, 1_600)
            .expect("v1")
            .expect("voucher bytes");
        host.verify_voucher_async(sid, BASE_SEPOLIA_RAIL, &pay_to, 1_600, Some(&v1))
            .await
            .expect("host verifies v1");
        assert_eq!(host.verified_units(&sid), 1_600);

        // Underpaying voucher for 3,200 required units MUST fail closed.
        assert!(matches!(
            host.verify_voucher_async(sid, BASE_SEPOLIA_RAIL, &pay_to, 3_200, Some(&v1))
                .await,
            Err(MarketError::PaymentVoucherInvalid(_))
        ));

        // Higher cumulative voucher with same deterministic session nonce replaces v1 cleanly.
        let v2 = buyer
            .authorize_voucher(sid, 3_200)
            .expect("v2")
            .expect("voucher bytes");
        host.verify_voucher_async(sid, BASE_SEPOLIA_RAIL, &pay_to, 3_200, Some(&v2))
            .await
            .expect("host verifies v2");
        assert_eq!(host.verified_units(&sid), 3_200);
    }
}
