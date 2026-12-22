//! Live Base Sepolia (and Base Mainnet) x402 v2 HTTP facilitator settlement adapter.
//!
//! Implements `verq_market::SettlementAdapter` using gasless EIP-3009 `TransferWithAuthorization`
//! EIP-712 signatures (`k256` secp256k1 + `tiny-keccak`) submitted to an x402 v2 facilitator's
//! `POST /verify` and `POST /settle` endpoints, embedding the live 32-byte Ethereum transaction
//! hash directly into `ReceiptBody.settlement_ref.reference`.

use core::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use tiny_keccak::{Hasher, Keccak};
use verq_core::SessionId;
use verq_market::{MarketError, SettlementAdapter, SettlementRef};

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

/// Default x402 authorization timeout window (5 minutes).
const DEFAULT_MAX_TIMEOUT_SECONDS: u64 = 300;

/// Clock-skew tolerance subtracted from `validAfter` (60 seconds).
const VALID_AFTER_SKEW_SECONDS: u64 = 60;

/// HTTP timeout for facilitator `/verify` and `/settle` requests.
const HTTP_TIMEOUT_SECONDS: u64 = 45;

/// Configuration for `X402FacilitatorAdapter`.
#[derive(Clone)]
pub struct X402FacilitatorConfig {
    /// Base URL of the x402 v2 facilitator (e.g., `https://x402.org/facilitator`
    /// or `https://api.cdp.coinbase.com/platform/v2/x402`).
    pub facilitator_url: String,
    /// Optional Bearer token sent in `Authorization: Bearer <token>`.
    pub bearer_token: Option<String>,
    /// Canonical VERQ rail ID (e.g., `"x402:eip155:84532:USDC"`).
    pub rail: String,
    /// CAIP-2 EVM network ID (e.g., `"eip155:84532"`).
    pub network: String,
    /// EVM chain ID (e.g., `84532` for Base Sepolia).
    pub chain_id: u64,
    /// ERC-20 / EIP-3009 USDC contract address (20 bytes).
    pub asset_address: [u8; 20],
    /// EIP-712 token domain `name` (`"USDC"` on Base Sepolia, `"USD Coin"` on Base Mainnet).
    pub token_name: String,
    /// EIP-712 token domain `version` (`"2"`).
    pub token_version: String,
    /// Host beneficiary EVM address (20 bytes).
    pub pay_to: [u8; 20],
    /// Maximum cumulative atomic USDC units (`10^-6` USDC) allowed for this transfer.
    pub deposit_cap: u128,
    /// Buyer secp256k1 private key (32 bytes) funding the Base Sepolia USDC payment.
    pub payer_private_key: [u8; 32],
    /// EIP-3009 authorization lifetime in seconds (`validBefore = now + max_timeout_seconds`).
    pub max_timeout_seconds: u64,
    /// Whether to invoke `POST /verify` before `POST /settle`.
    pub verify_before_settle: bool,
}

impl fmt::Debug for X402FacilitatorConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("X402FacilitatorConfig")
            .field("facilitator_url", &self.facilitator_url)
            .field("has_bearer_token", &self.bearer_token.is_some())
            .field("rail", &self.rail)
            .field("network", &self.network)
            .field("chain_id", &self.chain_id)
            .field("asset_address", &format_eip55_address(&self.asset_address))
            .field("token_name", &self.token_name)
            .field("token_version", &self.token_version)
            .field("pay_to", &format_eip55_address(&self.pay_to))
            .field("deposit_cap", &self.deposit_cap)
            .field("max_timeout_seconds", &self.max_timeout_seconds)
            .field("verify_before_settle", &self.verify_before_settle)
            .finish_non_exhaustive()
    }
}

impl X402FacilitatorConfig {
    /// Builds a Base Sepolia (`eip155:84532`) USDC configuration with official Circle defaults.
    pub fn base_sepolia(
        facilitator_url: impl Into<String>,
        pay_to: [u8; 20],
        deposit_cap: u128,
        payer_private_key: [u8; 32],
    ) -> Result<Self, MarketError> {
        let asset_address = parse_evm_address(BASE_SEPOLIA_USDC_ASSET)?;
        Ok(Self {
            facilitator_url: facilitator_url.into(),
            bearer_token: None,
            rail: BASE_SEPOLIA_RAIL.to_owned(),
            network: BASE_SEPOLIA_NETWORK.to_owned(),
            chain_id: BASE_SEPOLIA_CHAIN_ID,
            asset_address,
            token_name: BASE_SEPOLIA_USDC_NAME.to_owned(),
            token_version: USDC_EIP712_VERSION.to_owned(),
            pay_to,
            deposit_cap,
            payer_private_key,
            max_timeout_seconds: DEFAULT_MAX_TIMEOUT_SECONDS,
            verify_before_settle: true,
        })
    }

    /// Resolves defaults from a canonical VERQ `x402:eip155:<chainId>:USDC` rail identifier.
    pub fn for_rail(
        rail: &str,
        facilitator_url: impl Into<String>,
        pay_to: [u8; 20],
        deposit_cap: u128,
        payer_private_key: [u8; 32],
    ) -> Result<Self, MarketError> {
        match rail {
            BASE_SEPOLIA_RAIL => {
                Self::base_sepolia(facilitator_url, pay_to, deposit_cap, payer_private_key)
            }
            BASE_MAINNET_RAIL => {
                let asset_address = parse_evm_address(BASE_MAINNET_USDC_ASSET)?;
                Ok(Self {
                    facilitator_url: facilitator_url.into(),
                    bearer_token: None,
                    rail: BASE_MAINNET_RAIL.to_owned(),
                    network: BASE_MAINNET_NETWORK.to_owned(),
                    chain_id: BASE_MAINNET_CHAIN_ID,
                    asset_address,
                    token_name: BASE_MAINNET_USDC_NAME.to_owned(),
                    token_version: USDC_EIP712_VERSION.to_owned(),
                    pay_to,
                    deposit_cap,
                    payer_private_key,
                    max_timeout_seconds: DEFAULT_MAX_TIMEOUT_SECONDS,
                    verify_before_settle: true,
                })
            }
            other => Err(MarketError::SettlementFailed(format!(
                "unsupported x402 EVM rail '{other}' (expected '{BASE_SEPOLIA_RAIL}' or '{BASE_MAINNET_RAIL}')"
            ))),
        }
    }
}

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

/// x402 v2 `PaymentRequirements` object (used in both `paymentRequirements` and `paymentPayload.accepted`).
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

/// EVM `exact` scheme inner payload (`signature` + `authorization`).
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

/// Live x402 v2 HTTP facilitator adapter implementing `verq_market::SettlementAdapter`.
pub struct X402FacilitatorAdapter {
    config: X402FacilitatorConfig,
    signing_key: SigningKey,
    payer_address: [u8; 20],
    highest_voucher_units: u128,
    voucher_updates: u64,
    settlement_tx_count: u64,
    last_tx_hash: Option<[u8; 32]>,
}

impl fmt::Debug for X402FacilitatorAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("X402FacilitatorAdapter")
            .field("config", &self.config)
            .field("payer_address", &format_eip55_address(&self.payer_address))
            .field("highest_voucher_units", &self.highest_voucher_units)
            .field("voucher_updates", &self.voucher_updates)
            .field("settlement_tx_count", &self.settlement_tx_count)
            .field(
                "last_tx_hash",
                &self.last_tx_hash.map(|h| format!("0x{}", hex::encode(h))),
            )
            .finish()
    }
}

impl X402FacilitatorAdapter {
    /// Initializes a live x402 v2 HTTP facilitator adapter from `config`.
    pub fn new(config: X402FacilitatorConfig) -> Result<Self, MarketError> {
        let url = config.facilitator_url.trim();
        if !url.starts_with("http://") && !url.starts_with("https://") {
            return Err(MarketError::SettlementFailed(
                "facilitator_url must start with http:// or https://".to_owned(),
            ));
        }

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
            settlement_tx_count: 0,
            last_tx_hash: None,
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

    #[must_use]
    pub const fn last_tx_hash(&self) -> Option<[u8; 32]> {
        self.last_tx_hash
    }

    /// Builds and EIP-712 signs a single x402 v2 `exact` EIP-3009 settlement envelope for `amount`.
    pub fn build_signed_settle_request(
        &self,
        session_id: SessionId,
        amount: u128,
        now_unix_secs: u64,
        nonce: [u8; 32],
    ) -> Result<X402SettleRequest, MarketError> {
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

        let authorization = Eip3009Authorization {
            from: format_eip55_address(&self.payer_address),
            to: format_eip55_address(&self.config.pay_to),
            value: amount.to_string(),
            valid_after: valid_after.to_string(),
            valid_before: valid_before.to_string(),
            nonce: format!("0x{}", hex::encode(nonce)),
        };

        let payment_payload = X402PaymentPayload {
            x402_version: 2,
            resource: X402ResourceInfo {
                url: format!("verq://{}/{}", self.config.rail, hex::encode(session_id)),
                description: "VERQ verified 16 KiB bulk transfer net settlement".to_owned(),
                mime_type: "application/octet-stream".to_owned(),
            },
            accepted: requirements.clone(),
            payload: ExactEvmPayload {
                signature: format!("0x{}", hex::encode(sig_bytes)),
                authorization,
            },
        };

        Ok(X402SettleRequest {
            x402_version: 2,
            payment_payload,
            payment_requirements: requirements,
        })
    }
}

impl SettlementAdapter for X402FacilitatorAdapter {
    fn rail_id(&self) -> &str {
        &self.config.rail
    }

    fn authorize_voucher(
        &mut self,
        _session_id: SessionId,
        cumulative_units: u128,
    ) -> Result<(), MarketError> {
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
        Ok(())
    }

    fn settle_session(
        &mut self,
        session_id: SessionId,
        final_units: u128,
    ) -> Result<SettlementRef, MarketError> {
        if final_units > self.config.deposit_cap {
            return Err(MarketError::DepositCapExceeded {
                cumulative_units: final_units,
                deposit_cap: self.config.deposit_cap,
            });
        }
        if final_units == 0 {
            return Err(MarketError::SettlementFailed(
                "EIP-3009 on-chain USDC settlement requires final_units > 0".to_owned(),
            ));
        }

        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| {
                MarketError::SettlementFailed("system clock before UNIX_EPOCH".to_owned())
            })?
            .as_secs();
        let mut nonce = [0u8; 32];
        getrandom::getrandom(&mut nonce)
            .map_err(|e| MarketError::SettlementFailed(format!("OS RNG error: {e}")))?;

        let settle_req =
            self.build_signed_settle_request(session_id, final_units, now_secs, nonce)?;
        let base_url = self.config.facilitator_url.trim_end_matches('/').to_owned();
        let bearer = self.config.bearer_token.clone();
        let verify_first = self.config.verify_before_settle;
        let expected_network = self.config.network.clone();

        // Execute blocking HTTP calls on a clean OS thread so calling from inside `tokio::main`
        // or single-threaded `#[tokio::test]` never triggers reqwest's runtime-drop panic.
        let settle_resp = std::thread::spawn(move || {
            execute_facilitator_http(&base_url, bearer.as_deref(), verify_first, &settle_req)
        })
        .join()
        .map_err(|_| {
            MarketError::SettlementFailed("x402 HTTP facilitator thread panicked".to_owned())
        })??;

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
            && resp_net != &expected_network
        {
            return Err(MarketError::SettlementFailed(format!(
                "facilitator settled on unexpected network '{resp_net}' (expected '{expected_network}')"
            )));
        }

        let tx_hex = settle_resp.transaction.ok_or_else(|| {
            MarketError::SettlementFailed(
                "facilitator returned success=true without transaction hash".to_owned(),
            )
        })?;
        let tx_hash = parse_tx_hash(&tx_hex)?;

        self.settlement_tx_count += 1;
        self.last_tx_hash = Some(tx_hash);

        Ok(SettlementRef {
            rail: self.config.rail.clone(),
            reference: tx_hash.to_vec(),
            amount: final_units,
        })
    }

    fn settlement_tx_count(&self) -> u64 {
        self.settlement_tx_count
    }
}

fn execute_facilitator_http(
    base_url: &str,
    bearer_token: Option<&str>,
    verify_first: bool,
    payload: &X402SettleRequest,
) -> Result<X402SettleResponse, MarketError> {
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(HTTP_TIMEOUT_SECONDS))
        .build()
        .map_err(|e| MarketError::SettlementFailed(format!("HTTP client init failed: {e}")))?;

    if verify_first {
        let verify_url = format!("{base_url}/verify");
        let mut req = client.post(&verify_url).json(payload);
        if let Some(tok) = bearer_token {
            req = req.bearer_auth(tok);
        }
        let resp = req.send().map_err(|e| {
            MarketError::SettlementFailed(format!("POST {verify_url} transport error: {e}"))
        })?;
        let status = resp.status();
        let body = resp.text().map_err(|e| {
            MarketError::SettlementFailed(format!("failed reading /verify body: {e}"))
        })?;
        if !status.is_success() {
            return Err(MarketError::SettlementFailed(format!(
                "POST {verify_url} returned HTTP {status}: {body}"
            )));
        }
        let parsed: X402VerifyResponse = serde_json::from_str(&body).map_err(|e| {
            MarketError::SettlementFailed(format!("invalid /verify JSON response ({e}): {body}"))
        })?;
        if !parsed.is_valid {
            return Err(MarketError::SettlementFailed(format!(
                "facilitator /verify returned isValid=false: {}",
                parsed
                    .invalid_reason
                    .unwrap_or_else(|| "unspecified".to_owned())
            )));
        }
    }

    let settle_url = format!("{base_url}/settle");
    let mut req = client.post(&settle_url).json(payload);
    if let Some(tok) = bearer_token {
        req = req.bearer_auth(tok);
    }
    let resp = req.send().map_err(|e| {
        MarketError::SettlementFailed(format!("POST {settle_url} transport error: {e}"))
    })?;
    let status = resp.status();
    let body = resp
        .text()
        .map_err(|e| MarketError::SettlementFailed(format!("failed reading /settle body: {e}")))?;
    if !status.is_success() {
        return Err(MarketError::SettlementFailed(format!(
            "POST {settle_url} returned HTTP {status}: {body}"
        )));
    }
    serde_json::from_str::<X402SettleResponse>(&body).map_err(|e| {
        MarketError::SettlementFailed(format!("invalid /settle JSON response ({e}): {body}"))
    })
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

    #[test]
    fn eip3009_signature_recovers_exact_payer_address() {
        let pay_to =
            parse_evm_address("0x209693Bc6afc0C5328bA36FaF03C514EF312287C").expect("payTo");
        let cfg = X402FacilitatorConfig::base_sepolia(
            DEFAULT_FACILITATOR_URL,
            pay_to,
            1_000_000,
            [0x42; 32],
        )
        .expect("config");
        let adapter = X402FacilitatorAdapter::new(cfg).expect("adapter");

        let nonce = [0x99; 32];
        let req = adapter
            .build_signed_settle_request([0xAA; 16], 3_250, 1_766_400_000, nonce)
            .expect("sign");

        assert_eq!(req.x402_version, 2);
        assert_eq!(req.payment_payload.x402_version, 2);
        assert_eq!(req.payment_payload.accepted, req.payment_requirements);
        assert_eq!(req.payment_requirements.network, BASE_SEPOLIA_NETWORK);
        assert_eq!(req.payment_requirements.asset, BASE_SEPOLIA_USDC_ASSET);
        assert_eq!(req.payment_requirements.extra.name, BASE_SEPOLIA_USDC_NAME);
        assert_eq!(req.payment_requirements.extra.version, USDC_EIP712_VERSION);

        let auth = &req.payment_payload.payload.authorization;
        let digest = compute_eip3009_signing_digest(
            BASE_SEPOLIA_USDC_NAME,
            USDC_EIP712_VERSION,
            BASE_SEPOLIA_CHAIN_ID,
            &parse_evm_address(BASE_SEPOLIA_USDC_ASSET).expect("asset"),
            &parse_evm_address(&auth.from).expect("from"),
            &parse_evm_address(&auth.to).expect("to"),
            auth.value.parse::<u128>().expect("value"),
            auth.valid_after.parse::<u64>().expect("validAfter"),
            auth.valid_before.parse::<u64>().expect("validBefore"),
            &nonce,
        );

        let recovered = recover_eip3009_signer(&digest, &req.payment_payload.payload.signature)
            .expect("recover signer");
        assert_eq!(recovered, adapter.payer_address());
    }
}
