//! Security-hardened Host & Buyer transfer sessions backed by native 16 KiB BLAKE3 `bao-tree`
//! proofs (`iroh_blobs::Hash`) and `verq_core::accounting`.
//!
//! Security invariants enforced:
//! 1. `QuoteBody.total_bytes` is signed and matched against `BaoContent::total_bytes()`.
//! 2. `RangeRequest` binds `session_id`, `buyer_nonce`, and TLS-authenticated `buyer_key_id`.
//! 3. `SliceAck` MAC covers `buyer_nonce` + all cumulative counters; host credit is released
//!    **only** after `HostVoucherVerifier::verify_voucher` succeeds (atomic rollback on failure).
//! 4. `HostSession::validate_and_countersign_receipt` verifies every `ReceiptBody` field,
//!    host-settled `SettlementRef`, and strict `buyer_ack_sig` before countersigning `host_sig`.

use verq_core::accounting::{AimdCreditWindow, SessionAccounting, VerifiedAckDelta};
use verq_core::{
    Digest32, KeyId, MAX_UNACKED_RETRIES_PER_WINDOW, Nonce16, SLICE_QUANTUM_BYTES, SessionId,
    compute_scaled_cumulative_units,
};

use crate::MarketError;
use crate::bao::{BaoContent, root_bytes_from_content_id, verify_and_decode_slice_range};
use crate::crypto::{
    ED25519_ALG_ID, Ed25519Identity, ExpectedSessionReceipt, compute_slice_ack_mac, derive_key_id,
    validate_receipt_against_session,
};
use crate::settlement::{HostVoucherVerifier, SettlementAdapter};
use crate::types::{ByteRange, Quote, RangeRequest, Receipt, ReceiptBody, SettlementRef, SliceAck};

/// Validated `bao-tree` encoded slice range delivered in response to a `RangeRequest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaoRangeBatch {
    pub start_slice: u64,
    pub slice_count: u64,
    pub encoded_bao: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BoundSessionPeer {
    session_id: SessionId,
    buyer_nonce: Nonce16,
    buyer_key_id: KeyId,
    buyer_pubkey: [u8; 32],
    initial_start_byte: u64,
}

/// Host-side transfer session enforcing authenticated peer binding, payment-gated credit release,
/// persistent reconnect debt, and strict receipt validation prior to countersigning.
#[derive(Debug)]
pub struct HostSession {
    quote: Quote,
    selected_rail: String,
    pay_to: Vec<u8>,
    content: BaoContent,
    tls_exporter_secret: [u8; 32],
    credit_window: AimdCreditWindow,
    accounting: SessionAccounting,
    bound_peer: Option<BoundSessionPeer>,
    highest_sent_slice: u64,
    unacked_retry_count: u32,
    total_bytes_sent: u64,
    last_ack_delta: Option<VerifiedAckDelta>,
    last_ack_mac: Option<Digest32>,
    settled_ref: Option<SettlementRef>,
}

impl HostSession {
    /// Initializes a new host session bound to `quote`, `content`, `selected_rail`, and TLS exporter.
    pub fn new(
        quote: Quote,
        content: BaoContent,
        selected_rail: impl Into<String>,
        tls_exporter_secret: [u8; 32],
    ) -> Result<Self, MarketError> {
        quote.body.validate()?;
        if content.content_id() != quote.body.content_id {
            return Err(MarketError::InvalidField(
                "BaoContent ContentId does not match Quote",
            ));
        }
        if content.total_bytes() != quote.body.total_bytes {
            return Err(MarketError::InvalidField(
                "BaoContent total_bytes does not match signed Quote.total_bytes",
            ));
        }
        let selected_rail = selected_rail.into();
        let offer = quote
            .body
            .find_offer(&selected_rail)
            .ok_or(MarketError::InvalidField("selected_rail not in Quote"))?;
        let pay_to = offer.pay_to.clone();

        let credit_window = AimdCreditWindow::new(
            quote.body.credit_window.initial_bytes,
            quote.body.credit_window.max_bytes,
        );
        let accounting =
            SessionAccounting::new_scaled(offer.ask_rate_per_slice, offer.rate_unit_slices)?;

        Ok(Self {
            quote,
            selected_rail,
            pay_to,
            content,
            tls_exporter_secret,
            credit_window,
            accounting,
            bound_peer: None,
            highest_sent_slice: 0,
            unacked_retry_count: 0,
            total_bytes_sent: 0,
            last_ack_delta: None,
            last_ack_mac: None,
            settled_ref: None,
        })
    }

    /// Rebinds only `tls_exporter_secret` after a hard connection drop + reconnect.
    ///
    /// Preserves `credit_window` (including `unpaid_bytes_in_flight`), `bound_peer`,
    /// `highest_sent_slice`, `unacked_retry_count`, and `SessionAccounting`.
    pub fn on_reconnect(&mut self, new_tls_exporter_secret: [u8; 32]) {
        self.tls_exporter_secret = new_tls_exporter_secret;
    }

    #[must_use]
    pub const fn credit_window(&self) -> &AimdCreditWindow {
        &self.credit_window
    }

    #[must_use]
    pub const fn accounting(&self) -> &SessionAccounting {
        &self.accounting
    }

    #[must_use]
    pub const fn highest_sent_slice(&self) -> u64 {
        self.highest_sent_slice
    }

    #[must_use]
    pub const fn unacked_retry_count(&self) -> u32 {
        self.unacked_retry_count
    }

    #[must_use]
    pub const fn total_bytes_sent(&self) -> u64 {
        self.total_bytes_sent
    }

    #[must_use]
    pub const fn last_ack_delta(&self) -> Option<VerifiedAckDelta> {
        self.last_ack_delta
    }

    #[must_use]
    pub fn settled_ref(&self) -> Option<&SettlementRef> {
        self.settled_ref.as_ref()
    }

    /// Validates `RangeRequest` against the authenticated peer public key (`conn.remote_id()`),
    /// locks `(session_id, buyer_nonce, buyer_key_id, buyer_pubkey)` on first request, and
    /// enforces persistent credit bounds and bounded unacked retries.
    pub fn accept_range_request(
        &mut self,
        req: &RangeRequest,
        authenticated_buyer_pubkey: &[u8; 32],
    ) -> Result<BaoRangeBatch, MarketError> {
        if req.quote_id != self.quote.body.quote_id
            || req.content_id != self.quote.body.content_id
            || req.selected_rail != self.selected_rail
        {
            return Err(MarketError::InvalidField(
                "RangeRequest does not match active Quote/rail",
            ));
        }

        let expected_buyer_key_id = derive_key_id(ED25519_ALG_ID, authenticated_buyer_pubkey);
        if req.buyer_key_id != expected_buyer_key_id {
            return Err(MarketError::CryptoFailed(
                "RangeRequest.buyer_key_id does not match authenticated TLS peer identity",
            ));
        }

        let total_slices = self.content.total_slices();
        let end_slice = req
            .start_slice
            .checked_add(req.slice_count)
            .ok_or(MarketError::InvalidField("RangeRequest slice overflow"))?;
        if req.slice_count == 0 || end_slice > total_slices {
            return Err(MarketError::InvalidField(
                "RangeRequest slice range out of bounds",
            ));
        }

        if let Some(bound) = self.bound_peer {
            if req.session_id != bound.session_id {
                return Err(MarketError::InvalidField(
                    "RangeRequest session_id mismatch",
                ));
            }
            if req.buyer_nonce != bound.buyer_nonce {
                return Err(MarketError::InvalidField(
                    "RangeRequest buyer_nonce changed mid-session",
                ));
            }
            if req.buyer_key_id != bound.buyer_key_id
                || authenticated_buyer_pubkey != &bound.buyer_pubkey
            {
                return Err(MarketError::CryptoFailed(
                    "RangeRequest buyer identity changed mid-session",
                ));
            }
        } else {
            let initial_start_byte = req
                .start_slice
                .checked_mul(SLICE_QUANTUM_BYTES as u64)
                .ok_or(MarketError::InvalidField(
                    "start_slice byte offset overflow",
                ))?;
            self.bound_peer = Some(BoundSessionPeer {
                session_id: req.session_id,
                buyer_nonce: req.buyer_nonce,
                buyer_key_id: req.buyer_key_id,
                buyer_pubkey: *authenticated_buyer_pubkey,
                initial_start_byte,
            });
        }

        let acked_slice = self.accounting.cumulative_verified_slices();
        if req.start_slice < acked_slice {
            return Err(MarketError::InvalidField(
                "RangeRequest start_slice already acknowledged",
            ));
        }

        if req.start_slice < self.highest_sent_slice {
            if self.unacked_retry_count >= MAX_UNACKED_RETRIES_PER_WINDOW {
                return Err(MarketError::CreditLimitExceeded {
                    requested_bytes: self
                        .content
                        .exact_bytes_for_slice_range(req.start_slice, req.slice_count)?,
                    available_bytes: 0,
                });
            }
            self.unacked_retry_count += 1;
        }

        let new_start = req.start_slice.max(self.highest_sent_slice);
        let new_bytes = if end_slice > new_start {
            self.content
                .exact_bytes_for_slice_range(new_start, end_slice - new_start)?
        } else {
            0
        };

        if new_bytes > 0 {
            let available = self.credit_window.available_credit_bytes();
            if self.credit_window.record_sent(new_bytes).is_err() {
                return Err(MarketError::CreditLimitExceeded {
                    requested_bytes: new_bytes,
                    available_bytes: available,
                });
            }
            self.highest_sent_slice = self.highest_sent_slice.max(end_slice);
            self.total_bytes_sent = self.total_bytes_sent.saturating_add(new_bytes);
        }

        let encoded_bao = self
            .content
            .encode_slice_range(req.start_slice, req.slice_count)?;
        Ok(BaoRangeBatch {
            start_slice: req.start_slice,
            slice_count: req.slice_count,
            encoded_bao,
        })
    }

    /// Validates an incoming cumulative `SliceAck`:
    /// 1. Checks session binding & TLS-exporter MAC covering `buyer_nonce` + all cumulative counters.
    /// 2. Stages the monotonic accounting delta without mutating state yet.
    /// 3. Cryptographically verifies `ack.payment_voucher` via `verifier`.
    /// 4. Only after voucher verification passes, commits accounting and releases credit.
    pub fn accept_slice_ack(
        &mut self,
        ack: &SliceAck,
        verifier: &mut dyn HostVoucherVerifier,
    ) -> Result<VerifiedAckDelta, MarketError> {
        ack.validate()?;
        let bound = self.bound_peer.ok_or(MarketError::InvalidField(
            "SliceAck received before any authenticated RangeRequest",
        ))?;
        if ack.session_id != bound.session_id || ack.content_id != self.quote.body.content_id {
            return Err(MarketError::InvalidField(
                "SliceAck session_id or ContentId mismatch",
            ));
        }

        let expected_mac = compute_slice_ack_mac(
            &self.tls_exporter_secret,
            &ack.session_id,
            &ack.content_id,
            &bound.buyer_nonce,
            ack.cumulative_verified_slices,
            ack.cumulative_verified_bytes,
            ack.cumulative_billable_units,
        );
        if !ct_eq_32(&expected_mac, &ack.session_binding_mac) {
            return Err(MarketError::CryptoFailed(
                "SliceAck session_binding_mac verification failed",
            ));
        }

        // Stage accounting update first so voucher rejection leaves host state untouched.
        let mut staged_accounting = self.accounting.clone();
        let delta = staged_accounting.apply_ack(
            ack.cumulative_verified_slices,
            ack.cumulative_verified_bytes,
            ack.cumulative_billable_units,
        )?;

        verifier.verify_voucher(
            ack.session_id,
            &self.selected_rail,
            &self.pay_to,
            ack.cumulative_billable_units,
            ack.payment_voucher.as_deref(),
        )?;

        self.accounting = staged_accounting;
        if delta.delta_slices > 0 {
            self.unacked_retry_count = 0;
        }
        self.credit_window.on_flow_ack(delta.credit_release_bytes);
        self.last_ack_delta = Some(delta);
        self.last_ack_mac = Some(ack.session_binding_mac);
        Ok(delta)
    }

    /// Executes host-authoritative net settlement using the highest verified voucher stored in `verifier`.
    ///
    /// Callable both on clean transfer completion AND unilaterally if the buyer ghosts mid-transfer.
    pub fn settle_session(
        &mut self,
        verifier: &mut dyn HostVoucherVerifier,
    ) -> Result<SettlementRef, MarketError> {
        let bound = self.bound_peer.ok_or(MarketError::SettlementFailed(
            "cannot settle session with no bound peer".to_owned(),
        ))?;
        if self.accounting.cumulative_verified_slices() == 0 {
            return Err(MarketError::SettlementFailed(
                "cannot settle session with zero verified slices".to_owned(),
            ));
        }
        if let Some(existing) = &self.settled_ref {
            return Ok(existing.clone());
        }
        let settled =
            verifier.settle_session(bound.session_id, &self.selected_rail, &self.pay_to)?;
        if settled.rail != self.selected_rail
            || settled.amount != self.accounting.cumulative_units()
        {
            return Err(MarketError::SettlementFailed(
                "host verifier settled unexpected rail or amount".to_owned(),
            ));
        }
        self.settled_ref = Some(settled.clone());
        Ok(settled)
    }

    /// Strictly validates a buyer-signed `Receipt` against every host session invariant and
    /// countersigns `host_sig` only if all checks pass.
    pub fn validate_and_countersign_receipt(
        &self,
        host_id: &Ed25519Identity,
        receipt: &mut Receipt,
    ) -> Result<(), MarketError> {
        let bound = self.bound_peer.ok_or(MarketError::ReceiptValidationFailed(
            "unknown session: no authenticated RangeRequest recorded",
        ))?;
        let last_mac = self
            .last_ack_mac
            .as_ref()
            .ok_or(MarketError::ReceiptValidationFailed(
                "no verified SliceAck recorded for session",
            ))?;
        let settled = self
            .settled_ref
            .as_ref()
            .ok_or(MarketError::ReceiptValidationFailed(
                "session has not been settled by host yet",
            ))?;

        let verified_bytes = self.accounting.cumulative_verified_bytes();
        let expected = ExpectedSessionReceipt {
            session_id: &bound.session_id,
            buyer_nonce: &bound.buyer_nonce,
            buyer_pubkey: &bound.buyer_pubkey,
            expected_verified_slices: self.accounting.cumulative_verified_slices(),
            expected_verified_bytes: verified_bytes,
            expected_verified_range: ByteRange {
                start: bound.initial_start_byte,
                end: bound.initial_start_byte.saturating_add(verified_bytes),
            },
            expected_session_binding_mac: last_mac,
            expected_settlement_ref: settled,
        };

        validate_receipt_against_session(
            &self.quote,
            receipt,
            &host_id.public_key_bytes(),
            &expected,
        )?;
        host_id.countersign_receipt_as_host(receipt)
    }
}

/// Buyer-side transfer session enforcing verify-before-ack, signed `Quote.total_bytes`,
/// `buyer_nonce`-bound `SliceAck` MACs, and exact slice-boundary resume.
#[derive(Debug)]
pub struct BuyerSession {
    quote: Quote,
    initial_start_byte: u64,
    selected_rail: String,
    session_id: SessionId,
    buyer_nonce: Nonce16,
    buyer_key_id: KeyId,
    tls_exporter_secret: [u8; 32],
    credit_window: AimdCreditWindow,
    accounting: SessionAccounting,
    verified_output: Vec<u8>,
    partial_slice_buffer: Vec<u8>,
    acks_sent: u64,
    last_session_mac: Digest32,
}

impl BuyerSession {
    /// Initializes a buyer session from a verified `Quote` (using signed `quote.body.total_bytes`).
    pub fn new(
        quote: Quote,
        selected_rail: impl Into<String>,
        session_id: SessionId,
        buyer_nonce: Nonce16,
        buyer_key_id: KeyId,
        tls_exporter_secret: [u8; 32],
    ) -> Result<Self, MarketError> {
        quote.body.validate()?;
        if quote.body.validity.not_after_ms < quote.body.validity.not_before_ms {
            return Err(MarketError::InvalidField(
                "Quote validity window is inverted (not_after_ms < not_before_ms)",
            ));
        }
        let selected_rail = selected_rail.into();
        let offer = quote
            .body
            .find_offer(&selected_rail)
            .ok_or(MarketError::InvalidField("selected_rail not in Quote"))?;

        let credit_window = AimdCreditWindow::new(
            quote.body.credit_window.initial_bytes,
            quote.body.credit_window.max_bytes,
        );
        let accounting =
            SessionAccounting::new_scaled(offer.ask_rate_per_slice, offer.rate_unit_slices)?;

        Ok(Self {
            quote,
            initial_start_byte: 0,
            selected_rail,
            session_id,
            buyer_nonce,
            buyer_key_id,
            tls_exporter_secret,
            credit_window,
            accounting,
            verified_output: Vec::new(),
            partial_slice_buffer: Vec::new(),
            acks_sent: 0,
            last_session_mac: [0u8; 32],
        })
    }

    #[must_use]
    pub const fn total_bytes(&self) -> u64 {
        self.quote.body.total_bytes
    }

    #[must_use]
    pub const fn total_slices(&self) -> u64 {
        self.quote.body.total_slices()
    }

    #[must_use]
    pub const fn accounting(&self) -> &SessionAccounting {
        &self.accounting
    }

    #[must_use]
    pub const fn credit_window(&self) -> &AimdCreditWindow {
        &self.credit_window
    }

    #[must_use]
    pub const fn acks_sent(&self) -> u64 {
        self.acks_sent
    }

    #[must_use]
    pub fn verified_output(&self) -> &[u8] {
        &self.verified_output
    }

    #[must_use]
    pub fn partial_slice_buffer_len(&self) -> usize {
        self.partial_slice_buffer.len()
    }

    /// Exact resume byte offset (`resume_start = initial_start_byte + cumulative_verified_bytes`).
    #[must_use]
    pub const fn resume_start_byte(&self) -> u64 {
        self.initial_start_byte
            .saturating_add(self.accounting.cumulative_verified_bytes())
    }

    /// Exact resume slice index (`cumulative_verified_slices`).
    #[must_use]
    pub const fn resume_start_slice(&self) -> u64 {
        self.accounting.cumulative_verified_slices()
    }

    /// Builds the next sequential `RangeRequest` sized to fit inside the buyer's active credit window.
    #[must_use]
    pub fn next_range_request(&self) -> Option<RangeRequest> {
        let total_slices = self.total_slices();
        let start_slice = self.resume_start_slice();
        if start_slice >= total_slices {
            return None;
        }
        let max_slices_in_window = (u64::from(self.credit_window.active_window_bytes())
            / SLICE_QUANTUM_BYTES as u64)
            .max(1);
        let remaining = total_slices - start_slice;
        let slice_count = max_slices_in_window.min(remaining);

        Some(RangeRequest {
            session_id: self.session_id,
            quote_id: self.quote.body.quote_id,
            content_id: self.quote.body.content_id,
            start_slice,
            slice_count,
            buyer_nonce: self.buyer_nonce,
            selected_rail: self.selected_rail.clone(),
            buyer_key_id: self.buyer_key_id,
        })
    }

    /// Verifies the full 16 KiB `bao-tree` batch against `Quote.content_id` & signed
    /// `Quote.total_bytes` **before** authorizing a cumulative voucher or emitting `SliceAck`.
    pub fn ingest_batch(
        &mut self,
        batch: &BaoRangeBatch,
        adapter: &mut dyn SettlementAdapter,
    ) -> Result<SliceAck, MarketError> {
        if batch.slice_count == 0 {
            return Err(MarketError::InvalidField("empty bao range batch"));
        }

        let expected_start_slice = self.accounting.cumulative_verified_slices();
        if batch.start_slice != expected_start_slice {
            return Err(MarketError::SliceVerificationFailed {
                slice_index: batch.start_slice,
                reason: "out-of-order batch start_slice".to_owned(),
            });
        }

        let root = root_bytes_from_content_id(&self.quote.body.content_id);
        let verified_bytes = verify_and_decode_slice_range(
            &root,
            self.quote.body.total_bytes,
            batch.start_slice,
            batch.slice_count,
            &batch.encoded_bao,
        )?;

        let new_slices = expected_start_slice + batch.slice_count;
        let new_bytes = self
            .accounting
            .cumulative_verified_bytes()
            .saturating_add(verified_bytes.len() as u64);
        let new_units = compute_scaled_cumulative_units(
            new_slices,
            self.accounting.ask_rate_per_slice(),
            self.accounting.rate_unit_slices(),
        );

        let payment_voucher = adapter.authorize_voucher(self.session_id, new_units)?;

        let delta = self
            .accounting
            .apply_ack(new_slices, new_bytes, new_units)?;
        self.credit_window.on_flow_ack(delta.credit_release_bytes);
        self.verified_output.extend_from_slice(&verified_bytes);

        let mac = compute_slice_ack_mac(
            &self.tls_exporter_secret,
            &self.session_id,
            &self.quote.body.content_id,
            &self.buyer_nonce,
            new_slices,
            new_bytes,
            new_units,
        );
        self.last_session_mac = mac;
        self.acks_sent += 1;

        Ok(SliceAck {
            session_id: self.session_id,
            content_id: self.quote.body.content_id,
            cumulative_verified_slices: new_slices,
            cumulative_verified_bytes: new_bytes,
            cumulative_billable_units: new_units,
            session_binding_mac: mac,
            payment_voucher,
        })
    }

    /// Simulates a truncated mid-slice stream fragment before hard connection severance.
    pub fn ingest_truncated_mid_slice(
        &mut self,
        slice_index: u64,
        partial_bytes: &[u8],
    ) -> Result<(), MarketError> {
        self.partial_slice_buffer.extend_from_slice(partial_bytes);
        Err(MarketError::ConnectionSeveredMidSlice {
            slice_index,
            received_bytes: self.partial_slice_buffer.len(),
        })
    }

    /// Discards any partial unverified mid-slice buffer and rebinds to the new TLS exporter secret.
    pub fn on_reconnect(&mut self, new_tls_exporter_secret: [u8; 32]) {
        self.partial_slice_buffer.clear();
        self.tls_exporter_secret = new_tls_exporter_secret;
        self.credit_window = AimdCreditWindow::new(
            self.quote.body.credit_window.initial_bytes,
            self.quote.body.credit_window.max_bytes,
        );
    }

    /// Signs a `Receipt` over an already-settled `SettlementRef` (returned by host-side settlement).
    pub fn build_signed_receipt(
        &self,
        buyer_id: &Ed25519Identity,
        settlement_ref: SettlementRef,
    ) -> Result<Receipt, MarketError> {
        if settlement_ref.rail != self.selected_rail {
            return Err(MarketError::InvalidField(
                "SettlementRef rail does not match active BuyerSession rail",
            ));
        }
        if settlement_ref.amount != self.accounting.cumulative_units() {
            return Err(MarketError::InvalidField(
                "SettlementRef amount does not match buyer SessionAccounting",
            ));
        }
        let verified_bytes = self.accounting.cumulative_verified_bytes();
        let body = ReceiptBody {
            session_id: self.session_id,
            quote_id: self.quote.body.quote_id,
            content_id: self.quote.body.content_id,
            buyer_nonce: self.buyer_nonce,
            verified_slices: self.accounting.cumulative_verified_slices(),
            verified_bytes,
            verified_range: ByteRange {
                start: self.initial_start_byte,
                end: self.initial_start_byte.saturating_add(verified_bytes),
            },
            session_binding_mac: self.last_session_mac,
            settlement_ref,
        };
        buyer_id.sign_receipt_as_buyer(body)
    }

    /// Convenience buyer-settled finalizer for offline vector tests where the buyer invokes `adapter`.
    pub fn finalize_receipt(
        &self,
        buyer_id: &Ed25519Identity,
        adapter: &mut dyn SettlementAdapter,
    ) -> Result<Receipt, MarketError> {
        let settlement_ref =
            adapter.settle_session(self.session_id, self.accounting.cumulative_units())?;
        self.build_signed_receipt(buyer_id, settlement_ref)
    }
}

fn ct_eq_32(a: &Digest32, b: &Digest32) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}
