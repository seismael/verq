//! Shared deterministic fixtures for `verq-market` integration tests.

#![allow(dead_code)]

use verq_core::SLICE_QUANTUM_BYTES;
use verq_market::{
    BaoContent, CreditWindowParams, Ed25519Identity, Quote, QuoteBody, RailOffer, SlaCommitment,
    ValidityWindow,
    types::{MARKET_SCHEMA_VERSION_V1, MARKET_SCHEMA_VERSION_V2},
};

pub const RAIL_X402_BASE: &str = "x402:eip155:8453:USDC";
pub const PAY_TO_DEMO: [u8; 4] = [0xDE, 0xAD, 0xBE, 0xEF];

pub fn make_deterministic_blob(len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    for (i, b) in out.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(31).wrapping_add(17)) & 0xFF) as u8;
    }
    out
}

pub fn build_signed_quote(
    host_id: &Ed25519Identity,
    content: &BaoContent,
    rate_per_slice: u128,
    initial_bytes: u32,
    max_bytes: u32,
) -> Quote {
    build_signed_scaled_quote(
        host_id,
        content,
        rate_per_slice,
        1,
        initial_bytes,
        max_bytes,
    )
}

pub fn build_signed_scaled_quote(
    host_id: &Ed25519Identity,
    content: &BaoContent,
    ask_rate: u128,
    rate_unit_slices: u64,
    initial_bytes: u32,
    max_bytes: u32,
) -> Quote {
    let version = if rate_unit_slices > 1 {
        MARKET_SCHEMA_VERSION_V2
    } else {
        MARKET_SCHEMA_VERSION_V1
    };
    let body = QuoteBody {
        version,
        quote_id: [0xA1; 16],
        content_id: content.content_id(),
        slice_size: SLICE_QUANTUM_BYTES as u32,
        offers: vec![
            RailOffer::per_slice("none/v1", 0, vec![]),
            RailOffer::scaled(
                RAIL_X402_BASE,
                ask_rate,
                PAY_TO_DEMO.to_vec(),
                rate_unit_slices,
            )
            .expect("valid offer"),
        ],
        credit_window: CreditWindowParams {
            initial_bytes,
            max_bytes,
        },
        sla: SlaCommitment {
            min_throughput_bps: 100_000_000,
            max_latency_ms: 50,
        },
        validity: ValidityWindow {
            not_before_ms: 1_766_000_000_000,
            not_after_ms: 1_766_999_999_999,
        },
        host_key_id: host_id.key_id(),
        total_bytes: content.total_bytes(),
    };
    host_id.sign_quote(body).expect("sign quote")
}
