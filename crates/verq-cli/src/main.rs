//! Standalone `verq` CLI binary (`verq host`, `verq fetch`, `verq verify`) supporting
//! host-side x402 v2 EIP-3009 facilitator verification & settlement (`verq host --facilitator-url`)
//! and buyer-side EIP-3009 cumulative voucher signing (`verq fetch --evm-key`).

#![forbid(unsafe_code)]

mod keys;
mod ticket;

use std::error::Error;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use verq_core::{
    DEFAULT_INITIAL_CREDIT_WINDOW_BYTES, DEFAULT_MAX_CREDIT_WINDOW_BYTES,
    compute_scaled_cumulative_units,
};
use verq_market::{
    CreditWindowParams, FreeRailAdapter, Quote, Receipt, SettlementAdapter, ValidityWindow,
    VerificationBundle, verify_receipt_offline,
};
use verq_node::{
    BASE_MAINNET_RAIL, BASE_SEPOLIA_RAIL, BaoBlob, FaultMode, FetchToFileRequest, HostConfig,
    IrohBuyer, IrohHost, TestnetSettlementHook, X402BuyerConfig, X402BuyerVoucherAdapter,
    X402HostConfig, X402HostVerifier,
};

use crate::keys::{load_or_create_identity, random_bytes};
use crate::ticket::HostTicket;

/// Number of 16 KiB VERQ slices in exactly 1 GiB (`1_073_741_824 / 16_384`).
const SLICES_PER_GIB: u64 = 65_536;

#[derive(Debug, Parser)]
#[command(
    name = "verq",
    version,
    about = "VERQ (verq-market/0.2) — Verify-before-pay bulk transfer CLI over iroh QUIC"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Host an on-disk file over iroh QUIC (`verq-market/0`) with verified 16 KiB Bao streaming.
    Host {
        /// Path to the file to host (streamed from disk; multi-GB safe).
        file: PathBuf,

        /// Local UDP socket address to bind (e.g. 127.0.0.1:0 or 0.0.0.0:4433).
        #[arg(long, default_value = "127.0.0.1:0")]
        bind: SocketAddr,

        /// Enable iroh N0 relays for internet / NAT-traversed connections.
        #[arg(long, default_value_t = false)]
        relay: bool,

        /// Settlement rail identifier (e.g. none/v1, x402:eip155:84532:USDC, x402:eip155:8453:USDC).
        #[arg(long, default_value = "none/v1")]
        rail: String,

        /// Ask price in atomic units per `--rate-unit-slices` slices (0 = free).
        #[arg(long, default_value_t = 0)]
        rate: u128,

        /// Pricing denominator in 16 KiB slices (`1` = v0.1 per-slice, `65536` = v0.2 per-GiB).
        #[arg(long, default_value_t = 1)]
        rate_unit_slices: u64,

        /// Convenience USD/GiB pricing for 6-decimal USDC rails (e.g. 0.02 -> 20000 / 65536 slices).
        #[arg(long)]
        usd_per_gib: Option<f64>,

        /// Beneficiary address (20-byte 0x EVM address required for live x402 settlement).
        #[arg(long, default_value = "")]
        pay_to: String,

        /// Live x402 v2 facilitator base URL (e.g. https://x402.org/facilitator).
        /// Falls back to `VERQ_X402_FACILITATOR_URL` env var.
        #[arg(long)]
        facilitator_url: Option<String>,

        /// Optional Bearer token for authenticated facilitators (e.g. CDP).
        /// Falls back to `VERQ_X402_AUTH_TOKEN` env var.
        #[arg(long)]
        facilitator_auth: Option<String>,

        /// Verify buyer's on-chain balance via `POST /verify` on the first window's voucher.
        #[arg(long, default_value_t = false)]
        verify_first_voucher: bool,

        /// Skip pre-flight `POST /verify` immediately prior to `POST /settle`.
        #[arg(long, default_value_t = false)]
        skip_verify: bool,

        /// Initial host AIMD credit window in bytes (default 256 KiB).
        #[arg(long, default_value_t = DEFAULT_INITIAL_CREDIT_WINDOW_BYTES)]
        initial_window: u32,

        /// Maximum host AIMD credit window in bytes (default 4 MiB).
        #[arg(long, default_value_t = DEFAULT_MAX_CREDIT_WINDOW_BYTES)]
        max_window: u32,

        /// Quote validity duration in seconds from now (default 24 hours).
        #[arg(long, default_value_t = 86_400)]
        quote_ttl_secs: u64,

        /// Optional path to a 32-byte hex Ed25519 host identity seed file (created if missing).
        #[arg(long)]
        key: Option<PathBuf>,

        /// Optional output path to write the JSON HostTicket for `verq fetch --ticket`.
        #[arg(long)]
        ticket_out: Option<PathBuf>,
    },

    /// Fetch a file over iroh QUIC with 16 KiB verify-before-ack, disk resume, and signed receipt.
    Fetch {
        /// Path to a HostTicket JSON file or an inline HostTicket JSON string.
        #[arg(long)]
        ticket: String,

        /// Destination file path on disk (resumes automatically if `<out>.verq.resume` exists).
        #[arg(long, short = 'o')]
        out: PathBuf,

        /// Optional rail override (defaults to the rail advertised in the HostTicket).
        #[arg(long)]
        rail: Option<String>,

        /// Maximum atomic units authorized for paid rails (defaults to exact quoted total).
        #[arg(long)]
        deposit_cap: Option<u128>,

        /// Buyer 32-byte secp256k1 EVM private key (hex string or path to hex file) for live x402.
        /// Falls back to `VERQ_EVM_PRIVATE_KEY` env var.
        #[arg(long)]
        evm_key: Option<String>,

        /// Path to write the canonical CBOR VerificationBundle (defaults to `<out>.verq.receipt.cbor`).
        #[arg(long)]
        receipt_out: Option<PathBuf>,

        /// Optional path to a 32-byte hex Ed25519 buyer identity seed file (created if missing).
        #[arg(long)]
        key: Option<PathBuf>,

        /// Maximum automatic QUIC reconnects on mid-transfer network drop.
        #[arg(long, default_value_t = 5)]
        max_reconnects: u32,

        /// Enable iroh N0 relays when dialing a NAT-traversed host.
        #[arg(long, default_value_t = false)]
        relay: bool,
    },

    /// Offline verification of a canonical CBOR VerificationBundle (Quote + Receipt + optional file).
    Verify {
        /// Path to the `.cbor` VerificationBundle emitted by `verq fetch` or `export_gate5_vector`.
        bundle: PathBuf,

        /// Optional downloaded file path to verify 16 KiB Bao root hash & byte length against Receipt.
        #[arg(long)]
        file: Option<PathBuf>,
    },
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Host {
            file,
            bind,
            relay,
            rail,
            rate,
            rate_unit_slices,
            usd_per_gib,
            pay_to,
            facilitator_url,
            facilitator_auth,
            verify_first_voucher,
            skip_verify,
            initial_window,
            max_window,
            quote_ttl_secs,
            key,
            ticket_out,
        } => {
            cmd_host(
                file,
                bind,
                relay,
                rail,
                rate,
                rate_unit_slices,
                usd_per_gib,
                pay_to,
                facilitator_url,
                facilitator_auth,
                verify_first_voucher,
                skip_verify,
                initial_window,
                max_window,
                quote_ttl_secs,
                key,
                ticket_out,
            )
            .await
        }
        Commands::Fetch {
            ticket,
            out,
            rail,
            deposit_cap,
            evm_key,
            receipt_out,
            key,
            max_reconnects,
            relay,
        } => {
            cmd_fetch(
                ticket,
                out,
                rail,
                deposit_cap,
                evm_key,
                receipt_out,
                key,
                max_reconnects,
                relay,
            )
            .await
        }
        Commands::Verify { bundle, file } => cmd_verify(&bundle, file.as_deref()),
    }
}

#[allow(clippy::too_many_arguments)]
async fn cmd_host(
    file: PathBuf,
    bind: SocketAddr,
    relay: bool,
    rail: String,
    rate: u128,
    rate_unit_slices: u64,
    usd_per_gib: Option<f64>,
    pay_to: String,
    facilitator_url_arg: Option<String>,
    facilitator_auth_arg: Option<String>,
    verify_first_voucher: bool,
    skip_verify: bool,
    initial_window: u32,
    max_window: u32,
    quote_ttl_secs: u64,
    key: Option<PathBuf>,
    ticket_out: Option<PathBuf>,
) -> Result<(), Box<dyn Error>> {
    let (effective_rate, effective_denom) =
        resolve_host_pricing(rate, rate_unit_slices, usd_per_gib)?;

    let start = Instant::now();
    eprintln!("Indexing {} with 16 KiB BLAKE3 bao-tree...", file.display());
    let blob = BaoBlob::from_file(&file)?;
    let elapsed = start.elapsed();

    let identity = load_or_create_identity(key.as_deref())?;
    let quote_id = random_bytes::<16>()?;
    let pay_to_bytes = parse_pay_to(&pay_to);
    if (rail == BASE_SEPOLIA_RAIL || rail == BASE_MAINNET_RAIL) && pay_to_bytes.len() != 20 {
        return Err(format!(
            "rail '{rail}' requires a 20-byte EVM --pay-to address (e.g. 0x... 40 hex chars)"
        )
        .into());
    }

    let facilitator_url =
        facilitator_url_arg.or_else(|| non_empty_env("VERQ_X402_FACILITATOR_URL"));
    let bearer_token = facilitator_auth_arg.or_else(|| non_empty_env("VERQ_X402_AUTH_TOKEN"));

    let x402_verifier: Option<Arc<X402HostVerifier>> = if let Some(ref url) = facilitator_url {
        let pay_to_20: [u8; 20] = pay_to_bytes
            .as_slice()
            .try_into()
            .map_err(|_| "live x402 facilitator requires a 20-byte EVM --pay-to address")?;
        let mut cfg = X402HostConfig::for_rail(&rail, url.clone(), pay_to_20)?;
        cfg.bearer_token = bearer_token;
        cfg.verify_on_first_voucher = verify_first_voucher;
        cfg.verify_before_settle = !skip_verify;
        Some(Arc::new(X402HostVerifier::new(cfg)?))
    } else {
        None
    };

    let now_ms = unix_now_ms()?;
    let validity = ValidityWindow {
        not_before_ms: now_ms.saturating_sub(60_000),
        not_after_ms: now_ms.saturating_add(quote_ttl_secs.saturating_mul(1000)),
    };

    let file_name = file.file_name().map_or_else(
        || "blob.bin".to_owned(),
        |n| n.to_string_lossy().into_owned(),
    );
    let total_bytes = blob.total_bytes();
    let total_slices = blob.total_slices();
    let content_id = blob.content_id();
    let iroh_hash = blob.iroh_hash().to_string();

    let host = IrohHost::spawn_with_config(HostConfig {
        identity,
        quote_id,
        blob,
        rail: rail.clone(),
        ask_rate_per_slice: effective_rate,
        rate_unit_slices: effective_denom,
        pay_to: pay_to_bytes.clone(),
        credit_window: CreditWindowParams {
            initial_bytes: initial_window,
            max_bytes: max_window,
        },
        validity,
        bind_addr: Some(bind),
        use_relays: relay,
        fault: FaultMode::None,
        verifier: None,
        x402_verifier,
    })
    .await?;

    let ticket = HostTicket {
        version: 1,
        endpoint_addr: host.addr(),
        host_pubkey_hex: hex::encode(host.public_key_bytes()),
        content_id_hex: hex::encode(content_id.to_bytes()),
        iroh_hash: iroh_hash.clone(),
        file_name,
        total_bytes,
        total_slices,
        rail: rail.clone(),
        ask_rate_per_slice: effective_rate.to_string(),
        rate_unit_slices: effective_denom,
        pay_to_hex: hex::encode(&pay_to_bytes),
    };

    let ticket_json = serde_json::to_string_pretty(&ticket)?;
    if let Some(ref out_path) = ticket_out {
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(out_path, &ticket_json)?;
    }

    let total_units =
        compute_scaled_cumulative_units(total_slices, effective_rate, effective_denom);
    println!("VERQ Host Ready (indexed in {:.2}s)", elapsed.as_secs_f64());
    println!(
        "  File         : {} ({} bytes, {} slices)",
        file.display(),
        total_bytes,
        total_slices
    );
    println!("  Quote Schema : v{}", host.quote().body.version);
    println!("  iroh Hash    : {iroh_hash}");
    println!("  ContentId    : {}", hex::encode(content_id.to_bytes()));
    println!("  Host PubKey  : {}", hex::encode(host.public_key_bytes()));
    println!(
        "  Rail / Ask   : {rail} @ {effective_rate} units / {effective_denom} slices (total {total_units} units)"
    );
    if let Some(ref url) = facilitator_url {
        println!("  Facilitator  : {url} (host-verified EIP-3009 settlement)");
    }
    if !pay_to_bytes.is_empty() {
        println!("  Pay To       : 0x{}", hex::encode(&pay_to_bytes));
    }
    if let Some(ref out_path) = ticket_out {
        println!("  Ticket File  : {}", out_path.display());
        println!(
            "  Fetch Cmd    : verq fetch --ticket \"{}\" --out \"downloaded_{}\"",
            out_path.display(),
            ticket.file_name
        );
    } else {
        println!("  Ticket JSON  :\n{ticket_json}");
    }
    println!("Press Ctrl-C to stop hosting...");

    tokio::signal::ctrl_c().await?;
    eprintln!("Shutting down VERQ host...");
    host.shutdown().await;
    Ok(())
}

fn resolve_host_pricing(
    rate: u128,
    rate_unit_slices: u64,
    usd_per_gib: Option<f64>,
) -> Result<(u128, u64), Box<dyn Error>> {
    if let Some(price) = usd_per_gib {
        if rate != 0 || rate_unit_slices != 1 {
            return Err("do not combine --usd-per-gib with --rate or --rate-unit-slices".into());
        }
        if !price.is_finite() || price < 0.0 {
            return Err("--usd-per-gib must be a finite non-negative number".into());
        }
        let atomic_usdc = (price * 1_000_000.0).round() as u128;
        if atomic_usdc == 0 {
            return Ok((0, 1));
        }
        return Ok((atomic_usdc, SLICES_PER_GIB));
    }

    if rate_unit_slices == 0 {
        return Err("--rate-unit-slices must be >= 1".into());
    }
    if rate == 0 && rate_unit_slices != 1 {
        return Err("free quotes (--rate 0) must use --rate-unit-slices 1".into());
    }
    Ok((rate, rate_unit_slices))
}

#[allow(clippy::too_many_arguments)]
async fn cmd_fetch(
    ticket_arg: String,
    out: PathBuf,
    rail_override: Option<String>,
    deposit_cap: Option<u128>,
    evm_key_arg: Option<String>,
    receipt_out: Option<PathBuf>,
    key: Option<PathBuf>,
    max_reconnects: u32,
    relay: bool,
) -> Result<(), Box<dyn Error>> {
    let ticket = HostTicket::load_from_arg(&ticket_arg)?;
    let host_pubkey = ticket.host_pubkey_bytes()?;
    let rail = rail_override.unwrap_or_else(|| ticket.rail.clone());
    let ask_rate = ticket.ask_rate_u128()?;
    let pay_to = ticket.pay_to_bytes()?;
    let quoted_total =
        compute_scaled_cumulative_units(ticket.total_slices, ask_rate, ticket.rate_unit_slices);
    let cap = deposit_cap.unwrap_or(quoted_total);

    let evm_key_src = evm_key_arg.or_else(|| non_empty_env("VERQ_EVM_PRIVATE_KEY"));

    let identity = load_or_create_identity(key.as_deref())?;
    let buyer = IrohBuyer::bind_with_relays(identity, relay).await?;
    let session_id = random_bytes::<16>()?;
    let buyer_nonce = random_bytes::<16>()?;

    let mut free_adapter = FreeRailAdapter::default();
    let mut local_voucher_adapter =
        TestnetSettlementHook::new(rail.clone(), pay_to.clone(), cap, random_bytes::<32>()?);
    let mut x402_buyer_adapter: Option<X402BuyerVoucherAdapter> = None;

    let is_evm_x402 = if let Some(key_spec) = evm_key_src {
        let payer_key = load_evm_private_key(&key_spec)?;
        let pay_to_20: [u8; 20] = pay_to.as_slice().try_into().map_err(
            |_| "HostTicket pay_to must be a 20-byte EVM address for live x402 EIP-3009 vouchers",
        )?;
        let cfg = X402BuyerConfig::for_rail(&rail, pay_to_20, cap, payer_key)?;
        let adapter = X402BuyerVoucherAdapter::new(cfg)?;
        eprintln!(
            "EIP-3009 Cumulative Vouchers Enabled | payer={} | rail={rail}",
            adapter.payer_address_eip55()
        );
        x402_buyer_adapter = Some(adapter);
        true
    } else {
        false
    };

    let adapter: &mut dyn SettlementAdapter = if let Some(ref mut x402) = x402_buyer_adapter {
        x402
    } else if rail == "none/v1" && ask_rate == 0 {
        &mut free_adapter
    } else {
        &mut local_voucher_adapter
    };

    let start = Instant::now();
    let outcome = buyer
        .fetch_verified_to_file(
            FetchToFileRequest {
                host_addr: ticket.endpoint_addr,
                host_pubkey,
                rail: rail.clone(),
                session_id,
                buyer_nonce,
                output_path: out.clone(),
                max_reconnects,
                stop_after_slices: None,
            },
            adapter,
        )
        .await?;
    let elapsed = start.elapsed();

    verify_receipt_offline(
        &outcome.quote,
        &outcome.receipt,
        &host_pubkey,
        &buyer.public_key_bytes(),
    )?;

    let receipt_path = receipt_out.unwrap_or_else(|| default_receipt_path(&out));
    if let Some(parent) = receipt_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let bundle = outcome.into_verification_bundle(host_pubkey, buyer.public_key_bytes())?;
    fs::write(&receipt_path, bundle.encode_canonical()?)?;

    let transferred_now = outcome
        .total_bytes
        .saturating_sub(outcome.resumed_from_bytes);
    let mb_per_sec = if elapsed.as_secs_f64() > 0.0 {
        (transferred_now as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64()
    } else {
        0.0
    };
    let ref_hex = hex::encode(&outcome.receipt.body.settlement_ref.reference);

    println!("VERQ Fetch Complete");
    println!("  Output File  : {}", outcome.output_path.display());
    println!(
        "  Verified     : {} / {} bytes ({} slices)",
        outcome.total_bytes, outcome.quote.body.total_bytes, outcome.total_slices
    );
    if outcome.resumed_from_bytes > 0 {
        println!("  Resumed From : {} bytes", outcome.resumed_from_bytes);
    }
    println!(
        "  Throughput   : {:.2} MiB/s ({:.2}s, {} acks, {} reconnects)",
        mb_per_sec,
        elapsed.as_secs_f64(),
        outcome.acks_sent,
        outcome.reconnect_count
    );
    println!(
        "  Settlement   : rail={} | amount={} | ref=0x{}",
        outcome.receipt.body.settlement_ref.rail,
        outcome.receipt.body.settlement_ref.amount,
        ref_hex
    );
    if is_evm_x402 && outcome.receipt.body.settlement_ref.reference.len() == 32 {
        if rail == BASE_SEPOLIA_RAIL {
            println!("  Explorer     : https://sepolia.basescan.org/tx/0x{ref_hex}");
        } else if rail == BASE_MAINNET_RAIL {
            println!("  Explorer     : https://basescan.org/tx/0x{ref_hex}");
        }
    }
    println!("  Receipt CBOR : {}", receipt_path.display());
    println!(
        "  Verify Cmd   : verq verify \"{}\" --file \"{}\"",
        receipt_path.display(),
        outcome.output_path.display()
    );

    buyer.shutdown().await;
    Ok(())
}

fn cmd_verify(bundle_path: &Path, file_path: Option<&Path>) -> Result<(), Box<dyn Error>> {
    let raw = fs::read(bundle_path)?;
    let bundle = VerificationBundle::decode_canonical(&raw)?;
    if bundle.encode_canonical()? != raw {
        return Err("VerificationBundle canonical CBOR roundtrip mismatch".into());
    }

    let quote = Quote::decode_canonical(&bundle.quote_cbor)?;
    let receipt = Receipt::decode_canonical(&bundle.receipt_cbor)?;

    if quote.encode_canonical()? != bundle.quote_cbor {
        return Err("Quote canonical CBOR roundtrip mismatch".into());
    }
    if receipt.encode_canonical()? != bundle.receipt_cbor {
        return Err("Receipt canonical CBOR roundtrip mismatch".into());
    }
    if receipt.body.encode_canonical()? != bundle.receipt_body_cbor {
        return Err("ReceiptBody canonical CBOR roundtrip mismatch".into());
    }

    verify_receipt_offline(&quote, &receipt, &bundle.host_pubkey, &bundle.buyer_pubkey)?;

    let mut file_status = "SKIPPED";
    if let Some(local_file) = file_path {
        let local_blob = BaoBlob::from_file(local_file)?;
        if local_blob.content_id() != receipt.body.content_id {
            return Err(format!(
                "local file {} ContentId mismatch against Receipt",
                local_file.display()
            )
            .into());
        }
        if local_blob.total_bytes() != receipt.body.verified_bytes {
            return Err(format!(
                "local file {} size ({}) != Receipt verified_bytes ({})",
                local_file.display(),
                local_blob.total_bytes(),
                receipt.body.verified_bytes
            )
            .into());
        }
        file_status = "OK (16 KiB Bao root + size match)";
    }

    let offer = quote
        .body
        .find_offer(&receipt.body.settlement_ref.rail)
        .expect("verified offer exists");
    let completeness = if receipt.body.verified_bytes == quote.body.total_bytes {
        "FULL"
    } else {
        "PARTIAL"
    };

    println!("PASS [verq offline verifier]");
    println!("  Bundle       : {}", bundle_path.display());
    println!(
        "  Quote Schema : v{} ({}/{} slices, signed total_bytes={})",
        quote.body.version,
        offer.ask_rate_per_slice,
        offer.rate_unit_slices,
        quote.body.total_bytes
    );
    println!(
        "  ContentId    : {}",
        hex::encode(receipt.body.content_id.to_bytes())
    );
    println!(
        "  Verified     : {} bytes ({} slices, range [{}..{}), {completeness})",
        receipt.body.verified_bytes,
        receipt.body.verified_slices,
        receipt.body.verified_range.start,
        receipt.body.verified_range.end
    );
    println!(
        "  Settlement   : rail={} | amount={} | ref=0x{}",
        receipt.body.settlement_ref.rail,
        receipt.body.settlement_ref.amount,
        hex::encode(&receipt.body.settlement_ref.reference)
    );
    println!(
        "  Signatures   : quote_host_sig=OK | buyer_ack_sig=OK | receipt_host_sig={}",
        if receipt.host_sig.is_some() {
            "OK"
        } else {
            "OMITTED"
        }
    );
    println!("  Local File   : {file_status}");
    Ok(())
}

fn load_evm_private_key(spec: &str) -> Result<[u8; 32], Box<dyn Error>> {
    let trimmed = spec.trim();
    let raw_hex = if Path::new(trimmed).exists() {
        fs::read_to_string(trimmed)?.trim().to_owned()
    } else {
        trimmed.to_owned()
    };
    let clean = raw_hex.strip_prefix("0x").unwrap_or(&raw_hex);
    let bytes = hex::decode(clean)
        .map_err(|e| format!("invalid hex in --evm-key / VERQ_EVM_PRIVATE_KEY: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| "EVM private key must be exactly 32 bytes (64 hex chars)".into())
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name).ok().and_then(|v| {
        let t = v.trim().to_owned();
        if t.is_empty() { None } else { Some(t) }
    })
}

fn default_receipt_path(out: &Path) -> PathBuf {
    let mut os = out.as_os_str().to_os_string();
    os.push(".verq.receipt.cbor");
    PathBuf::from(os)
}

fn parse_pay_to(input: &str) -> Vec<u8> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let hex_candidate = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    if hex_candidate.len().is_multiple_of(2)
        && let Ok(decoded) = hex::decode(hex_candidate)
    {
        return decoded;
    }
    trimmed.as_bytes().to_vec()
}

fn unix_now_ms() -> Result<u64, Box<dyn Error>> {
    let dur = SystemTime::now().duration_since(UNIX_EPOCH)?;
    Ok(u64::try_from(dur.as_millis())?)
}
