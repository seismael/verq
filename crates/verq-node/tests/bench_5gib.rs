//! Ignored release benchmark measuring sustained `iroh` QUIC throughput, constant-RAM peak RSS
//! ceiling, and mid-transfer crash-resume timing on a real 5 GiB + 1 B on-disk file under the
//! hardened protocol (signed `QuoteBody.total_bytes`, TLS-bound `buyer_key_id`, `buyer_nonce`
//! MACs, host-verified cumulative vouchers, and host-side net settlement).
//!
//! Default fixture size: `5 GiB + 1 B` (`5_368_709_121` bytes = `327_680` full 16 KiB slices
//! plus `1` trailing 1-byte leaf = `327_681` slices).
//!
//! Environment overrides:
//! - `VERQ_BENCH_BYTES`: override fixture size in bytes (e.g. `268435457` for a 256 MiB smoke run).
//! - `VERQ_BENCH_DIR`: parent directory for temp fixture/output files (default: OS temp dir).
//! - `VERQ_BENCH_MAX_RSS_MIB`: peak RSS delta ceiling in MiB (default: `256` MiB).
//!
//! Run in release mode:
//!   `cargo test --release -p verq-node --test bench_5gib -- --ignored --nocapture`

#![forbid(unsafe_code)]

use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use memory_stats::memory_stats;
use verq_core::SLICE_QUANTUM_BYTES;
use verq_market::{CreditWindowParams, Ed25519Identity, verify_receipt_offline};
use verq_node::{
    BASE_SEPOLIA_RAIL, BaoBlob, FaultMode, FetchToFileRequest, IrohBuyer, IrohHost, NodeError,
    TestnetSettlementHook,
};

/// 5 GiB + 1 byte = 5,368,709,121 bytes (exercises non-aligned 1-byte tail at multi-GB scale).
const DEFAULT_BENCH_BYTES: u64 = 5 * 1024 * 1024 * 1024 + 1;

/// Constant-RAM peak RSS growth ceiling above pre-benchmark baseline (256 MiB << 5,120 MiB file).
const DEFAULT_MAX_RSS_DELTA_MIB: u64 = 256;

/// 4 MiB streaming write buffer used during fixture creation so generation itself uses O(1) RAM.
const GEN_BUFFER_BYTES: usize = 4 * 1024 * 1024;

/// 1 atomic USDC unit ($0.000001) per 16 KiB slice (~$0.0655/GiB -> ~$0.3277 per 5 GiB).
const RATE_PER_SLICE_USDC_ATOMIC: u128 = 1;

/// RAII temp-directory guard ensuring ~10 GiB of temporary benchmark files are always removed.
struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create(label: &str) -> Self {
        let base = std::env::var_os("VERQ_BENCH_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock")
            .as_nanos();
        let path = base.join(format!("verq_{label}_{nanos}"));
        fs::create_dir_all(&path).expect("create benchmark temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Background RSS sampler polling physical memory every 50 ms across the full benchmark run.
struct PeakRssSampler {
    stop: Arc<AtomicBool>,
    peak_rss: Arc<AtomicUsize>,
    handle: Option<JoinHandle<()>>,
}

impl PeakRssSampler {
    fn start(initial_rss: usize) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let peak_rss = Arc::new(AtomicUsize::new(initial_rss));

        let stop_bg = Arc::clone(&stop);
        let peak_bg = Arc::clone(&peak_rss);
        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                if let Some(rss) = current_rss_bytes() {
                    peak_bg.fetch_max(rss, Ordering::Relaxed);
                }
                thread::sleep(Duration::from_millis(50));
            }
            if let Some(rss) = current_rss_bytes() {
                peak_bg.fetch_max(rss, Ordering::Relaxed);
            }
        });

        Self {
            stop,
            peak_rss,
            handle: Some(handle),
        }
    }

    fn sample_now(&self) {
        if let Some(rss) = current_rss_bytes() {
            self.peak_rss.fetch_max(rss, Ordering::Relaxed);
        }
    }

    fn finish(mut self) -> usize {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        let sampled = self.peak_rss.load(Ordering::Relaxed);
        let os_hwm = linux_vm_hwm_bytes().unwrap_or(0);
        sampled.max(os_hwm)
    }
}

fn current_rss_bytes() -> Option<usize> {
    memory_stats().map(|m| m.physical_mem)
}

#[cfg(target_os = "linux")]
fn linux_vm_hwm_bytes() -> Option<usize> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            let kb: usize = rest.split_whitespace().next()?.parse().ok()?;
            return Some(kb.saturating_mul(1024));
        }
    }
    None
}

#[cfg(not(target_os = "linux"))]
fn linux_vm_hwm_bytes() -> Option<usize> {
    None
}

fn fill_deterministic_bytes(base_offset: u64, buf: &mut [u8]) {
    for (idx, slot) in buf.iter_mut().enumerate() {
        let pos = base_offset.wrapping_add(idx as u64);
        *slot = (pos.wrapping_mul(31).wrapping_add(17) & 0xFF) as u8;
    }
}

fn generate_on_disk_fixture(path: &Path, total_bytes: u64) -> Duration {
    let start = Instant::now();
    let file = File::create(path).expect("create fixture file");
    let mut writer = BufWriter::with_capacity(GEN_BUFFER_BYTES, file);
    let mut chunk = vec![0u8; GEN_BUFFER_BYTES];
    let mut written: u64 = 0;

    while written < total_bytes {
        let remaining = total_bytes - written;
        let to_write = usize::try_from(remaining.min(GEN_BUFFER_BYTES as u64)).expect("chunk fit");
        fill_deterministic_bytes(written, &mut chunk[..to_write]);
        writer
            .write_all(&chunk[..to_write])
            .expect("write fixture chunk");
        written += to_write as u64;
    }
    writer.flush().expect("flush fixture");
    start.elapsed()
}

fn verify_file_window(path: &Path, offset: u64, len: usize) {
    let mut file = File::open(path).expect("open downloaded file for spot check");
    file.seek(SeekFrom::Start(offset)).expect("seek spot check");
    let mut actual = vec![0u8; len];
    file.read_exact(&mut actual).expect("read spot check");
    let mut expected = vec![0u8; len];
    fill_deterministic_bytes(offset, &mut expected);
    assert_eq!(
        actual, expected,
        "spot-check mismatch at byte offset {offset} (len {len})"
    );
}

fn to_mib(bytes: u64) -> f64 {
    bytes as f64 / (1024.0 * 1024.0)
}

fn mib_per_sec(bytes: u64, dur: Duration) -> f64 {
    let secs = dur.as_secs_f64();
    if secs > 0.0 {
        to_mib(bytes) / secs
    } else {
        0.0
    }
}

fn gbps(bytes: u64, dur: Duration) -> f64 {
    let secs = dur.as_secs_f64();
    if secs > 0.0 {
        (bytes as f64 * 8.0) / (secs * 1_000_000_000.0)
    } else {
        0.0
    }
}

#[tokio::test]
#[ignore = "5 GiB disk-backed release benchmark; run with --release -- --ignored --nocapture"]
async fn bench_5gib_throughput_ram_ceiling_and_resume_timing() {
    let total_bytes: u64 = std::env::var("VERQ_BENCH_BYTES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_BENCH_BYTES);
    let max_rss_delta_mib: u64 = std::env::var("VERQ_BENCH_MAX_RSS_MIB")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_MAX_RSS_DELTA_MIB);
    assert!(
        total_bytes > 2 * SLICE_QUANTUM_BYTES as u64,
        "VERQ_BENCH_BYTES must exceed 32 KiB"
    );

    let tmp = TempDirGuard::create("bench_5gib");
    let src_path = tmp.path().join("model_5gib.bin");
    let dst_path = tmp.path().join("fetched_5gib.bin");

    // Step 0: Stream fixture to disk before recording baseline RSS.
    let gen_dur = generate_on_disk_fixture(&src_path, total_bytes);
    let baseline_rss = current_rss_bytes().unwrap_or(0);
    let sampler = PeakRssSampler::start(baseline_rss);

    // Step 1: Disk-backed 16 KiB BLAKE3 bao-tree indexing.
    let index_start = Instant::now();
    let blob = BaoBlob::from_file(&src_path).expect("index 5 GiB file");
    let index_dur = index_start.elapsed();
    sampler.sample_now();

    let total_slices = blob.total_slices();
    let half_slices = total_slices / 2;
    let half_bytes = half_slices * SLICE_QUANTUM_BYTES as u64;
    let remaining_bytes = total_bytes - half_bytes;
    let total_units = (total_slices as u128) * RATE_PER_SLICE_USDC_ATOMIC;

    let host_id = Ed25519Identity::from_seed([0xB1; 32]);
    let buyer_id = Ed25519Identity::from_seed([0xB2; 32]);
    let pay_to = vec![
        0x20, 0x96, 0x93, 0xBC, 0x6A, 0xFC, 0x0C, 0x53, 0x28, 0xBA, 0x36, 0xFA, 0xF0, 0x3C, 0x51,
        0x4E, 0xF3, 0x12, 0x28, 0x7C,
    ];

    let host = IrohHost::spawn(
        host_id,
        blob,
        BASE_SEPOLIA_RAIL,
        RATE_PER_SLICE_USDC_ATOMIC,
        pay_to.clone(),
        CreditWindowParams {
            initial_bytes: 262_144,
            max_bytes: 4_194_304, // 4 MiB AIMD window ceiling
        },
        FaultMode::None,
    )
    .await
    .expect("spawn live 5 GiB iroh host");
    assert_eq!(host.quote().body.total_bytes, total_bytes);

    let session_id = [0x5E; 16];
    let buyer_nonce = [0x5F; 16];

    // Step 2: Phase 1 — Transfer first 50% over live QUIC with host-verified cumulative vouchers,
    // persist `.verq.resume`, and simulate a mid-transfer process crash.
    let buyer1 = IrohBuyer::bind(buyer_id.clone())
        .await
        .expect("bind buyer1");
    let mut adapter1 =
        TestnetSettlementHook::new(BASE_SEPOLIA_RAIL, pay_to.clone(), total_units, [0xB3; 32]);

    let phase1_start = Instant::now();
    let pause_res = buyer1
        .fetch_verified_to_file(
            FetchToFileRequest {
                host_addr: host.addr(),
                host_pubkey: host.public_key_bytes(),
                rail: BASE_SEPOLIA_RAIL.to_owned(),
                session_id,
                buyer_nonce,
                output_path: dst_path.clone(),
                max_reconnects: 2,
                stop_after_slices: Some(half_slices),
            },
            &mut adapter1,
        )
        .await;
    let phase1_dur = phase1_start.elapsed();
    sampler.sample_now();

    assert!(
        matches!(pause_res, Err(NodeError::StreamSeveredMidSlice { .. })),
        "expected clean mid-transfer checkpoint pause, got {pause_res:?}"
    );
    assert!(adapter1.voucher_updates() >= 1);
    assert_eq!(host.verifier_settlement_tx_count(), 0);
    assert!(IrohBuyer::resume_path_for(&dst_path).exists());
    buyer1.shutdown().await;

    // Append 8 KiB of simulated unverified mid-slice junk left behind by a SIGKILL mid-write.
    {
        let mut f = OpenOptions::new()
            .append(true)
            .open(&dst_path)
            .expect("open partial output");
        f.write_all(&[0xEE; 8_192]).expect("append simulated junk");
    }

    // Step 3: Phase 2 — Cold-start brand-new IrohBuyer (same TLS identity + voucher key),
    // resume from `.verq.resume`, finish remaining 50%, and execute single net host settlement.
    let resume_start = Instant::now();
    let buyer2 = IrohBuyer::bind(buyer_id)
        .await
        .expect("bind buyer2 for resume");
    let mut adapter2 =
        TestnetSettlementHook::new(BASE_SEPOLIA_RAIL, pay_to, total_units, [0xB3; 32]);

    let outcome = buyer2
        .fetch_verified_to_file(
            FetchToFileRequest {
                host_addr: host.addr(),
                host_pubkey: host.public_key_bytes(),
                rail: BASE_SEPOLIA_RAIL.to_owned(),
                session_id: [0x00; 16], // overridden by `.verq.resume`
                buyer_nonce: [0x00; 16],
                output_path: dst_path.clone(),
                max_reconnects: 3,
                stop_after_slices: None,
            },
            &mut adapter2,
        )
        .await
        .expect("resumed 5 GiB transfer must succeed");
    let phase2_dur = resume_start.elapsed();
    sampler.sample_now();

    // Step 4: Offline Quote + Receipt verification & constant-RAM spot checks across resume seam.
    let verify_start = Instant::now();
    verify_receipt_offline(
        &outcome.quote,
        &outcome.receipt,
        &host.public_key_bytes(),
        &buyer2.public_key_bytes(),
    )
    .expect("offline Quote + Receipt verification must pass");
    let verify_dur = verify_start.elapsed();

    assert_eq!(outcome.quote.body.total_bytes, total_bytes);
    assert_eq!(outcome.resumed_from_bytes, half_bytes);
    assert_eq!(outcome.total_bytes, total_bytes);
    assert_eq!(outcome.total_slices, total_slices);
    assert_eq!(outcome.receipt.body.verified_bytes, total_bytes);
    assert_eq!(outcome.receipt.body.verified_slices, total_slices);
    assert_eq!(outcome.receipt.body.settlement_ref.amount, total_units);
    assert!(outcome.receipt.host_sig.is_some());
    assert_eq!(host.verifier_settlement_tx_count(), 1);
    assert!(!IrohBuyer::resume_path_for(&dst_path).exists());
    assert_eq!(
        fs::metadata(&dst_path).expect("dst metadata").len(),
        total_bytes
    );

    let (h_slices, h_bytes, _, h_unpaid) = host
        .session_snapshot(&session_id)
        .expect("host session snapshot");
    assert_eq!(h_slices, total_slices);
    assert_eq!(h_bytes, total_bytes);
    assert_eq!(h_unpaid, 0);

    // Spot-check start, exact 50% crash/resume seam, and final trailing bytes in O(1) RAM.
    let window = usize::try_from(total_bytes.min(65_536)).expect("window fit");
    verify_file_window(&dst_path, 0, window);
    let seam_start = half_bytes.saturating_sub((window / 2) as u64);
    let seam_len =
        usize::try_from((total_bytes - seam_start).min(window as u64)).expect("seam fit");
    verify_file_window(&dst_path, seam_start, seam_len);
    verify_file_window(&dst_path, total_bytes - window as u64, window);

    let peak_rss = sampler.finish();
    let rss_delta = peak_rss.saturating_sub(baseline_rss) as u64;
    let total_transfer_dur = phase1_dur + phase2_dur;

    println!("\n=== VERQ 5 GiB Release Benchmark Report ===");
    println!(
        "  Fixture Size        : {} bytes ({:.2} MiB, {} slices)",
        total_bytes,
        to_mib(total_bytes),
        total_slices
    );
    println!(
        "  Fixture Generation  : {:.2}s ({:.1} MiB/s)",
        gen_dur.as_secs_f64(),
        mib_per_sec(total_bytes, gen_dur)
    );
    println!(
        "  Bao Indexing (disk) : {:.2}s ({:.1} MiB/s)",
        index_dur.as_secs_f64(),
        mib_per_sec(total_bytes, index_dur)
    );
    println!(
        "  Phase 1 (0% -> 50%) : {:.2}s | {:.1} MiB/s ({:.2} Gbps) | {} bytes",
        phase1_dur.as_secs_f64(),
        mib_per_sec(half_bytes, phase1_dur),
        gbps(half_bytes, phase1_dur),
        half_bytes
    );
    println!(
        "  Phase 2 (Resume)    : {:.2}s | {:.1} MiB/s ({:.2} Gbps) | {} bytes (resumed from {})",
        phase2_dur.as_secs_f64(),
        mib_per_sec(remaining_bytes, phase2_dur),
        gbps(remaining_bytes, phase2_dur),
        remaining_bytes,
        outcome.resumed_from_bytes
    );
    println!(
        "  Combined Transfer   : {:.2}s | {:.1} MiB/s ({:.2} Gbps) | 1 host net settlement tx",
        total_transfer_dur.as_secs_f64(),
        mib_per_sec(total_bytes, total_transfer_dur),
        gbps(total_bytes, total_transfer_dur)
    );
    println!(
        "  Offline Receipt Ver : {:.3} ms",
        verify_dur.as_secs_f64() * 1000.0
    );
    println!(
        "  RAM Baseline / Peak : {:.1} MiB / {:.1} MiB (delta {:.1} MiB, ceiling {} MiB)",
        to_mib(baseline_rss as u64),
        to_mib(peak_rss as u64),
        to_mib(rss_delta),
        max_rss_delta_mib
    );

    assert!(
        rss_delta <= max_rss_delta_mib * 1024 * 1024,
        "peak RSS delta {:.1} MiB exceeded {} MiB constant-RAM ceiling",
        to_mib(rss_delta),
        max_rss_delta_mib
    );

    buyer2.shutdown().await;
    host.shutdown().await;
}
