//! Normative slice quantum, AIMD credit-window bounds, and reconnect retry constants
//! (`docs/MARKET_SPEC.md §2.2, §5`).

/// Fixed VERQ verified slice quantum (16 KiB = 16 BLAKE3 1 KiB chunks in `bao-tree`).
pub const SLICE_QUANTUM_BYTES: usize = 16_384;

/// Default initial host AIMD credit window (256 KiB = 16 slices).
pub const DEFAULT_INITIAL_CREDIT_WINDOW_BYTES: u32 = 262_144;

/// Default maximum host AIMD credit window ceiling (4 MiB = 256 slices).
pub const DEFAULT_MAX_CREDIT_WINDOW_BYTES: u32 = 4_194_304;

/// Default additive AIMD window growth step (256 KiB).
pub const DEFAULT_CREDIT_WINDOW_STEP_BYTES: u32 = 262_144;

/// Minimum host AIMD credit window floor on multiplicative backoff (64 KiB = 4 slices).
pub const MIN_CREDIT_WINDOW_FLOOR_BYTES: u32 = 65_536;

/// Maximum unacked slice-range retransmissions allowed before a valid `SliceAck` advances progress.
pub const MAX_UNACKED_RETRIES_PER_WINDOW: u32 = 2;
