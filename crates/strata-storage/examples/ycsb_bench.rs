#![forbid(unsafe_code)]

//! YCSB-style A/B/C benchmark harness for [`strata_storage::LsmEngine`].
//!
//! Pure-`std` example binary (zero external dependencies) that measures real
//! `LsmEngine` operations against an isolated temporary directory under
//! `std::env::temp_dir()`.
//!
//! Default invocation:
//! ```text
//! cargo run --release -p strata-storage --example ycsb_bench
//! ```

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Instant;

use strata_common::{Result, StorageEngine, StrataError};
use strata_storage::{LsmEngine, LsmOptions, LsmStats};

const KEY_LEN: usize = 16; // "user" (4 bytes) + 12 ASCII digits
const BASE_SEED: u64 = 0x5943_5342_5F53_5452; // "YCSB_STR"
const ZIPFIAN_THETA: f64 = 0.99;
const MAX_WARMUP_OPS: usize = 2_000;
const MIB: usize = 1024 * 1024;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Distribution {
    Zipfian,
    Uniform,
}

impl fmt::Display for Distribution {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Distribution::Zipfian => write!(f, "zipfian"),
            Distribution::Uniform => write!(f, "uniform"),
        }
    }
}

#[derive(Debug, Clone)]
struct Config {
    records: u64,
    ops: usize,
    value_size: usize,
    sync_on_write: bool,
    dist: Distribution,
    memtable_mb: usize,
    cache_mb: usize,
    compact_after_load: bool,
    keep_dir: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            records: 50_000,
            ops: 50_000,
            value_size: 256,
            sync_on_write: false,
            dist: Distribution::Zipfian,
            memtable_mb: 4,
            cache_mb: 16,
            compact_after_load: false,
            keep_dir: false,
        }
    }
}

enum ParseOutcome {
    Run(Config),
    Help,
}

fn print_usage() {
    println!(
        "StrataDB LSM-Tree YCSB-A/B/C Benchmark\n\
         \n\
         USAGE:\n\
         \tcargo run --release -p strata-storage --example ycsb_bench -- [OPTIONS]\n\
         \n\
         OPTIONS:\n\
         \t--records <N>         Number of keys to load (default: 50000)\n\
         \t--ops <N>             Measured operations per workload (default: 50000)\n\
         \t--value-size <BYTES>  Value payload size in bytes (default: 256)\n\
         \t--sync-on-write       Enable fsync on every WAL append (default: false)\n\
         \t--dist <MODE>         Key distribution: zipfian | uniform (default: zipfian)\n\
         \t--memtable-mb <MB>    MemTable size in MiB (default: 4)\n\
         \t--cache-mb <MB>       LRU block cache size in MiB (default: 16)\n\
         \t--compact-after-load  Run full manual compact() after load flush (default: false)\n\
         \t--keep-dir            Keep the temporary DB directory on exit (default: false)\n\
         \t-h, --help            Show this help message"
    );
}

fn parse_args<I: IntoIterator<Item = String>>(
    args: I,
) -> std::result::Result<ParseOutcome, String> {
    let mut cfg = Config::default();
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(ParseOutcome::Help),
            "--records" => {
                let raw = next_value(&mut iter, "--records")?;
                cfg.records = raw
                    .parse::<u64>()
                    .map_err(|e| format!("invalid --records '{raw}': {e}"))?;
            }
            "--ops" => {
                let raw = next_value(&mut iter, "--ops")?;
                cfg.ops = raw
                    .parse::<usize>()
                    .map_err(|e| format!("invalid --ops '{raw}': {e}"))?;
            }
            "--value-size" => {
                let raw = next_value(&mut iter, "--value-size")?;
                cfg.value_size = raw
                    .parse::<usize>()
                    .map_err(|e| format!("invalid --value-size '{raw}': {e}"))?;
            }
            "--sync-on-write" => cfg.sync_on_write = true,
            "--dist" => {
                let raw = next_value(&mut iter, "--dist")?;
                cfg.dist = match raw.as_str() {
                    "zipfian" => Distribution::Zipfian,
                    "uniform" => Distribution::Uniform,
                    other => {
                        return Err(format!(
                            "invalid --dist '{other}': expected 'zipfian' or 'uniform'"
                        ));
                    }
                };
            }
            "--memtable-mb" => {
                let raw = next_value(&mut iter, "--memtable-mb")?;
                cfg.memtable_mb = raw
                    .parse::<usize>()
                    .map_err(|e| format!("invalid --memtable-mb '{raw}': {e}"))?;
            }
            "--cache-mb" => {
                let raw = next_value(&mut iter, "--cache-mb")?;
                cfg.cache_mb = raw
                    .parse::<usize>()
                    .map_err(|e| format!("invalid --cache-mb '{raw}': {e}"))?;
            }
            "--compact-after-load" => cfg.compact_after_load = true,
            "--keep-dir" => cfg.keep_dir = true,
            unknown => return Err(format!("unknown argument: {unknown}")),
        }
    }

    if cfg.records == 0 {
        return Err("--records must be > 0".to_string());
    }
    if cfg.records > 999_999_999_999 {
        return Err("--records must be <= 999999999999 (12-digit key format)".to_string());
    }
    if cfg.ops == 0 {
        return Err("--ops must be > 0".to_string());
    }
    if cfg.memtable_mb == 0 {
        return Err("--memtable-mb must be > 0".to_string());
    }
    if cfg.memtable_mb.checked_mul(MIB).is_none() {
        return Err("--memtable-mb overflows usize".to_string());
    }
    if cfg.cache_mb.checked_mul(MIB).is_none() {
        return Err("--cache-mb overflows usize".to_string());
    }

    Ok(ParseOutcome::Run(cfg))
}

fn next_value<I: Iterator<Item = String>>(
    iter: &mut I,
    flag: &str,
) -> std::result::Result<String, String> {
    iter.next()
        .ok_or_else(|| format!("missing value for {flag}"))
}

/// Deterministic `SplitMix64` PRNG (Steele et al., 2014).
#[derive(Clone)]
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        mix64(self.state)
    }

    /// Uniform float in `[0.0, 1.0)` with 53 bits of precision.
    fn next_f64(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64) * (1.0 / ((1u64 << 53) as f64))
    }

    /// Uniform integer in `[0, bound)` (for non-zero `bound`).
    fn next_range(&mut self, bound: u64) -> u64 {
        debug_assert!(bound > 0);
        // Lemire-style reduction keeps hot loops branch-light and deterministic.
        let r = self.next_u64();
        ((u128::from(r) * u128::from(bound)) >> 64) as u64
    }
}

fn mix64(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Deterministic key-ID generator supporting Uniform and Scrambled Zipfian
/// (Gray et al. 1994 / YCSB `ZipfianGenerator` with `theta = 0.99`, scrambled
/// via `SplitMix64` finalizer so hot keys span the keyspace).
struct KeyGenerator {
    dist: Distribution,
    n: u64,
    zetan: f64,
    alpha: f64,
    eta: f64,
    theta_pow_half: f64,
    rng: SplitMix64,
}

impl KeyGenerator {
    fn new(dist: Distribution, n: u64, seed: u64) -> Self {
        let (zetan, alpha, eta, theta_pow_half) = if dist == Distribution::Zipfian && n > 2 {
            let zetan = zeta(n, ZIPFIAN_THETA);
            let zeta2 = 1.0 + 0.5_f64.powf(ZIPFIAN_THETA);
            let alpha = 1.0 / (1.0 - ZIPFIAN_THETA);
            let eta = (1.0 - (2.0 / (n as f64)).powf(1.0 - ZIPFIAN_THETA)) / (1.0 - zeta2 / zetan);
            (zetan, alpha, eta, 0.5_f64.powf(ZIPFIAN_THETA))
        } else {
            (0.0, 0.0, 0.0, 0.0)
        };
        Self {
            dist,
            n,
            zetan,
            alpha,
            eta,
            theta_pow_half,
            rng: SplitMix64::new(seed),
        }
    }

    fn next_key_id(&mut self) -> u64 {
        if self.n <= 1 {
            return 0;
        }
        match self.dist {
            Distribution::Uniform => self.rng.next_range(self.n),
            Distribution::Zipfian => {
                let u = self.rng.next_f64();
                let rank = if self.n == 2 {
                    if u < 0.5 {
                        0
                    } else {
                        1
                    }
                } else {
                    let uz = u * self.zetan;
                    if uz < 1.0 {
                        0
                    } else if uz < 1.0 + self.theta_pow_half {
                        1
                    } else {
                        let base = (self.eta * u - self.eta + 1.0).max(0.0);
                        let raw = ((self.n as f64) * base.powf(self.alpha)) as u64;
                        raw.min(self.n - 1)
                    }
                };
                mix64(rank) % self.n
            }
        }
    }
}

fn zeta(n: u64, theta: f64) -> f64 {
    let mut sum = 0.0_f64;
    for i in 1..=n {
        sum += 1.0 / (i as f64).powf(theta);
    }
    sum
}

/// RAII guard for an isolated temporary directory under `std::env::temp_dir()`.
struct TempDirGuard {
    path: PathBuf,
    keep: bool,
}

impl TempDirGuard {
    fn create(prefix: &str, keep: bool) -> std::io::Result<Self> {
        let base = std::env::temp_dir();
        let pid = std::process::id();
        loop {
            let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate = base.join(format!("{prefix}-{pid}-{seq}"));
            match fs::create_dir(&candidate) {
                Ok(()) => {
                    return Ok(Self {
                        path: candidate,
                        keep,
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if !self.keep {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

/// Formats `user{:012}` into a fixed 16-byte stack buffer without heap formatting.
fn format_user_key(id: u64, buf: &mut [u8; KEY_LEN]) {
    buf[0..4].copy_from_slice(b"user");
    let mut rem = id;
    for slot in buf[4..KEY_LEN].iter_mut().rev() {
        *slot = b'0' + (rem % 10) as u8;
        rem /= 10;
    }
}

/// Builds a deterministic value payload of exact length `value_size`.
/// When `value_size >= 8`, bytes `0..8` store `key_id` in little-endian so
/// reads can verify both payload length and key-value association.
fn make_value(key_id: u64, tag: u64, value_size: usize) -> Vec<u8> {
    let mut val = vec![0u8; value_size];
    if value_size >= 8 {
        val[0..8].copy_from_slice(&key_id.to_le_bytes());
        let mut s = mix64(key_id ^ tag.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        for chunk in val[8..].chunks_mut(8) {
            s = mix64(s.wrapping_add(0x9E37_79B9_7F4A_7C15));
            let bytes = s.to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(&bytes[..n]);
        }
    } else if value_size > 0 {
        let b = (mix64(key_id ^ tag) & 0xFF) as u8;
        val.fill(b);
    }
    val
}

fn verify_value(key_id: u64, value: Option<Vec<u8>>, value_size: usize) -> Result<()> {
    let Some(bytes) = value else {
        return Err(StrataError::Corruption(format!(
            "missing key user{key_id:012} during benchmark read"
        )));
    };
    if bytes.len() != value_size {
        return Err(StrataError::Corruption(format!(
            "value length mismatch for user{key_id:012}: expected {value_size}, got {}",
            bytes.len()
        )));
    }
    if value_size >= 8 {
        let mut expected = [0u8; 8];
        expected.copy_from_slice(&bytes[0..8]);
        let actual_id = u64::from_le_bytes(expected);
        if actual_id != key_id {
            return Err(StrataError::Corruption(format!(
                "key-value mismatch for user{key_id:012}: header key_id was {actual_id}"
            )));
        }
    }
    Ok(())
}

/// Exact nearest-rank percentile on a non-empty sorted slice of nanosecond latencies.
fn percentile_nearest_rank(sorted: &[u64], pct: f64) -> u64 {
    debug_assert!(!sorted.is_empty());
    let len = sorted.len();
    let rank = ((pct / 100.0) * (len as f64)).ceil() as usize;
    let idx = rank.saturating_sub(1).min(len - 1);
    sorted[idx]
}

struct WorkloadSpec {
    name: &'static str,
    mix_label: &'static str,
    read_pct: u64,
    seed: u64,
}

struct WorkloadResult {
    name: &'static str,
    mix_label: &'static str,
    ops: usize,
    wall_ms: f64,
    throughput_ops_s: f64,
    mean_us: f64,
    p50_us: f64,
    p95_us: f64,
    p99_us: f64,
    max_us: f64,
    cache_hit_pct: Option<f64>,
}

fn run_workload(
    engine: &LsmEngine,
    cfg: &Config,
    spec: &WorkloadSpec,
    warmup_ops: usize,
) -> Result<WorkloadResult> {
    let mut key_gen = KeyGenerator::new(cfg.dist, cfg.records, spec.seed);
    let mut op_rng = SplitMix64::new(mix64(spec.seed ^ 0xA5A5_5A5A_1234_5678));
    let mut key_buf = [0u8; KEY_LEN];

    // Warmup phase (excluded from latency and cache-hit statistics).
    for i in 0..warmup_ops {
        let key_id = key_gen.next_key_id();
        format_user_key(key_id, &mut key_buf);
        let is_read = op_rng.next_range(100) < spec.read_pct;
        if is_read {
            let val = engine.get(&key_buf)?;
            verify_value(key_id, val, cfg.value_size)?;
        } else {
            let val = make_value(key_id, (i as u64).wrapping_add(1), cfg.value_size);
            engine.put(key_buf.to_vec(), val)?;
        }
    }

    let stats_before = engine.stats();
    let mut latencies_ns = Vec::with_capacity(cfg.ops);
    let wall_start = Instant::now();

    for i in 0..cfg.ops {
        let key_id = key_gen.next_key_id();
        format_user_key(key_id, &mut key_buf);
        let is_read = op_rng.next_range(100) < spec.read_pct;

        if is_read {
            let op_start = Instant::now();
            let res = engine.get(&key_buf)?;
            let elapsed_ns = op_start.elapsed().as_nanos().min(u64::MAX as u128) as u64;
            latencies_ns.push(elapsed_ns);
            verify_value(key_id, res, cfg.value_size)?;
        } else {
            let owned_key = key_buf.to_vec();
            let owned_val = make_value(
                key_id,
                (warmup_ops as u64).wrapping_add(i as u64).wrapping_add(1),
                cfg.value_size,
            );
            let op_start = Instant::now();
            engine.put(owned_key, owned_val)?;
            let elapsed_ns = op_start.elapsed().as_nanos().min(u64::MAX as u128) as u64;
            latencies_ns.push(elapsed_ns);
        }
    }

    let wall_elapsed = wall_start.elapsed();
    let stats_after = engine.stats();

    let hits_delta = stats_after
        .cache_hits
        .saturating_sub(stats_before.cache_hits);
    let misses_delta = stats_after
        .cache_misses
        .saturating_sub(stats_before.cache_misses);
    let total_lookups = hits_delta.saturating_add(misses_delta);
    let cache_hit_pct = if total_lookups > 0 {
        Some((hits_delta as f64) * 100.0 / (total_lookups as f64))
    } else {
        None
    };

    latencies_ns.sort_unstable();
    let sum_ns: u128 = latencies_ns.iter().map(|&x| u128::from(x)).sum();
    let mean_ns = (sum_ns as f64) / (latencies_ns.len() as f64);
    let p50_ns = percentile_nearest_rank(&latencies_ns, 50.0);
    let p95_ns = percentile_nearest_rank(&latencies_ns, 95.0);
    let p99_ns = percentile_nearest_rank(&latencies_ns, 99.0);
    let max_ns = *latencies_ns.last().unwrap_or(&0);

    let wall_secs = wall_elapsed.as_secs_f64();
    let throughput_ops_s = if wall_secs > 0.0 {
        (cfg.ops as f64) / wall_secs
    } else {
        0.0
    };

    Ok(WorkloadResult {
        name: spec.name,
        mix_label: spec.mix_label,
        ops: cfg.ops,
        wall_ms: wall_secs * 1_000.0,
        throughput_ops_s,
        mean_us: mean_ns / 1_000.0,
        p50_us: (p50_ns as f64) / 1_000.0,
        p95_us: (p95_ns as f64) / 1_000.0,
        p99_us: (p99_ns as f64) / 1_000.0,
        max_us: (max_ns as f64) / 1_000.0,
        cache_hit_pct,
    })
}

fn format_levels(stats: &LsmStats) -> String {
    let mut parts = Vec::new();
    for (idx, (&count, &bytes)) in stats
        .level_file_counts
        .iter()
        .zip(stats.level_bytes.iter())
        .enumerate()
    {
        if count > 0 || bytes > 0 {
            parts.push(format!(
                "L{idx}: {count} files ({:.2} MiB)",
                (bytes as f64) / (MIB as f64)
            ));
        }
    }
    if parts.is_empty() {
        "none (all levels empty)".to_string()
    } else {
        parts.join(", ")
    }
}

fn print_stats(label: &str, stats: &LsmStats) {
    println!("  {label}:");
    println!(
        "    next_seq={}  active_memtable={} B  immutable_memtables={}",
        stats.next_seq, stats.active_memtable_bytes, stats.immutable_memtables
    );
    println!(
        "    flushes_completed={}  compactions_completed={}",
        stats.flushes_completed, stats.compactions_completed
    );
    println!(
        "    cache_hits={}  cache_misses={}  cache_bytes_used={} B",
        stats.cache_hits, stats.cache_misses, stats.cache_bytes_used
    );
    println!("    levels: {}", format_levels(stats));
}

fn read_cpu_model() -> String {
    let Ok(text) = fs::read_to_string("/proc/cpuinfo") else {
        return "unknown".to_string();
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("model name") {
            if let Some((_, val)) = rest.split_once(':') {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    return trimmed.to_string();
                }
            }
        }
    }
    "unknown".to_string()
}

fn read_mem_total() -> String {
    let Ok(text) = fs::read_to_string("/proc/meminfo") else {
        return "unknown".to_string();
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    "unknown".to_string()
}

fn read_kernel_version() -> String {
    fs::read_to_string("/proc/version")
        .ok()
        .and_then(|s| s.lines().next().map(|l| l.trim().to_string()))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}

fn read_block_rotational() -> String {
    let Ok(entries) = fs::read_dir("/sys/block") else {
        return "unknown".to_string();
    };
    let mut items = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("loop") || name.starts_with("ram") {
            continue;
        }
        let rot_path = entry.path().join("queue").join("rotational");
        if let Ok(raw) = fs::read_to_string(rot_path) {
            let val = raw.trim();
            if !val.is_empty() {
                items.push(format!("{name}={val}"));
            }
        }
    }
    items.sort();
    if items.is_empty() {
        "unknown".to_string()
    } else {
        items.join(", ")
    }
}

fn print_environment() {
    let cpus = thread::available_parallelism()
        .map(|n| n.get().to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    println!("Environment:");
    println!(
        "  os/arch           : {}/{}",
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    println!("  cpu model         : {}", read_cpu_model());
    println!("  logical cpus      : {cpus}");
    println!("  mem total         : {}", read_mem_total());
    println!("  kernel            : {}", read_kernel_version());
    println!("  block rotational  : {}", read_block_rotational());
}

fn print_config(cfg: &Config, opts: &LsmOptions, warmup_ops: usize, db_dir: &Path) {
    println!("Configuration:");
    println!("  db_dir                       : {}", db_dir.display());
    println!("  records                      : {}", cfg.records);
    println!("  ops per workload             : {}", cfg.ops);
    println!("  warmup ops (excluded)        : {warmup_ops}");
    println!("  key_size_bytes               : {KEY_LEN} (format user{{:012}})");
    println!("  value_size_bytes             : {}", cfg.value_size);
    match cfg.dist {
        Distribution::Zipfian => println!(
            "  distribution                 : zipfian (scrambled, theta={ZIPFIAN_THETA:.2}, prng=SplitMix64, base_seed=0x{BASE_SEED:016X})"
        ),
        Distribution::Uniform => println!(
            "  distribution                 : uniform (prng=SplitMix64, base_seed=0x{BASE_SEED:016X})"
        ),
    }
    println!(
        "  memtable_size_bytes          : {} ({} MiB)",
        opts.memtable_size_bytes, cfg.memtable_mb
    );
    println!(
        "  max_immutable_memtables      : {}",
        opts.max_immutable_memtables
    );
    println!("  block_size_bytes             : {}", opts.block_size_bytes);
    println!(
        "  block_cache_bytes            : {} ({} MiB)",
        opts.block_cache_bytes, cfg.cache_mb
    );
    println!(
        "  bloom_bits_per_key           : {}",
        opts.bloom_bits_per_key
    );
    println!(
        "  l0_compaction_trigger        : {}",
        opts.l0_compaction_trigger
    );
    println!("  max_levels                   : {}", opts.max_levels);
    println!("  l1_max_bytes                 : {}", opts.l1_max_bytes);
    println!(
        "  level_size_multiplier        : {}",
        opts.level_size_multiplier
    );
    println!("  sync_on_write                : {}", opts.sync_on_write);
    println!(
        "  enable_background_compaction : {}",
        opts.enable_background_compaction
    );
    println!(
        "  compact_after_load           : {}",
        cfg.compact_after_load
    );
    println!("  keep_dir                     : {}", cfg.keep_dir);
    println!("  lsm_rng_seed                 : 0x{:016X}", opts.rng_seed);
}

fn run(cfg: Config) -> Result<()> {
    let temp = TempDirGuard::create("strata-ycsb", cfg.keep_dir)?;
    let opts = LsmOptions {
        memtable_size_bytes: cfg.memtable_mb * MIB,
        block_cache_bytes: cfg.cache_mb * MIB,
        sync_on_write: cfg.sync_on_write,
        ..LsmOptions::default()
    };
    let warmup_ops = MAX_WARMUP_OPS.min(cfg.ops / 10);

    println!("=== StrataDB Phase 1 YCSB-A/B/C Benchmark ===");
    print_environment();
    println!();
    print_config(&cfg, &opts, warmup_ops, temp.path());
    println!();

    let engine = LsmEngine::open_with_options(temp.path(), opts)?;

    // Load phase: sequential user keys 0..records, then flush() to persist SSTables.
    let mut key_buf = [0u8; KEY_LEN];
    let load_start = Instant::now();
    for id in 0..cfg.records {
        format_user_key(id, &mut key_buf);
        let val = make_value(id, 0, cfg.value_size);
        engine.put(key_buf.to_vec(), val)?;
    }
    let write_elapsed = load_start.elapsed();
    let flush_start = Instant::now();
    engine.flush()?;
    let flush_elapsed = flush_start.elapsed();
    let compact_elapsed = if cfg.compact_after_load {
        let start = Instant::now();
        engine.compact()?;
        Some(start.elapsed())
    } else {
        None
    };
    let total_load_elapsed = load_start.elapsed();
    let load_tput = if total_load_elapsed.as_secs_f64() > 0.0 {
        (cfg.records as f64) / total_load_elapsed.as_secs_f64()
    } else {
        0.0
    };

    println!("Load Phase:");
    println!(
        "  records={}  write={:.2} ms  flush={:.2} ms{}  total={:.2} ms  throughput={:.0} ops/s",
        cfg.records,
        write_elapsed.as_secs_f64() * 1_000.0,
        flush_elapsed.as_secs_f64() * 1_000.0,
        compact_elapsed
            .map(|d| format!("  compact={:.2} ms", d.as_secs_f64() * 1_000.0))
            .unwrap_or_default(),
        total_load_elapsed.as_secs_f64() * 1_000.0,
        load_tput
    );
    print_stats("Post-load LsmStats", &engine.stats());
    println!();

    let workloads = [
        WorkloadSpec {
            name: "YCSB-A",
            mix_label: "50%R/50%U",
            read_pct: 50,
            seed: mix64(BASE_SEED ^ 0x01),
        },
        WorkloadSpec {
            name: "YCSB-B",
            mix_label: "95%R/5%U",
            read_pct: 95,
            seed: mix64(BASE_SEED ^ 0x02),
        },
        WorkloadSpec {
            name: "YCSB-C",
            mix_label: "100%R/0%U",
            read_pct: 100,
            seed: mix64(BASE_SEED ^ 0x03),
        },
    ];

    let mut results = Vec::with_capacity(workloads.len());
    for spec in &workloads {
        results.push(run_workload(&engine, &cfg, spec, warmup_ops)?);
    }

    println!("Workload Results (nearest-rank latency percentiles, warmup excluded):");
    println!(
        "{:<8} {:<10} {:>8} {:>10} {:>12} {:>9} {:>9} {:>9} {:>9} {:>10} {:>10}",
        "Workload",
        "Mix",
        "Ops",
        "Wall(ms)",
        "Tput(ops/s)",
        "Mean(us)",
        "P50(us)",
        "P95(us)",
        "P99(us)",
        "Max(us)",
        "CacheHit%"
    );
    println!("{}", "-".repeat(114));
    for r in &results {
        let hit_str = match r.cache_hit_pct {
            Some(pct) => format!("{pct:.2}%"),
            None => "n/a".to_string(),
        };
        println!(
            "{:<8} {:<10} {:>8} {:>10.2} {:>12.0} {:>9.2} {:>9.2} {:>9.2} {:>9.2} {:>10.2} {:>10}",
            r.name,
            r.mix_label,
            r.ops,
            r.wall_ms,
            r.throughput_ops_s,
            r.mean_us,
            r.p50_us,
            r.p95_us,
            r.p99_us,
            r.max_us,
            hit_str
        );
    }
    println!();

    print_stats("Post-benchmark LsmStats", &engine.stats());

    engine.close()?;
    if cfg.keep_dir {
        println!("Kept temporary DB directory: {}", temp.path().display());
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match parse_args(args) {
        Ok(ParseOutcome::Help) => {
            print_usage();
            ExitCode::SUCCESS
        }
        Ok(ParseOutcome::Run(cfg)) => match run(cfg) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("benchmark error: {e}");
                ExitCode::FAILURE
            }
        },
        Err(msg) => {
            eprintln!("argument error: {msg}");
            eprintln!("Run with --help for usage.");
            ExitCode::FAILURE
        }
    }
}
