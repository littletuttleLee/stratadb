#![forbid(unsafe_code)]

use std::env;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process;

use strata_common::{Clock, ManualClock, Result, StorageEngine, StrataError, SystemClock};
use strata_storage::{InMemoryEngine, LsmEngine, LsmOptions, LsmStats};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const DEFAULT_DATA_DIR: &str = "./strata-data";

#[derive(Debug)]
enum CliError {
    Usage(String),
    Runtime(StrataError),
}

impl CliError {
    fn exit_code(&self) -> i32 {
        match self {
            CliError::Usage(_) => 2,
            CliError::Runtime(_) => 1,
        }
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CliError::Usage(msg) => {
                writeln!(f, "{msg}")?;
                write!(f, "Run `strata-cli --help` for usage.")
            }
            CliError::Runtime(err) => write!(f, "Error: {err}"),
        }
    }
}

impl From<StrataError> for CliError {
    fn from(err: StrataError) -> Self {
        CliError::Runtime(err)
    }
}

impl From<io::Error> for CliError {
    fn from(err: io::Error) -> Self {
        CliError::Runtime(StrataError::from(err))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Command {
    Help,
    Version,
    Status,
    Put {
        data_dir: PathBuf,
        key: Vec<u8>,
        value: Vec<u8>,
    },
    Get {
        data_dir: PathBuf,
        key: Vec<u8>,
        hex: bool,
    },
    Delete {
        data_dir: PathBuf,
        key: Vec<u8>,
    },
    Scan {
        data_dir: PathBuf,
        range: Option<(Vec<u8>, Vec<u8>)>,
        hex: bool,
    },
    Compact {
        data_dir: PathBuf,
    },
}

fn format_help() -> String {
    format!(
        "\
StrataDB CLI v{VERSION}

USAGE:
    strata-cli [OPTIONS] <COMMAND> [ARGS...]

COMMANDS:
    status                    Show workspace phase status and run a storage contract self-check
    put <key> <value>         Write a key-value pair (durable WAL sync)
    get <key>                 Read a key's value; prints `(not found)` with exit 0 if missing
    delete <key>              Delete a key (idempotent on missing keys)
    scan [<start> <end>]      Scan live keys in half-open [start, end), or all keys if omitted / --all
    compact                   Run full leveled compaction and print engine statistics
    help                      Print this help message
    --version, -V             Print version information
    --help, -h                Print this help message

OPTIONS:
    --data-dir <DIR>          Database directory (default: {DEFAULT_DATA_DIR})
    --path <DIR>              Alias for --data-dir <DIR> (default: {DEFAULT_DATA_DIR})
    --hex                     Interpret keys/values as bare ASCII hex and emit lowercase hex
    --all                     Scan all live keys (for `scan` only; takes no range arguments)
    --                        End of options; remaining arguments are treated verbatim

NOTES:
    - `get` prints `(not found)` to stdout with exit 0 when missing; an empty value prints an empty line with exit 0.
    - `scan` uses half-open [start, end); bare `scan` or `scan --all` scans all live keys.
    - `scan` prints `<key>=<value>` per line (ASCII control and non-UTF-8 bytes are \\xNN-escaped unless --hex).
    - Flags may appear before or after the subcommand (prior to `--`), but --data-dir/--path cannot be duplicated or mixed.

EXIT CODES:
    0    Success (including missing `get`, idempotent `delete`, and empty `scan`)
    1    Runtime StrataError / I/O / corruption error
    2    Unknown command or invalid CLI usage
"
    )
}

fn run_self_check() -> Result<()> {
    let clock = ManualClock::new(0);
    let ts = clock.advance(42);
    if ts != 42 {
        return Err(StrataError::Internal(
            "ManualClock failed to advance".to_string(),
        ));
    }

    let engine = InMemoryEngine::new();
    let key = b"__strata_healthcheck__".to_vec();
    let val = b"ok".to_vec();

    engine.put(key.clone(), val.clone())?;
    let fetched = engine.get(&key)?;
    if fetched.as_deref() != Some(val.as_slice()) {
        return Err(StrataError::Corruption(
            "healthcheck read mismatch".to_string(),
        ));
    }

    let scanned = engine.scan(b"__strata_", b"__strata`")?;
    if scanned.len() != 1 {
        return Err(StrataError::Corruption(
            "healthcheck scan mismatch".to_string(),
        ));
    }

    engine.delete(&key)?;
    if engine.get(&key)?.is_some() {
        return Err(StrataError::Corruption(
            "healthcheck delete mismatch".to_string(),
        ));
    }
    engine.flush()?;
    Ok(())
}

fn format_status() -> Result<String> {
    let sys_now = SystemClock::new().now();
    run_self_check()?;
    Ok(format!(
        "StrataDB v{VERSION}\n\
         Phase: 1 (LSM-Tree Storage Engine)\n\
         System timestamp (ms): {sys_now}\n\
         Core contract: {}\n\
         Storage layer: {}\n\
         Storage contract self-check: OK\n",
        strata_common::module_info(),
        strata_storage::module_info(),
    ))
}

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_hex(input: &OsStr) -> std::result::Result<Vec<u8>, CliError> {
    let Some(s) = input.to_str() else {
        return Err(CliError::Usage(format!(
            "Invalid hex input (non-UTF-8): {}",
            input.to_string_lossy()
        )));
    };
    let bytes = s.as_bytes();
    let (pairs, rem) = bytes.as_chunks::<2>();
    if !rem.is_empty() {
        return Err(CliError::Usage(format!(
            "Invalid hex input `{s}`: odd length ({})",
            bytes.len()
        )));
    }
    let mut out = Vec::with_capacity(pairs.len());
    for &[hi_b, lo_b] in pairs {
        let hi = decode_hex_nibble(hi_b).ok_or_else(|| {
            CliError::Usage(format!(
                "Invalid hex input `{s}`: contains non-hexadecimal character"
            ))
        })?;
        let lo = decode_hex_nibble(lo_b).ok_or_else(|| {
            CliError::Usage(format!(
                "Invalid hex input `{s}`: contains non-hexadecimal character"
            ))
        })?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn format_bytes_display(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        for ch in chunk.valid().chars() {
            if ch.is_ascii_control() {
                let _ = write!(out, "\\x{:02x}", ch as u8);
            } else {
                out.push(ch);
            }
        }
        for &b in chunk.invalid() {
            let _ = write!(out, "\\x{b:02x}");
        }
    }
    out
}

fn format_value(bytes: &[u8], hex: bool) -> String {
    if hex {
        encode_hex(bytes)
    } else {
        format_bytes_display(bytes)
    }
}

fn os_str_to_bytes(s: &OsStr) -> std::result::Result<Vec<u8>, CliError> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Ok(s.as_bytes().to_vec())
    }
    #[cfg(not(unix))]
    {
        s.to_str()
            .map(|utf8| utf8.as_bytes().to_vec())
            .ok_or_else(|| {
                CliError::Usage(format!(
                    "Non-UTF-8 argument is unsupported on this platform: {}",
                    s.to_string_lossy()
                ))
            })
    }
}

fn decode_arg(input: &OsStr, hex: bool) -> std::result::Result<Vec<u8>, CliError> {
    if hex {
        decode_hex(input)
    } else {
        os_str_to_bytes(input)
    }
}

fn strip_flag_value_prefix(arg: &OsStr, prefix: &str) -> Option<OsString> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        arg.as_bytes()
            .strip_prefix(prefix.as_bytes())
            .map(|rest| OsStr::from_bytes(rest).to_os_string())
    }
    #[cfg(not(unix))]
    {
        arg.to_str()
            .and_then(|s| s.strip_prefix(prefix))
            .map(OsString::from)
    }
}

fn set_data_dir(
    slot: &mut Option<PathBuf>,
    flag_name: &str,
    value: OsString,
) -> std::result::Result<(), CliError> {
    if slot.is_some() {
        return Err(CliError::Usage(
            "Duplicate or conflicting --data-dir/--path option".to_string(),
        ));
    }
    if value.is_empty() {
        return Err(CliError::Usage(format!(
            "Option {flag_name} requires a non-empty directory path"
        )));
    }
    *slot = Some(PathBuf::from(value));
    Ok(())
}

/// Parses CLI arguments after `argv[0]`.
fn parse_args(args: impl IntoIterator<Item = OsString>) -> std::result::Result<Command, CliError> {
    let mut iter = args.into_iter();
    let Some(first) = iter.next() else {
        return Ok(Command::Help);
    };

    let mut data_dir: Option<PathBuf> = None;
    let mut hex = false;
    let mut all = false;
    let mut help_flag = false;
    let mut version_flag = false;
    let mut end_of_options = false;
    let mut positionals: Vec<OsString> = Vec::new();
    let mut raw_count: usize = 0;

    let mut next_arg = Some(first);
    while let Some(token) = next_arg {
        raw_count += 1;
        if end_of_options {
            positionals.push(token);
        } else if let Some(val) = strip_flag_value_prefix(&token, "--data-dir=") {
            set_data_dir(&mut data_dir, "--data-dir", val)?;
        } else if let Some(val) = strip_flag_value_prefix(&token, "--path=") {
            set_data_dir(&mut data_dir, "--path", val)?;
        } else if token == "--data-dir" {
            let val = iter.next().ok_or_else(|| {
                CliError::Usage("Option --data-dir requires a directory argument".to_string())
            })?;
            raw_count += 1;
            set_data_dir(&mut data_dir, "--data-dir", val)?;
        } else if token == "--path" {
            let val = iter.next().ok_or_else(|| {
                CliError::Usage("Option --path requires a directory argument".to_string())
            })?;
            raw_count += 1;
            set_data_dir(&mut data_dir, "--path", val)?;
        } else if token == "--hex" {
            hex = true;
        } else if token == "--all" {
            all = true;
        } else if token == "--help" || token == "-h" {
            help_flag = true;
        } else if token == "--version" || token == "-V" {
            version_flag = true;
        } else if token == "--" {
            end_of_options = true;
        } else if token == "-" {
            positionals.push(token);
        } else if token.as_encoded_bytes().starts_with(b"-") {
            return Err(CliError::Usage(format!(
                "Unknown option: {}",
                token.to_string_lossy()
            )));
        } else {
            positionals.push(token);
        }
        next_arg = iter.next();
    }

    if help_flag {
        if raw_count != 1 {
            return Err(CliError::Usage(
                "`--help` / `-h` does not accept additional flags or arguments".to_string(),
            ));
        }
        return Ok(Command::Help);
    }
    if version_flag {
        if raw_count != 1 {
            return Err(CliError::Usage(
                "`--version` / `-V` does not accept additional flags or arguments".to_string(),
            ));
        }
        return Ok(Command::Version);
    }

    let Some((cmd_os, rest)) = positionals.split_first() else {
        return Err(CliError::Usage("Missing command".to_string()));
    };
    let Some(cmd) = cmd_os.to_str() else {
        return Err(CliError::Usage(format!(
            "Unknown command: {}",
            cmd_os.to_string_lossy()
        )));
    };

    match cmd {
        "help" => {
            if data_dir.is_some() || hex || all || !rest.is_empty() {
                return Err(CliError::Usage(
                    "`help` does not accept flags or additional arguments".to_string(),
                ));
            }
            Ok(Command::Help)
        }
        "status" => {
            if data_dir.is_some() || hex || all || !rest.is_empty() {
                return Err(CliError::Usage(
                    "`status` does not accept flags or additional arguments".to_string(),
                ));
            }
            Ok(Command::Status)
        }
        "put" => {
            if all {
                return Err(CliError::Usage(
                    "Option `--all` is only valid with `scan`".to_string(),
                ));
            }
            if rest.len() != 2 {
                return Err(CliError::Usage(format!(
                    "`put` requires exactly 2 arguments (<key> <value>), got {}",
                    rest.len()
                )));
            }
            let key = decode_arg(&rest[0], hex)?;
            let value = decode_arg(&rest[1], hex)?;
            Ok(Command::Put {
                data_dir: data_dir.unwrap_or_else(|| PathBuf::from(DEFAULT_DATA_DIR)),
                key,
                value,
            })
        }
        "get" => {
            if all {
                return Err(CliError::Usage(
                    "Option `--all` is only valid with `scan`".to_string(),
                ));
            }
            if rest.len() != 1 {
                return Err(CliError::Usage(format!(
                    "`get` requires exactly 1 argument (<key>), got {}",
                    rest.len()
                )));
            }
            let key = decode_arg(&rest[0], hex)?;
            Ok(Command::Get {
                data_dir: data_dir.unwrap_or_else(|| PathBuf::from(DEFAULT_DATA_DIR)),
                key,
                hex,
            })
        }
        "delete" => {
            if all {
                return Err(CliError::Usage(
                    "Option `--all` is only valid with `scan`".to_string(),
                ));
            }
            if rest.len() != 1 {
                return Err(CliError::Usage(format!(
                    "`delete` requires exactly 1 argument (<key>), got {}",
                    rest.len()
                )));
            }
            let key = decode_arg(&rest[0], hex)?;
            Ok(Command::Delete {
                data_dir: data_dir.unwrap_or_else(|| PathBuf::from(DEFAULT_DATA_DIR)),
                key,
            })
        }
        "scan" => {
            let range = if all {
                if !rest.is_empty() {
                    return Err(CliError::Usage(
                        "`scan --all` does not accept range arguments".to_string(),
                    ));
                }
                None
            } else {
                match rest {
                    [] => None,
                    [start_os, end_os] => {
                        Some((decode_arg(start_os, hex)?, decode_arg(end_os, hex)?))
                    }
                    _ => {
                        return Err(CliError::Usage(format!(
                            "`scan` requires 0 arguments (or `--all`) or 2 arguments (<start> <end>), got {}",
                            rest.len()
                        )));
                    }
                }
            };
            Ok(Command::Scan {
                data_dir: data_dir.unwrap_or_else(|| PathBuf::from(DEFAULT_DATA_DIR)),
                range,
                hex,
            })
        }
        "compact" => {
            if hex || all {
                return Err(CliError::Usage(
                    "`compact` does not accept `--hex` or `--all`".to_string(),
                ));
            }
            if !rest.is_empty() {
                return Err(CliError::Usage(format!(
                    "`compact` does not accept positional arguments, got {}",
                    rest.len()
                )));
            }
            Ok(Command::Compact {
                data_dir: data_dir.unwrap_or_else(|| PathBuf::from(DEFAULT_DATA_DIR)),
            })
        }
        other => Err(CliError::Usage(format!("Unknown command: {other}"))),
    }
}

fn open_engine(data_dir: &Path, sync_on_write: bool) -> Result<LsmEngine> {
    let options = LsmOptions {
        sync_on_write,
        enable_background_compaction: false,
        ..LsmOptions::default()
    };
    LsmEngine::open_with_options(data_dir, options)
}

fn format_compact_summary(stats: &LsmStats) -> String {
    let levels = stats
        .level_file_counts
        .iter()
        .zip(stats.level_bytes.iter())
        .enumerate()
        .map(|(i, (files, bytes))| format!("L{i}={files}({bytes}B)"))
        .collect::<Vec<_>>()
        .join(" ");
    let total_sst_files: usize = stats.level_file_counts.iter().sum();
    let total_sst_bytes: u64 = stats
        .level_bytes
        .iter()
        .copied()
        .fold(0u64, u64::saturating_add);
    format!(
        "Compaction completed\n\
         flushes_completed: {}\n\
         compactions_completed: {}\n\
         next_seq: {}\n\
         levels: {levels}\n\
         total_sst_files: {total_sst_files}\n\
         total_sst_bytes: {total_sst_bytes}\n",
        stats.flushes_completed, stats.compactions_completed, stats.next_seq,
    )
}

/// Writes `text` to `out`. Returns `Ok(false)` on `BrokenPipe` so callers exit cleanly with 0.
fn write_stdout(out: &mut impl Write, text: &str) -> std::result::Result<bool, CliError> {
    match out.write_all(text.as_bytes()) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(false),
        Err(err) => Err(CliError::from(err)),
    }
}

fn dispatch(
    args: impl IntoIterator<Item = OsString>,
    out: &mut impl Write,
) -> std::result::Result<(), CliError> {
    let cmd = parse_args(args)?;
    match cmd {
        Command::Help => {
            let _ = write_stdout(out, &format_help())?;
            Ok(())
        }
        Command::Version => {
            let _ = write_stdout(out, &format!("strata-cli {VERSION}\n"))?;
            Ok(())
        }
        Command::Status => {
            let text = format_status()?;
            let _ = write_stdout(out, &text)?;
            Ok(())
        }
        Command::Put {
            data_dir,
            key,
            value,
        } => {
            let engine = open_engine(&data_dir, true)?;
            let res = engine.put(key, value);
            let close_res = engine.close();
            res?;
            close_res?;
            Ok(())
        }
        Command::Get { data_dir, key, hex } => {
            let engine = open_engine(&data_dir, false)?;
            let res = engine.get(&key);
            let close_res = engine.close();
            let value = res?;
            close_res?;
            let line = match value {
                Some(v) => format!("{}\n", format_value(&v, hex)),
                None => "(not found)\n".to_string(),
            };
            let _ = write_stdout(out, &line)?;
            Ok(())
        }
        Command::Delete { data_dir, key } => {
            let engine = open_engine(&data_dir, true)?;
            let res = engine.delete(&key);
            let close_res = engine.close();
            res?;
            close_res?;
            Ok(())
        }
        Command::Scan {
            data_dir,
            range,
            hex,
        } => {
            let engine = open_engine(&data_dir, false)?;
            let res = match range {
                Some((start, end)) => engine.scan(&start, &end),
                None => engine.scan_all(),
            };
            let close_res = engine.close();
            let pairs = res?;
            close_res?;
            for (k, v) in pairs {
                let line = format!("{}={}\n", format_value(&k, hex), format_value(&v, hex));
                if !write_stdout(out, &line)? {
                    break;
                }
            }
            Ok(())
        }
        Command::Compact { data_dir } => {
            let engine = open_engine(&data_dir, false)?;
            let res = engine.compact().map(|()| engine.stats());
            let close_res = engine.close();
            let stats = res?;
            close_res?;
            let _ = write_stdout(out, &format_compact_summary(&stats))?;
            Ok(())
        }
    }
}

fn main() {
    let args = env::args_os().skip(1);
    let mut stdout = io::stdout().lock();
    if let Err(err) = dispatch(args, &mut stdout) {
        let _ = writeln!(io::stderr(), "{err}");
        process::exit(err.exit_code());
    }
    if let Err(err) = stdout.flush() {
        if err.kind() != io::ErrorKind::BrokenPipe {
            let _ = writeln!(io::stderr(), "{}", CliError::from(err));
            process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = env::temp_dir().join(format!(
                "strata_cli_test_{}_{}_{}",
                process::id(),
                id,
                label
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create temp test dir");
            Self(path)
        }

        fn child(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct FailingWriter {
        kind: io::ErrorKind,
    }

    impl Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(self.kind, "simulated write failure"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::new(self.kind, "simulated flush failure"))
        }
    }

    fn os_args(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    fn run_ok(args: Vec<OsString>) -> String {
        let mut out = Vec::new();
        dispatch(args, &mut out).expect("dispatch should succeed");
        String::from_utf8(out).expect("CLI output should be valid UTF-8")
    }

    fn run_err(args: Vec<OsString>) -> CliError {
        let mut out = Vec::new();
        let err = dispatch(args, &mut out).expect_err("dispatch should fail");
        assert!(out.is_empty(), "stdout must stay empty on error");
        err
    }

    fn assert_usage_err(args: &[&str]) {
        let err = parse_args(os_args(args)).expect_err("expected usage error");
        assert_eq!(
            err.exit_code(),
            2,
            "expected exit 2 for args {args:?}: {err}"
        );
    }

    #[test]
    fn self_check_succeeds() {
        run_self_check().expect("self-check should pass");
    }

    #[test]
    fn hex_encode_and_decode_valid_cases() {
        assert_eq!(decode_hex(OsStr::new("")).unwrap(), Vec::<u8>::new());
        assert_eq!(encode_hex(&[]), "");
        assert_eq!(decode_hex(OsStr::new("00")).unwrap(), vec![0x00]);
        assert_eq!(decode_hex(OsStr::new("ff")).unwrap(), vec![0xff]);
        assert_eq!(decode_hex(OsStr::new("FF")).unwrap(), vec![0xff]);
        assert_eq!(
            decode_hex(OsStr::new("DeAdBeEf0123456789aBcDeF")).unwrap(),
            vec![0xde, 0xad, 0xbe, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]
        );
        assert_eq!(
            encode_hex(&[0x00, 0x0a, 0xde, 0xad, 0xbe, 0xef, 0xff]),
            "000adeadbeefff"
        );

        let all_bytes: Vec<u8> = (0u8..=255).collect();
        let encoded = encode_hex(&all_bytes);
        assert_eq!(encoded.len(), 512);
        assert!(encoded
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        assert_eq!(decode_hex(OsStr::new(&encoded)).unwrap(), all_bytes);
    }

    #[test]
    fn hex_decode_rejects_invalid_inputs() {
        for bad in [
            "a", "abc", "0", "0x41", "0X41", " 41", "41 ", "41 42", "41_42", "-1", "zz", "4g",
            "g4", "\n", "4\t",
        ] {
            let err = decode_hex(OsStr::new(bad)).expect_err("expected hex error");
            assert_eq!(err.exit_code(), 2, "bad hex `{bad}` should exit 2");
        }

        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let raw = OsStr::from_bytes(&[b'4', 0xff]);
            let err = decode_hex(raw).expect_err("non-UTF-8 hex should fail");
            assert_eq!(err.exit_code(), 2);
        }
    }

    #[test]
    fn format_bytes_display_handles_utf8_controls_and_invalid_bytes() {
        assert_eq!(format_bytes_display(b""), "");
        assert_eq!(format_bytes_display(b"hello world"), "hello world");
        assert_eq!(format_bytes_display(b"a=b"), "a=b");
        assert_eq!(format_bytes_display(b"c=d"), "c=d");
        assert_eq!(format_bytes_display(b"a\\b"), "a\\b");
        assert_eq!(format_bytes_display("中文🚀".as_bytes()), "中文🚀");
        assert_eq!(
            format_bytes_display(b"\0\n\r\t\x1b\x1f \x7f"),
            "\\x00\\x0a\\x0d\\x09\\x1b\\x1f \\x7f"
        );
        assert_eq!(format_bytes_display(b"\xff\xfe"), "\\xff\\xfe");
        assert_eq!(
            format_bytes_display(b"ok\xff\x01\xfeend"),
            "ok\\xff\\x01\\xfeend"
        );
        assert_eq!(format_bytes_display(b"\xc3("), "\\xc3(");
    }

    #[test]
    fn parse_args_help_version_status_and_rejections() {
        assert_eq!(parse_args(os_args(&[])).unwrap(), Command::Help);
        assert_eq!(parse_args(os_args(&["--help"])).unwrap(), Command::Help);
        assert_eq!(parse_args(os_args(&["-h"])).unwrap(), Command::Help);
        assert_eq!(parse_args(os_args(&["help"])).unwrap(), Command::Help);
        assert_eq!(parse_args(os_args(&["--", "help"])).unwrap(), Command::Help);
        assert_eq!(
            parse_args(os_args(&["--version"])).unwrap(),
            Command::Version
        );
        assert_eq!(parse_args(os_args(&["-V"])).unwrap(), Command::Version);
        assert_eq!(parse_args(os_args(&["status"])).unwrap(), Command::Status);
        assert_eq!(
            parse_args(os_args(&["status", "--"])).unwrap(),
            Command::Status
        );
        assert_eq!(
            parse_args(os_args(&["--", "status"])).unwrap(),
            Command::Status
        );

        for bad in [
            &["--help", "extra"][..],
            &["--help", "--help"][..],
            &["--help", "--version"][..],
            &["--help", "--data-dir", "/tmp/x"][..],
            &["--help", "--"][..],
            &["-h", "status"][..],
            &["--version", "extra"][..],
            &["--version", "--hex"][..],
            &["-V", "--path=/tmp/x"][..],
            &["help", "put"][..],
            &["help", "--data-dir", "/tmp/x"][..],
            &["help", "--hex"][..],
            &["help", "--all"][..],
            &["status", "extra"][..],
            &["status", "--data-dir", "/tmp/x"][..],
            &["status", "--path=/tmp/x"][..],
            &["status", "--hex"][..],
            &["status", "--all"][..],
            &["status", "--help"][..],
        ] {
            assert_usage_err(bad);
        }
    }

    #[test]
    fn parse_args_kv_commands_and_flag_orderings() {
        assert_eq!(
            parse_args(os_args(&["put", "k", "v"])).unwrap(),
            Command::Put {
                data_dir: PathBuf::from(DEFAULT_DATA_DIR),
                key: b"k".to_vec(),
                value: b"v".to_vec(),
            }
        );
        assert_eq!(
            parse_args(os_args(&["--data-dir", "/tmp/a", "put", "k", "v"])).unwrap(),
            Command::Put {
                data_dir: PathBuf::from("/tmp/a"),
                key: b"k".to_vec(),
                value: b"v".to_vec(),
            }
        );
        assert_eq!(
            parse_args(os_args(&["put", "--path=/tmp/b", "6b", "--hex", "61"])).unwrap(),
            Command::Put {
                data_dir: PathBuf::from("/tmp/b"),
                key: vec![0x6b],
                value: vec![0x61],
            }
        );
        assert_eq!(
            parse_args(os_args(&[
                "get",
                "61",
                "--data-dir=/tmp/c",
                "--hex",
                "--hex"
            ]))
            .unwrap(),
            Command::Get {
                data_dir: PathBuf::from("/tmp/c"),
                key: vec![0x61],
                hex: true,
            }
        );
        assert_eq!(
            parse_args(os_args(&["delete", "k", "--path", "/tmp/d"])).unwrap(),
            Command::Delete {
                data_dir: PathBuf::from("/tmp/d"),
                key: b"k".to_vec(),
            }
        );
        assert_eq!(
            parse_args(os_args(&["scan"])).unwrap(),
            Command::Scan {
                data_dir: PathBuf::from(DEFAULT_DATA_DIR),
                range: None,
                hex: false,
            }
        );
        assert_eq!(
            parse_args(os_args(&["scan", "--all", "--all", "--hex"])).unwrap(),
            Command::Scan {
                data_dir: PathBuf::from(DEFAULT_DATA_DIR),
                range: None,
                hex: true,
            }
        );
        assert_eq!(
            parse_args(os_args(&[
                "scan",
                "61",
                "7a",
                "--hex",
                "--data-dir",
                "/tmp/e"
            ]))
            .unwrap(),
            Command::Scan {
                data_dir: PathBuf::from("/tmp/e"),
                range: Some((vec![0x61], vec![0x7a])),
                hex: true,
            }
        );
        assert_eq!(
            parse_args(os_args(&["--path=/tmp/f", "compact"])).unwrap(),
            Command::Compact {
                data_dir: PathBuf::from("/tmp/f"),
            }
        );
    }

    #[test]
    fn parse_args_rejections_and_validation() {
        for bad in [
            &["--data-dir"][..],
            &["--path"][..],
            &["put", "--data-dir", "", "k", "v"][..],
            &["put", "--data-dir=", "k", "v"][..],
            &["put", "--path", "", "k", "v"][..],
            &["put", "--path=", "k", "v"][..],
            &[
                "put",
                "--data-dir",
                "/tmp/a",
                "--data-dir",
                "/tmp/a",
                "k",
                "v",
            ][..],
            &["put", "--data-dir", "/tmp/a", "--data-dir=/tmp/b", "k", "v"][..],
            &["put", "--path", "/tmp/a", "--path", "/tmp/b", "k", "v"][..],
            &["put", "--data-dir", "/tmp/a", "--path", "/tmp/a", "k", "v"][..],
            &["put", "--path=/tmp/a", "--data-dir=/tmp/b", "k", "v"][..],
            &["--data-dir", "/tmp/a"][..],
            &["--hex"][..],
            &["--all"][..],
            &["--unknown"][..],
            &["unknown"][..],
            &["put", "--all", "k", "v"][..],
            &["get", "--all", "k"][..],
            &["delete", "--all", "k"][..],
            &["compact", "--all"][..],
            &["compact", "--hex"][..],
            &["compact", "extra"][..],
            &["put"][..],
            &["put", "k"][..],
            &["put", "k", "v", "extra"][..],
            &["get"][..],
            &["get", "k", "extra"][..],
            &["delete"][..],
            &["delete", "k", "extra"][..],
            &["scan", "only_start"][..],
            &["scan", "a", "b", "c"][..],
            &["scan", "--all", "a", "b"][..],
            &["scan", "--all", "a"][..],
            &["put", "--hex", "0x41", "42"][..],
            &["get", "--hex", "abc"][..],
            &["delete", "--hex", "zz"][..],
            &["scan", "--hex", "41", "4"][..],
        ] {
            assert_usage_err(bad);
        }
    }

    #[test]
    fn parse_args_end_of_options_and_single_dash() {
        assert_eq!(
            parse_args(os_args(&["--", "put", "-k", "--v"])).unwrap(),
            Command::Put {
                data_dir: PathBuf::from(DEFAULT_DATA_DIR),
                key: b"-k".to_vec(),
                value: b"--v".to_vec(),
            }
        );
        assert_eq!(
            parse_args(os_args(&["put", "--", "--", "-v"])).unwrap(),
            Command::Put {
                data_dir: PathBuf::from(DEFAULT_DATA_DIR),
                key: b"--".to_vec(),
                value: b"-v".to_vec(),
            }
        );
        assert_eq!(
            parse_args(os_args(&["put", "--", "--help", "--version"])).unwrap(),
            Command::Put {
                data_dir: PathBuf::from(DEFAULT_DATA_DIR),
                key: b"--help".to_vec(),
                value: b"--version".to_vec(),
            }
        );
        assert_eq!(
            parse_args(os_args(&["put", "-", "-"])).unwrap(),
            Command::Put {
                data_dir: PathBuf::from(DEFAULT_DATA_DIR),
                key: b"-".to_vec(),
                value: b"-".to_vec(),
            }
        );
        assert_eq!(
            parse_args(os_args(&["get", "--", "-k"])).unwrap(),
            Command::Get {
                data_dir: PathBuf::from(DEFAULT_DATA_DIR),
                key: b"-k".to_vec(),
                hex: false,
            }
        );
        assert_eq!(
            parse_args(os_args(&["scan", "--", "-a", "-b"])).unwrap(),
            Command::Scan {
                data_dir: PathBuf::from(DEFAULT_DATA_DIR),
                range: Some((b"-a".to_vec(), b"-b".to_vec())),
                hex: false,
            }
        );

        assert_usage_err(&["--", "--help"]);
        assert_usage_err(&["--"]);
        assert_usage_err(&["-"]);
    }

    #[cfg(unix)]
    #[test]
    fn parse_args_non_utf8_behavior() {
        use std::os::unix::ffi::OsStrExt;
        let raw_dir = OsStr::from_bytes(b"--data-dir=/tmp/\xffdir").to_os_string();
        let raw_key = OsStr::from_bytes(b"\xfe\xffkey").to_os_string();
        let raw_val = OsStr::from_bytes(b"val\x80\x81").to_os_string();

        let cmd = parse_args(vec![
            raw_dir,
            OsString::from("put"),
            raw_key.clone(),
            raw_val.clone(),
        ])
        .expect("non-UTF-8 key/val/dir should parse losslessly on Unix");
        assert_eq!(
            cmd,
            Command::Put {
                data_dir: PathBuf::from(OsStr::from_bytes(b"/tmp/\xffdir")),
                key: b"\xfe\xffkey".to_vec(),
                value: b"val\x80\x81".to_vec(),
            }
        );

        let err_cmd = parse_args(vec![raw_key.clone()]).expect_err("non-UTF-8 cmd rejected");
        assert_eq!(err_cmd.exit_code(), 2);

        let err_flag = parse_args(vec![OsStr::from_bytes(b"--\xff").to_os_string()])
            .expect_err("non-UTF-8 flag rejected");
        assert_eq!(err_flag.exit_code(), 2);

        let err_hex = parse_args(vec![
            OsString::from("get"),
            OsString::from("--hex"),
            raw_key,
        ])
        .expect_err("non-UTF-8 --hex rejected");
        assert_eq!(err_hex.exit_code(), 2);
    }

    #[test]
    fn dispatch_help_version_status() {
        let help = run_ok(os_args(&["--help"]));
        for needle in [
            &format!("StrataDB CLI v{VERSION}"),
            "status",
            "put",
            "get",
            "delete",
            "scan",
            "compact",
            "help",
            "--version",
            "-V",
            "--help",
            "-h",
            "--data-dir",
            "--path",
            "./strata-data",
            "--hex",
            "--all",
            "--",
            "(not found)",
            "[start, end)",
            "<key>=<value>",
            "\\xNN",
        ] {
            assert!(help.contains(needle), "help missing `{needle}`:\n{help}");
        }

        assert_eq!(
            run_ok(os_args(&["--version"])),
            format!("strata-cli {VERSION}\n")
        );
        assert_eq!(run_ok(os_args(&["-V"])), format!("strata-cli {VERSION}\n"));

        let status = run_ok(os_args(&["status"]));
        assert!(status.contains("Phase: 1 (LSM-Tree Storage Engine)"));
        assert!(status.contains("Storage contract self-check: OK"));
    }

    #[test]
    fn dispatch_put_get_overwrite_delete_and_reopen() {
        let tmp = TempDir::new("crud");
        let dir = tmp.child("nested/db");
        let dir_s = dir.to_str().unwrap();
        assert!(!dir.exists());

        assert_eq!(
            run_ok(os_args(&["--data-dir", dir_s, "put", "alpha", "one"])),
            ""
        );
        // Verify put did not force a redundant flush to SSTable.
        let sst_count = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".sst"))
            .count();
        assert_eq!(sst_count, 0, "single put should stay in WAL+MemTable");

        assert_eq!(run_ok(os_args(&["--path", dir_s, "get", "alpha"])), "one\n");
        assert_eq!(
            run_ok(os_args(&["--data-dir", dir_s, "put", "alpha", "two"])),
            ""
        );
        assert_eq!(
            run_ok(os_args(&["--data-dir", dir_s, "get", "alpha"])),
            "two\n"
        );
        assert_eq!(
            run_ok(os_args(&["--data-dir", dir_s, "delete", "alpha"])),
            ""
        );
        assert_eq!(
            run_ok(os_args(&["--data-dir", dir_s, "get", "alpha"])),
            "(not found)\n"
        );
        // Idempotent second delete on missing key.
        assert_eq!(
            run_ok(os_args(&["--data-dir", dir_s, "delete", "alpha"])),
            ""
        );
        assert_eq!(
            run_ok(os_args(&["--data-dir", dir_s, "get", "never"])),
            "(not found)\n"
        );
    }

    #[test]
    fn dispatch_scan_edge_cases_and_equals_in_keys() {
        let tmp = TempDir::new("scan");
        let dir = tmp.child("db");
        let dir_s = dir.to_str().unwrap();

        run_ok(os_args(&["--data-dir", dir_s, "put", "a=b", "c=d"]));
        run_ok(os_args(&["--data-dir", dir_s, "put", "k1", "v1"]));
        run_ok(os_args(&["--data-dir", dir_s, "put", "k2", "v2"]));
        run_ok(os_args(&["--data-dir", dir_s, "put", "k3", "v3"]));
        run_ok(os_args(&["--data-dir", dir_s, "delete", "k2"]));

        let all = run_ok(os_args(&["--data-dir", dir_s, "scan"]));
        assert_eq!(all, "a=b=c=d\nk1=v1\nk3=v3\n");
        let all_flag = run_ok(os_args(&["--data-dir", dir_s, "scan", "--all"]));
        assert_eq!(all_flag, all);

        assert_eq!(
            run_ok(os_args(&["--data-dir", dir_s, "scan", "k1", "k3"])),
            "k1=v1\n"
        );
        assert_eq!(
            run_ok(os_args(&["--data-dir", dir_s, "scan", "k1", "k4"])),
            "k1=v1\nk3=v3\n"
        );
        assert_eq!(
            run_ok(os_args(&["--data-dir", dir_s, "scan", "k1", "k1"])),
            ""
        );
        assert_eq!(
            run_ok(os_args(&["--data-dir", dir_s, "scan", "k3", "k1"])),
            ""
        );
    }

    #[test]
    fn dispatch_empty_key_and_empty_value_distinct_from_missing() {
        let tmp = TempDir::new("empty");
        let dir = tmp.child("db");
        let dir_s = dir.to_str().unwrap();

        assert_eq!(
            run_ok(os_args(&["--data-dir", dir_s, "get", ""])),
            "(not found)\n"
        );
        run_ok(os_args(&["--data-dir", dir_s, "put", "", ""]));
        assert_eq!(run_ok(os_args(&["--data-dir", dir_s, "get", ""])), "\n");
        assert_eq!(
            run_ok(os_args(&["--data-dir", dir_s, "get", "--hex", ""])),
            "\n"
        );
        assert_eq!(run_ok(os_args(&["--data-dir", dir_s, "scan"])), "=\n");
        assert_eq!(
            run_ok(os_args(&["--data-dir", dir_s, "scan", "--hex"])),
            "=\n"
        );
        run_ok(os_args(&["--data-dir", dir_s, "delete", ""]));
        assert_eq!(
            run_ok(os_args(&["--data-dir", dir_s, "get", ""])),
            "(not found)\n"
        );

        run_ok(os_args(&["--data-dir", dir_s, "put", "--hex", "01", ""]));
        assert_eq!(
            run_ok(os_args(&["--data-dir", dir_s, "get", "--hex", "01"])),
            "\n"
        );
    }

    #[test]
    fn dispatch_hex_and_control_byte_round_trip() {
        let tmp = TempDir::new("hex");
        let dir = tmp.child("db");
        let dir_s = dir.to_str().unwrap();

        run_ok(os_args(&[
            "--data-dir",
            dir_s,
            "put",
            "--hex",
            "00FF0A",
            "DEADBEEF000A7F",
        ]));
        assert_eq!(
            run_ok(os_args(&["--data-dir", dir_s, "get", "--hex", "00ff0a"])),
            "deadbeef000a7f\n"
        );
        assert_eq!(
            run_ok(os_args(&["--data-dir", dir_s, "scan", "--hex"])),
            "00ff0a=deadbeef000a7f\n"
        );
        assert_eq!(
            run_ok(os_args(&["--data-dir", dir_s, "scan"])),
            "\\x00\\xff\\x0a=\u{7ad}\\xbe\\xef\\x00\\x0a\\x7f\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn dispatch_non_utf8_raw_key_val_round_trip() {
        use std::os::unix::ffi::OsStrExt;
        let tmp = TempDir::new("non_utf8");
        let dir = tmp.child("db");
        let raw_key = OsStr::from_bytes(b"k\xff\x01").to_os_string();
        let raw_val = OsStr::from_bytes(b"v\xfe\n").to_os_string();

        run_ok(vec![
            OsString::from("--data-dir"),
            dir.clone().into_os_string(),
            OsString::from("put"),
            raw_key.clone(),
            raw_val,
        ]);
        assert_eq!(
            run_ok(vec![
                OsString::from("--data-dir"),
                dir.clone().into_os_string(),
                OsString::from("get"),
                raw_key.clone(),
            ]),
            "v\\xfe\\x0a\n"
        );
        assert_eq!(
            run_ok(vec![
                OsString::from("--data-dir"),
                dir.clone().into_os_string(),
                OsString::from("scan"),
            ]),
            "k\\xff\\x01=v\\xfe\\x0a\n"
        );
        assert_eq!(
            run_ok(vec![
                OsString::from("--data-dir"),
                dir.clone().into_os_string(),
                OsString::from("scan"),
                OsString::from("--hex"),
            ]),
            "6bff01=76fe0a\n"
        );
        run_ok(vec![
            OsString::from("--data-dir"),
            dir.into_os_string(),
            OsString::from("delete"),
            raw_key,
        ]);
    }

    #[test]
    fn dispatch_compact_summary_and_tombstone_gc() {
        let tmp = TempDir::new("compact");
        let dir = tmp.child("db");
        let dir_s = dir.to_str().unwrap();

        for i in 0..20 {
            run_ok(os_args(&[
                "--data-dir",
                dir_s,
                "put",
                &format!("key_{i:02}"),
                &format!("val_{i:02}"),
            ]));
        }
        for i in 0..10 {
            run_ok(os_args(&[
                "--data-dir",
                dir_s,
                "delete",
                &format!("key_{i:02}"),
            ]));
        }

        let summary = run_ok(os_args(&["--data-dir", dir_s, "compact"]));
        let lines: Vec<&str> = summary.lines().collect();
        assert_eq!(lines[0], "Compaction completed");
        assert!(lines[1].starts_with("flushes_completed: "));
        assert!(lines[2].starts_with("compactions_completed: "));
        assert!(lines[3].starts_with("next_seq: "));
        assert!(lines[4].starts_with("levels: L0="));
        assert!(lines[5].starts_with("total_sst_files: "));
        assert!(lines[6].starts_with("total_sst_bytes: "));

        let flushes: u64 = lines[1]
            .strip_prefix("flushes_completed: ")
            .unwrap()
            .parse()
            .unwrap();
        let compactions: u64 = lines[2]
            .strip_prefix("compactions_completed: ")
            .unwrap()
            .parse()
            .unwrap();
        let total_files: usize = lines[5]
            .strip_prefix("total_sst_files: ")
            .unwrap()
            .parse()
            .unwrap();
        let total_bytes: u64 = lines[6]
            .strip_prefix("total_sst_bytes: ")
            .unwrap()
            .parse()
            .unwrap();
        let next_seq: u64 = lines[3]
            .strip_prefix("next_seq: ")
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(
            next_seq, 30,
            "20 puts + 10 deletes => next_seq 30: {summary}"
        );
        assert!(flushes >= 1, "expected at least one flush: {summary}");
        assert!(
            compactions >= 1,
            "expected at least one compaction: {summary}"
        );
        assert!(total_files >= 1, "expected surviving SSTables: {summary}");
        let mut sum_files = 0usize;
        let mut sum_bytes = 0u64;
        for (idx, part) in lines[4]
            .strip_prefix("levels: ")
            .unwrap()
            .split_whitespace()
            .enumerate()
        {
            let prefix = format!("L{idx}=");
            let rest = part.strip_prefix(&prefix).unwrap();
            let (f_str, b_str) = rest.split_once('(').unwrap();
            sum_files += f_str.parse::<usize>().unwrap();
            sum_bytes += b_str.strip_suffix("B)").unwrap().parse::<u64>().unwrap();
        }
        assert_eq!(sum_files, total_files);
        assert_eq!(sum_bytes, total_bytes);
        assert!(total_bytes > 0);

        for i in 0..10 {
            assert_eq!(
                run_ok(os_args(&[
                    "--data-dir",
                    dir_s,
                    "get",
                    &format!("key_{i:02}")
                ])),
                "(not found)\n"
            );
        }
        for i in 10..20 {
            assert_eq!(
                run_ok(os_args(&[
                    "--data-dir",
                    dir_s,
                    "get",
                    &format!("key_{i:02}")
                ])),
                format!("val_{i:02}\n")
            );
        }
    }

    #[test]
    fn dispatch_runtime_errors_and_no_db_side_effects_on_usage_error() {
        let tmp = TempDir::new("errors");
        let missing_dir = tmp.child("never_created");
        let missing_s = missing_dir.to_str().unwrap();

        let err = run_err(os_args(&[
            "--data-dir",
            missing_s,
            "put",
            "--hex",
            "zz",
            "00",
        ]));
        assert_eq!(err.exit_code(), 2);
        assert!(
            !missing_dir.exists(),
            "usage/hex error must not create data dir"
        );

        let file_path = tmp.child("not_a_dir");
        fs::write(&file_path, b"blocker").unwrap();
        let file_s = file_path.to_str().unwrap();
        let err = run_err(os_args(&["--data-dir", file_s, "put", "k", "v"]));
        assert_eq!(err.exit_code(), 1);
        assert!(err.to_string().starts_with("Error: "));

        let corrupt_dir = tmp.child("corrupt");
        fs::create_dir_all(&corrupt_dir).unwrap();
        fs::write(corrupt_dir.join("CURRENT"), b"garbage-not-a-manifest\n").unwrap();
        let corrupt_s = corrupt_dir.to_str().unwrap();
        let err = run_err(os_args(&["--data-dir", corrupt_s, "get", "k"]));
        assert_eq!(err.exit_code(), 1);
        assert!(err.to_string().starts_with("Error: "));
    }

    #[test]
    fn dispatch_broken_pipe_is_clean_ok() {
        let tmp = TempDir::new("broken_pipe");
        let dir = tmp.child("db");
        let dir_s = dir.to_str().unwrap();
        run_ok(os_args(&["--data-dir", dir_s, "put", "k1", "v1"]));

        let mut pipe = FailingWriter {
            kind: io::ErrorKind::BrokenPipe,
        };
        dispatch(os_args(&["--help"]), &mut pipe).expect("broken pipe on help should be Ok");
        dispatch(os_args(&["--data-dir", dir_s, "scan"]), &mut pipe)
            .expect("broken pipe on scan should be Ok");
        dispatch(os_args(&["--data-dir", dir_s, "compact"]), &mut pipe)
            .expect("broken pipe on compact should be Ok");

        let mut disk_err = FailingWriter {
            kind: io::ErrorKind::PermissionDenied,
        };
        let err = dispatch(os_args(&["--help"]), &mut disk_err)
            .expect_err("non-BrokenPipe write error must fail");
        assert_eq!(err.exit_code(), 1);
    }
}
