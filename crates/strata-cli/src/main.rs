use std::env;
use std::process;

use strata_common::{Clock, ManualClock, Result, StorageEngine, SystemClock};
use strata_storage::InMemoryEngine;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn print_help() {
    println!("StrataDB CLI v{VERSION}");
    println!();
    println!("USAGE:");
    println!("    strata-cli <COMMAND>");
    println!();
    println!("COMMANDS:");
    println!("    status       Show workspace phase status and run a storage contract self-check");
    println!("    --version    Print version information");
    println!("    --help       Print this help message");
}

fn run_self_check() -> Result<()> {
    let clock = ManualClock::new(0);
    let ts = clock.advance(42);
    if ts != 42 {
        return Err(strata_common::StrataError::Internal(
            "ManualClock failed to advance".to_string(),
        ));
    }

    let engine = InMemoryEngine::new();
    let key = b"__strata_healthcheck__".to_vec();
    let val = b"ok".to_vec();

    engine.put(key.clone(), val.clone())?;
    let fetched = engine.get(&key)?;
    if fetched.as_deref() != Some(val.as_slice()) {
        return Err(strata_common::StrataError::Corruption(
            "healthcheck read mismatch".to_string(),
        ));
    }

    let scanned = engine.scan(b"__strata_", b"__strata`")?;
    if scanned.len() != 1 {
        return Err(strata_common::StrataError::Corruption(
            "healthcheck scan mismatch".to_string(),
        ));
    }

    engine.delete(&key)?;
    if engine.get(&key)?.is_some() {
        return Err(strata_common::StrataError::Corruption(
            "healthcheck delete mismatch".to_string(),
        ));
    }
    engine.flush()?;
    Ok(())
}

fn print_status() -> Result<()> {
    let sys_now = SystemClock::new().now();
    println!("StrataDB v{VERSION}");
    println!("Phase: 0 (Foundation & Monorepo setup)");
    println!("System timestamp (ms): {sys_now}");
    println!("Core contract: {}", strata_common::module_info());
    println!("Storage layer: {}", strata_storage::module_info());

    run_self_check()?;
    println!("Storage contract self-check: OK");
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("--help");

    let exit_result = match cmd {
        "--version" | "-V" => {
            println!("strata-cli {VERSION}");
            Ok(())
        }
        "--help" | "-h" | "help" => {
            print_help();
            Ok(())
        }
        "status" => print_status(),
        other => {
            eprintln!("Unknown command: {other}");
            eprintln!("Run `strata-cli --help` for usage.");
            process::exit(2);
        }
    };

    if let Err(err) = exit_result {
        eprintln!("Error: {err}");
        process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_check_succeeds() {
        run_self_check().expect("self-check should pass");
    }
}
