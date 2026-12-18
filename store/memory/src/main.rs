//! `store-memory --socket P [--sweep-interval 30s] [--changelog-retention 1h] [--allow-uid UID]... [--allow-any-uid] [--socket-gid GID]
//! [--socket-mode MODE]`: serves the memory driver of the item port on the UNIX socket P until SIGINT or SIGTERM. What it holds is lost
//! when it stops. The socket is made with mode 0600 and admits the callers of the process's own uid, unless the flags say otherwise
//! (docs/socket-guard.md). The sweeper frees expired items and trims the change log every `--sweep-interval`, and the log keeps a row for
//! `--changelog-retention` (at most 7d): the flags and their durations are those of the rqlite driver.
//!
//! Started by Lambda as the extension `atoom-store-memory` (no argument, `AWS_LAMBDA_RUNTIME_API` set), it serves with the flags of
//! `ATOOM_STORE_MEMORY_ARGS`, a JSON array, on `/tmp/atoom/store-memory.sock` unless they name `--socket`, registers with the
//! Extensions API once the socket answers and stops on `SHUTDOWN` (`atoom_socket::lambda`, record 0038).

use std::path::PathBuf;
use std::time::Duration;

use atoom_socket::cli::GuardArgs;
use atoom_store_memory::{MAX_LOG_RETENTION, MemoryEngine};
use clap::Parser;

#[derive(Parser)]
#[command(
    name = "store-memory",
    version = atoom_socket::VERSION,
    about = "The memory driver of the item port, on a UNIX socket"
)]
struct Args {
    /// The UNIX socket to serve the item contract on.
    #[arg(long, value_name = "PATH")]
    socket: PathBuf,
    /// How often the sweeper frees expired items and trims the change log, e.g. 30s
    #[arg(long, value_name = "DURATION", default_value = "30s", value_parser = parse_duration)]
    sweep_interval: Duration,
    /// How long change-log rows are kept, e.g. 1h; at most 7d. A watcher that was away longer lists again
    #[arg(long, value_name = "DURATION", default_value = "1h", value_parser = parse_retention)]
    changelog_retention: Duration,
    #[command(flatten)]
    guard: GuardArgs,
}

/// A duration such as `200ms`, `30s`, `5m` or `24h`, as the rqlite driver's flags take it. Zero is refused: no interval and no retention
/// of zero makes sense.
fn parse_duration(text: &str) -> Result<Duration, String> {
    let split = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    let (digits, unit) = text.split_at(split);
    let n: u64 = digits
        .parse()
        .map_err(|_| "want a number and a unit: 30s".to_owned())?;
    let d = match unit {
        "ms" => Duration::from_millis(n),
        "s" => Duration::from_secs(n),
        "m" => Duration::from_secs(n.saturating_mul(60)),
        "h" => Duration::from_secs(n.saturating_mul(3600)),
        _ => return Err("want a number and a unit (ms, s, m, h): 30s".to_owned()),
    };
    if d.is_zero() {
        return Err("must not be zero".to_owned());
    }
    Ok(d)
}

/// A retention of the change log: a duration of at most 7d, as on the rqlite and postgres drivers.
fn parse_retention(text: &str) -> Result<Duration, String> {
    let d = parse_duration(text)?;
    if d > MAX_LOG_RETENTION {
        return Err("at most 7d".to_owned());
    }
    Ok(d)
}

/// Resolves at SIGINT or SIGTERM.
async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let (Ok(mut term), Ok(mut int)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) else {
        // Without signal handlers the process stops by the default action of the signal.
        std::future::pending::<()>().await;
        return;
    };
    tokio::select! {
        _ = term.recv() => {},
        _ = int.recv() => {},
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();
    // Started by Lambda as the extension atoom-store-memory, the flags come from ATOOM_STORE_MEMORY_ARGS (record 0038).
    let args = Args::parse_from(atoom_socket::lambda::args_os(&[]));
    MemoryEngine::new()
        .with_sweep_interval(args.sweep_interval)
        .with_log_retention(args.changelog_retention)
        .serve_with(args.guard.config(&args.socket), shutdown_signal())
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_are_read_as_the_rqlite_driver_reads_them() {
        assert_eq!(parse_duration("200ms"), Ok(Duration::from_millis(200)));
        assert_eq!(parse_duration("30s"), Ok(Duration::from_secs(30)));
        assert_eq!(parse_duration("5m"), Ok(Duration::from_secs(300)));
        assert_eq!(parse_duration("24h"), Ok(Duration::from_secs(86_400)));
        for bad in ["", "s", "30", "30x", "0s", "-1s", "1.5s", "1 s"] {
            assert!(parse_duration(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_flags_default_to_the_drivers_defaults_and_cap_the_retention() {
        let args = Args::try_parse_from(["store-memory", "--socket", "/s"]).unwrap();
        assert_eq!(args.sweep_interval, Duration::from_secs(30));
        assert_eq!(args.changelog_retention, Duration::from_secs(3600));
        let args = Args::try_parse_from([
            "store-memory",
            "--socket",
            "/s",
            "--sweep-interval",
            "1h",
            "--changelog-retention",
            "168h",
        ])
        .unwrap();
        assert_eq!(args.sweep_interval, Duration::from_secs(3600));
        assert_eq!(args.changelog_retention, MAX_LOG_RETENTION);
        assert!(
            Args::try_parse_from([
                "store-memory",
                "--socket",
                "/s",
                "--changelog-retention",
                "169h"
            ])
            .is_err()
        );
    }
}
