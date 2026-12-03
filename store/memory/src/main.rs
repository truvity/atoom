//! `store-memory --socket P [--allow-uid UID]... [--allow-any-uid] [--socket-gid GID] [--socket-mode MODE]`: serves the memory driver of
//! the item port on the UNIX socket P until SIGINT or SIGTERM. What it holds is lost when it stops. The socket is made with mode 0600
//! and admits the callers of the process's own uid, unless the flags say otherwise (docs/socket-guard.md).
//!
//! Started by Lambda as the extension `atoom-store-memory` (no argument, `AWS_LAMBDA_RUNTIME_API` set), it serves with the flags of
//! `ATOOM_STORE_MEMORY_ARGS`, a JSON array, on `/tmp/atoom/store-memory.sock` unless they name `--socket`, registers with the
//! Extensions API once the socket answers and stops on `SHUTDOWN` (`atoom_socket::lambda`, record 0038).

use std::path::PathBuf;

use atoom_socket::cli::GuardArgs;
use atoom_store_memory::MemoryEngine;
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
    #[command(flatten)]
    guard: GuardArgs,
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
        .serve_with(args.guard.config(&args.socket), shutdown_signal())
        .await
}
