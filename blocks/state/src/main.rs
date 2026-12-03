//! `block-state`: the thin main of the state block (record 0028, "The Rust crate and the Go client"; docs/state-block.md, "The thin
//! main"), for a host that is not Rust. It serves `StateService` on a UNIX socket over store and source drivers on sockets, and does
//! nothing else.
//!
//! ```text
//! block-state serve --socket P --scope NAME --declaration FILE [--declaration FILE]... --rules FILE
//!                   [--durable-socket P [--allow-lossy-for-durable]] [--temp-socket P]
//!                   [--config-socket P --publishers FILE] [--secrets-socket P]
//!                   [--allow-uid UID]... [--allow-any-uid] [--socket-gid GID] [--socket-mode MODE]
//! block-state check --scope NAME --declaration FILE... [--rules FILE] [--publishers FILE --config-dir DIR]
//! block-state version                          # and --version
//! ```
//!
//! The declarations are the products' kinds, each a `Declaration` in the Protobuf JSON mapping, merged in the order given. The rules
//! file names the callers by the uid the socket guard reports, and allows each caller verbs on kinds; there is no default allow
//! ([`atoom_blocks_state::files::RulesFile`]). The publishers file pins the keys of the config class. A class is bound to the driver on
//! its socket: the durable and temp classes to store drivers (the durable one must declare `strict` durability, unless
//! `--allow-lossy-for-durable` says otherwise, for tests), the config class to a source driver of signed documents, the secret class to
//! a source driver of secrets. A declared kind whose class has no socket refuses the start.
//!
//! The socket is guarded (`docs/socket-guard.md`): its mode is 0600 and it admits the callers of this process's uid, unless the guard
//! flags say otherwise; a caller the guard admits is still refused unless the rules file names its uid. The config is reloaded as its
//! source says (a NOTIFY source is watched, a POLL source read every 30 seconds). The events are lines of the log on stderr
//! (`RUST_LOG`).
//!
//! `check` merges the declarations, checks the rules file against them and, with `--config-dir`, reads every config kind's document
//! from `<dir>/<segment>.jws` as the file driver lays it out and checks it as a start would; it exits 3 when the check fails. The exit
//! status is 0 on success, 1 on a failure, 2 on a usage error.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::Context;
use atoom_blocks_state::atoom::state::v1alpha1::Declaration;
use atoom_blocks_state::files::{self, LogEvents, RulesFile};
use atoom_blocks_state::registry::Registry;
use atoom_blocks_state::{Binding, ConfigBinding, Options, config, start};
use atoom_signed::Publisher;
use atoom_socket::cli::{self, GuardArgs};
use clap::{Args, Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "block-state",
    version = atoom_socket::VERSION,
    about = "The thin main of the state block: StateService on a UNIX socket"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Serve the block on a UNIX socket.
    Serve(Serve),
    /// Check the declarations, the rules file and a directory of config documents.
    Check(Check),
    /// Print the version of this build.
    Version,
}

#[derive(Args)]
struct Files {
    /// The scope this instance serves: a part of an address. It is never on the wire.
    #[arg(long, value_name = "NAME")]
    scope: String,
    /// A declaration of kinds (Protobuf JSON of atoom.state.v1alpha1.Declaration); repeat it for several, merged in order.
    #[arg(long = "declaration", value_name = "FILE", required = true)]
    declarations: Vec<PathBuf>,
    /// The keys the config class pins (JSON: {"publishers": [{"kid", "spki", "co_signs"}]}).
    #[arg(long, value_name = "FILE")]
    publishers: Option<PathBuf>,
}

#[derive(Args)]
struct Serve {
    /// The UNIX socket to serve the block on (mode 0600 by default).
    #[arg(long, value_name = "PATH")]
    socket: PathBuf,
    #[command(flatten)]
    files: Files,
    /// The rules file: the callers by uid and the verbs each may use on each kind.
    #[arg(long, value_name = "FILE")]
    rules: PathBuf,
    /// The store driver of the durable class.
    #[arg(long, value_name = "PATH")]
    durable_socket: Option<PathBuf>,
    /// Accept a durable store that does not declare strict durability (store/memory, for tests; record 0017).
    #[arg(long, requires = "durable_socket")]
    allow_lossy_for_durable: bool,
    /// The store driver of the temp class.
    #[arg(long, value_name = "PATH")]
    temp_socket: Option<PathBuf>,
    /// The source driver of the config class: each config kind's signed document, named by its segment.
    #[arg(long, value_name = "PATH", requires = "publishers")]
    config_socket: Option<PathBuf>,
    /// The source driver of the secret class: each secret by its derived name, <segment>--<id>.
    #[arg(long, value_name = "PATH")]
    secrets_socket: Option<PathBuf>,
    #[command(flatten)]
    guard: GuardArgs,
}

#[derive(Args)]
struct Check {
    #[command(flatten)]
    files: Files,
    /// The rules file, checked against the declarations.
    #[arg(long, value_name = "FILE")]
    rules: Option<PathBuf>,
    /// A directory of config documents (<segment>.jws), checked as a start would load them.
    #[arg(long, value_name = "DIR", requires = "publishers")]
    config_dir: Option<PathBuf>,
}

/// Reads a file the operator named. The message names the path, never a byte of the file.
fn read(flag: &str, path: &Path) -> anyhow::Result<Vec<u8>> {
    std::fs::read(path).with_context(|| format!("--{flag} {}: cannot be read", path.display()))
}

fn declarations(files: &Files) -> anyhow::Result<Vec<Declaration>> {
    files
        .declarations
        .iter()
        .map(|p| {
            files::parse_declaration(&read("declaration", p)?)
                .with_context(|| format!("--declaration {}", p.display()))
        })
        .collect()
}

fn publishers(files: &Files) -> anyhow::Result<Vec<Publisher>> {
    let Some(p) = &files.publishers else {
        return Ok(Vec::new());
    };
    files::parse_publishers(&read("publishers", p)?)
        .with_context(|| format!("--publishers {}", p.display()))
}

fn rules(path: &Path) -> anyhow::Result<RulesFile> {
    RulesFile::parse(&read("rules", path)?).with_context(|| format!("--rules {}", path.display()))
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

async fn serve(a: Serve) -> anyhow::Result<()> {
    let decls = declarations(&a.files)?;
    let pins = publishers(&a.files)?;
    let rules = Arc::new(rules(&a.rules)?);
    // The rules are held to the declarations before anything is dialled: a rule of a kind that is not declared is a mistake.
    let registry = Registry::merge(&decls).map_err(|e| anyhow::anyhow!("{e}"))?;
    rules
        .check(&registry)
        .with_context(|| format!("--rules {}", a.rules.display()))?;
    let names = rules.clone();
    let mut o = Options::new(a.files.scope.clone(), rules.rules(), move |ctx| {
        let uid = atoom_socket::peer(ctx.extensions())?.uid;
        names.caller(uid).map(str::to_owned)
    })
    .events(LogEvents);
    for d in decls {
        o = o.declare(d);
    }
    if let Some(s) = &a.durable_socket {
        let mut b = Binding::new(atoom_socket::dial(s));
        if a.allow_lossy_for_durable {
            b = b.allow_lossy_for_durable();
        }
        o = o.durable(b);
    }
    if let Some(s) = &a.temp_socket {
        o = o.temp(Binding::new(atoom_socket::dial(s)));
    }
    if let Some(s) = &a.config_socket {
        o = o.config(ConfigBinding::new(atoom_socket::dial(s), pins));
    }
    if let Some(s) = &a.secrets_socket {
        o = o.secrets(atoom_socket::dial(s));
    }
    // On the heap: the start reads every config document.
    let block = Box::pin(start(o))
        .await
        .map_err(|e| anyhow::anyhow!("the block did not start: {e}"))?;
    let reloader = block
        .config()
        .map(|r| tokio::spawn(async move { r.run().await }));
    let served =
        atoom_socket::serve(a.guard.config(&a.socket), block.router(), shutdown_signal()).await;
    if let Some(r) = reloader {
        r.abort();
    }
    served
}

/// The check: every line it prints, or why it fails.
fn check(a: &Check) -> anyhow::Result<Vec<String>> {
    let decls = declarations(&a.files)?;
    let pins = publishers(&a.files)?;
    let registry = Registry::merge(&decls).map_err(|e| anyhow::anyhow!("{e}"))?;
    if let Some(p) = &a.rules {
        rules(p)?
            .check(&registry)
            .with_context(|| format!("--rules {}", p.display()))?;
    }
    let mut out = Vec::new();
    if let Some(dir) = &a.config_dir {
        let loaded = config::check_dir(&a.files.scope, &decls, &pins, dir, None)
            .map_err(|e| anyhow::anyhow!("--config-dir {}: {e}", dir.display()))?;
        out.extend(
            loaded
                .into_iter()
                .map(|d| format!("{} seq {} sha384 {}", d.kind, d.seq, d.sha384)),
        );
    }
    out.push(format!(
        "{} kinds of {} declarations ok",
        registry.kinds().len(),
        decls.len()
    ));
    Ok(out)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();
    match Cli::parse().command {
        Command::Serve(a) => serve(a).await,
        Command::Check(a) => match check(&a) {
            Ok(lines) => {
                for l in lines {
                    println!("{l}");
                }
                Ok(())
            }
            // A failed check is a refusal, not a crash: exit 3, so that a script tells it from a failure (1) and a usage error (2).
            Err(e) => {
                eprintln!("block-state: check failed: {e:#}");
                std::process::exit(3);
            }
        },
        Command::Version => {
            cli::print_version("block-state");
            Ok(())
        }
    }
}
