//! The kit's cases of the thin main `block-state` (record 0028, "The Rust crate and the Go client"; docs/state-block.md, "The thin
//! main"): the executable is started over the store driver the kit is given and over a source the kit serves on a socket of its own,
//! with the kit's declaration and rules written as files, and called through its socket as the caller this process is. The
//! cases are what the thin main adds to the block: its files, the caller named by the uid the socket guard reports, the rules file,
//! the bindings by socket, a watch over a real socket, the refusals of its start, and `check`.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, bail, ensure};
use atoom_socket::{ServerConfig, Transport};
use connectrpc::error::ErrorCode;

use super::cases::{addr, declaration, get, new_scope, op, refused, write};
use super::config_secrets::{KitConfig, RATE_BYTES, SECRET};
use super::list_watch::{id_of, kind_of, list, listing, watch_in};
use super::{Case, run_case};
use crate::atoom::state::v1alpha1::{
    ChangeType, CountRequest, DescribeRequest, StateServiceClient, Verb as WireVerb,
};
use crate::files::RULE;

/// The caller this process is, as the kit's rules file names it.
const CALLER: &str = "writer";
/// How long the thin main may take to serve, or to exit when it must.
const WAIT: Duration = Duration::from_secs(10);

/// The kit's rules file for the caller `name` of the uid `uid`: every verb on `Note`; `get` and `create` on `Setting`, its own ids
/// only; `get` and `list` on `Plan`; `get` on `Rate` and `Token`; `get`, `list` and `count` on the counter kind `Hits`; every verb but `watch` and `apply` on the lease kind `Lease`;
/// `Describe`; and every verb on the self-scoped kind `Claim`, without `own_ids`. Nothing on any other kind.
fn rules(name: &str, uid: u32) -> serde_json::Value {
    serde_json::json!({
        "callers": [{"name": name, "uid": uid}],
        "rules": [
            {"caller": name, "kind": "Note", "verbs": ["get", "list", "watch", "create", "update", "delete", "apply"]},
            {"caller": name, "kind": "Setting", "verbs": ["get", "create"], "own_ids": true},
            {"caller": name, "kind": "Plan", "verbs": ["get", "list"]},
            {"caller": name, "kind": "Rate", "verbs": ["get"]},
            {"caller": name, "kind": "Token", "verbs": ["get"]},
            {"caller": name, "kind": "Hits", "verbs": ["get", "list", "count"]},
            {"caller": name, "kind": "Lease", "verbs": ["get", "list", "create", "update", "delete"]},
            {"caller": name, "verbs": ["describe"]},
            {"caller": name, "kind": "Claim", "verbs": ["get", "list", "watch", "create", "update", "delete", "apply"]},
        ],
    })
}

/// The kit's rules with a rule of a kind that is not declared, written as `undeclared.json`.
fn write_undeclared(rig: &Rig) -> anyhow::Result<()> {
    let mut undeclared = rules(CALLER, rig.uid);
    undeclared["rules"][0]["kind"] = "Nope".into();
    write_json(&rig.path("undeclared.json"), &undeclared)
}

/// The kit's rules with a rule that writes a counter kind (record 0041), written as `counter-write.json`.
fn write_counter_write(rig: &Rig) -> anyhow::Result<()> {
    let mut bad = rules(CALLER, rig.uid);
    ensure!(bad["rules"][5]["kind"] == "Hits", "the rule of Hits moved");
    bad["rules"][5]["verbs"] = serde_json::json!(["get", "create"]);
    write_json(&rig.path("counter-write.json"), &bad)
}

/// A thin main that runs: stopped and reaped when dropped.
struct Served {
    child: Child,
    socket: PathBuf,
}

impl Drop for Served {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Served {
    fn rpc(&self) -> StateServiceClient<Transport> {
        let c = atoom_socket::dial(&self.socket);
        StateServiceClient::new(c.transport(), c.config())
    }
}

/// What a run of the thin main needs: its executable, the store, the kit's source on a socket, and the files.
struct Rig {
    binary: PathBuf,
    store: PathBuf,
    dir: PathBuf,
    config: KitConfig,
    uid: u32,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
}

impl Drop for Rig {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn write_json(path: &Path, v: &serde_json::Value) -> anyhow::Result<()> {
    std::fs::write(path, serde_json::to_vec_pretty(v)?)
        .with_context(|| format!("write {}", path.display()))
}

impl Rig {
    async fn new(binary: &Path, store: &Path) -> anyhow::Result<Self> {
        static N: AtomicU64 = AtomicU64::new(0);
        // A UNIX socket path holds about 108 bytes: the directory is a short one.
        let dir = std::env::temp_dir().join(format!(
            "atoom-stm-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(dir.join("docs")).context("the kit's directory")?;
        let uid = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(&dir)?);
        let config = KitConfig::new()?;
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let source = dir.join("c");
        let router = config.source.router();
        let cfg = ServerConfig::new(&source);
        tokio::spawn(async move {
            let _ = atoom_socket::serve(cfg, router, async {
                let _ = stopped.await;
            })
            .await;
        });
        let rig = Self {
            binary: binary.to_owned(),
            store: store.to_owned(),
            dir,
            config,
            uid,
            stop: Some(stop),
        };
        let deadline = Instant::now() + WAIT;
        while !source.exists() {
            ensure!(Instant::now() < deadline, "the kit's source did not serve");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        write_json(
            &rig.dir.join("declaration.json"),
            &serde_json::to_value(declaration())?,
        )?;
        write_json(&rig.dir.join("rules.json"), &rules(CALLER, uid))?;
        for segment in ["plan", "rate", "notice"] {
            let doc = rig
                .config
                .source
                .value(segment)
                .context("the kit's document")?;
            std::fs::write(rig.dir.join("docs").join(format!("{segment}.jws")), doc)?;
        }
        Ok(rig)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// The arguments of `serve` on the socket `socket`, with the rules file `rules`.
    fn serve_args(&self, socket: &str, rules: &str, lossy: bool) -> Vec<String> {
        let p = |n: &str| self.path(n).display().to_string();
        let store = self.store.display().to_string();
        let mut args = vec![
            "serve".into(),
            "--socket".into(),
            p(socket),
            "--scope".into(),
            new_scope(),
            "--declaration".into(),
            p("declaration.json"),
            "--rules".into(),
            p(rules),
            "--durable-socket".into(),
            store.clone(),
            "--temp-socket".into(),
            store,
            "--config-socket".into(),
            p("c"),
            "--secrets-socket".into(),
            p("c"),
        ];
        if lossy {
            args.push("--allow-lossy-for-durable".into());
        }
        args
    }

    fn spawn(&self, args: &[String]) -> anyhow::Result<Child> {
        Command::new(&self.binary)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .with_context(|| format!("start {}", self.binary.display()))
    }

    /// Starts the thin main on `socket` and waits until it serves.
    async fn serve(&self, socket: &str, rules: &str) -> anyhow::Result<Served> {
        let mut child = self.spawn(&self.serve_args(socket, rules, true))?;
        let path = self.path(socket);
        let deadline = Instant::now() + WAIT;
        while !path.exists() {
            if let Some(status) = child.try_wait()? {
                bail!("the thin main exited before it served: {status}");
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                bail!("the thin main did not serve in {WAIT:?}");
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Ok(Served {
            child,
            socket: path,
        })
    }

    /// Runs the thin main with `args` and answers its exit code, which must come within the bound.
    async fn exit_code(&self, args: &[String]) -> anyhow::Result<i32> {
        let mut child = self.spawn(args)?;
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(status) = child.try_wait()? {
                return status
                    .code()
                    .context("the thin main was stopped by a signal");
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                bail!("the thin main did not exit in {WAIT:?}");
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

/// Runs the cases of the thin main: the executable `binary` (`block-state`) over the store driver on the socket `store`, which must be
/// a driver the kit's run binds to both the durable and the temp class (a lossy one is accepted, on purpose).
pub async fn thin_main(binary: &Path, store: &Path) -> Vec<Case> {
    let rig = match Rig::new(binary, store).await {
        Ok(r) => r,
        Err(e) => {
            return vec![Case {
                name: "thin_main_setup",
                passed: false,
                detail: format!("{e:#}"),
            }];
        }
    };
    let served = match rig.serve("b", "rules.json").await {
        Ok(s) => s,
        Err(e) => {
            return vec![Case {
                name: "thin_main_serves",
                passed: false,
                detail: format!("{e:#}"),
            }];
        }
    };
    vec![
        run_case("thin_main_describe", describe(&served)).await,
        run_case("thin_main_verbs_and_versions", verbs(&served)).await,
        run_case("thin_main_deny_by_default", deny_by_default(&served)).await,
        run_case("thin_main_own_ids", own_ids(&served)).await,
        run_case("thin_main_self_scoped", self_scoped(&served)).await,
        run_case("thin_main_count", count(&served)).await,
        run_case("thin_main_lease", lease(&served)).await,
        run_case("thin_main_watch_over_its_socket", Box::pin(watch(&served))).await,
        run_case("thin_main_config_and_secrets", config_and_secrets(&served)).await,
        run_case("thin_main_unnamed_uid", unnamed_uid(&rig)).await,
        run_case("thin_main_start_refusals", start_refusals(&rig)).await,
        run_case("thin_main_check", check(&rig)).await,
    ]
}

/// `Describe` answers the kit's kinds, each declared by the kit's declaration as read from its file.
async fn describe(s: &Served) -> anyhow::Result<()> {
    let r = s
        .rpc()
        .describe(DescribeRequest::default())
        .await?
        .into_owned();
    let want = declaration();
    ensure!(
        r.kinds.len() == want.kinds.len(),
        "{} kinds; want {}",
        r.kinds.len(),
        want.kinds.len()
    );
    for k in &r.kinds {
        ensure!(
            k.declared_by == want.name,
            "a kind declared by {:?}",
            k.declared_by
        );
    }
    Ok(())
}

/// A create, a read, an update at its version, a listing and a delete, through the socket; the authorization is not the file's.
async fn verbs(s: &Served) -> anyhow::Result<()> {
    let c = s.rpc();
    let a = addr("t1", "note", "a");
    let w = write(&c, vec![op(WireVerb::CREATE, a.clone(), b"one", 0)], "").await?;
    let v1 = w.items.first().map(|i| i.version).context("no version")?;
    let got = get(&c, a.clone()).await?;
    ensure!(
        got.item.as_option().map(|i| i.value.as_slice()) == Some(b"one"),
        "the value read back"
    );
    refused(
        write(&c, vec![op(WireVerb::UPDATE, a.clone(), b"x", v1 + 1)], "").await,
        ErrorCode::Aborted,
        "version",
        "operations[0].if_version",
    )
    .context("an update at another version")?;
    write(
        &c,
        vec![op(WireVerb::UPDATE, a.clone(), b"two", v1)],
        "anything",
    )
    .await?;
    let l = list(&c, listing("note", "t1")).await?;
    ensure!(l.items.len() == 1, "{} items listed; want 1", l.items.len());
    write(&c, vec![op(WireVerb::DELETE, a.clone(), b"", 0)], "").await?;
    refused(get(&c, a).await, ErrorCode::NotFound, "absent", "address").context("a deleted item")
}

/// A kind, a verb and a caller with no rule is refused with the rule of the file.
async fn deny_by_default(s: &Served) -> anyhow::Result<()> {
    let c = s.rpc();
    refused(
        get(&c, addr("t1", "vault", "a")).await,
        ErrorCode::PermissionDenied,
        RULE,
        "",
    )
    .context("a kind with no rule")?;
    refused(
        write(
            &c,
            vec![op(
                WireVerb::APPLY,
                addr("", "setting", "writer/a"),
                b"v",
                0,
            )],
            "",
        )
        .await,
        ErrorCode::PermissionDenied,
        RULE,
        "",
    )
    .context("a verb with no rule")
}

/// The verb `count` of the rules file (record 0041): a counter kind the rules allow is counted and read over the socket; one they do
/// not, and a verb they do not name on it, are refused with the rule `rules_file`.
async fn count(s: &Served) -> anyhow::Result<()> {
    let c = s.rpc();
    let req = |a, delta| CountRequest {
        address: a,
        delta,
        ceiling: 10,
        ..CountRequest::default()
    };
    let r = c
        .count(req(addr("t1", "hits", "a").into(), 4))
        .await?
        .into_owned();
    ensure!(r.counter == 4, "count: {}", r.counter);
    let got = get(&c, addr("t1", "hits", "a")).await?;
    ensure!(
        got.item.as_option().map(|i| i.counter) == Some(4),
        "get shows no counter"
    );
    refused(
        c.count(req(addr("t1", "hits", "a").into(), 7)).await,
        ErrorCode::ResourceExhausted,
        "ceiling",
        "ceiling",
    )?;
    refused(
        c.count(req(addr("", "total", "a").into(), 1)).await,
        ErrorCode::PermissionDenied,
        RULE,
        "",
    )
    .context("a counter kind with no rule")?;
    refused(
        write(
            &c,
            vec![op(WireVerb::DELETE, addr("t1", "hits", "a"), b"", 0)],
            "",
        )
        .await,
        ErrorCode::PermissionDenied,
        RULE,
        "",
    )
    .context("a delete with no rule")
}

/// A lease kind declared in a file (`leaseHold`, record 0042) keeps its version across a release, over the socket.
async fn lease(s: &Served) -> anyhow::Result<()> {
    let c = s.rpc();
    let a = addr("", "lease", "adapter/sync");
    let version =
        |r: &crate::atoom::state::v1alpha1::WriteResponse| r.items.first().map(|i| i.version);
    let first = write(&c, vec![op(WireVerb::CREATE, a.clone(), b"a", 0)], "").await?;
    let v1 = version(&first).context("no item")?;
    write(&c, vec![op(WireVerb::DELETE, a.clone(), b"", v1)], "")
        .await
        .context("the release")?;
    let second = write(&c, vec![op(WireVerb::CREATE, a, b"b", 0)], "").await?;
    let v2 = version(&second).context("no item")?;
    ensure!(v2 > v1, "the token {v2} is not above {v1}");
    Ok(())
}

/// A rule with `own_ids` narrows the caller to the ids under its name.
async fn own_ids(s: &Served) -> anyhow::Result<()> {
    let c = s.rpc();
    write(
        &c,
        vec![op(
            WireVerb::CREATE,
            addr("", "setting", "writer/a"),
            b"v",
            0,
        )],
        "",
    )
    .await
    .context("an id of the caller's own")?;
    refused(
        write(
            &c,
            vec![op(
                WireVerb::CREATE,
                addr("", "setting", "other/a"),
                b"v",
                0,
            )],
            "",
        )
        .await,
        ErrorCode::PermissionDenied,
        "rule",
        "operations[0].address.id",
    )
    .context("another id")
}

/// A rule of a self-scoped kind without `own_ids` still keeps the caller to its own ids: the rules file checks whose id a write or a
/// `Get` names, as the kind's flag promises, so a create, an apply or a delete of another's id, and a read of one, are refused at the id.
async fn self_scoped(s: &Served) -> anyhow::Result<()> {
    let c = s.rpc();
    let mine = addr("", "claim", "writer/lock");
    let theirs = addr("", "claim", "other/lock");
    write(&c, vec![op(WireVerb::CREATE, mine.clone(), b"v", 0)], "")
        .await
        .context("an id of the caller's own")?;
    get(&c, mine)
        .await
        .context("a read of the caller's own id")?;
    for verb in [WireVerb::CREATE, WireVerb::APPLY, WireVerb::DELETE] {
        refused(
            write(&c, vec![op(verb, theirs.clone(), b"v", 0)], "").await,
            ErrorCode::PermissionDenied,
            "rule",
            "operations[0].address.id",
        )
        .with_context(|| format!("{verb:?} of another's id"))?;
    }
    refused(
        get(&c, theirs).await,
        ErrorCode::PermissionDenied,
        "rule",
        "address.id",
    )
    .context("a read of another's id")
}

/// A watch from a listing's point hears a write made after it, over the thin main's socket.
async fn watch(s: &Served) -> anyhow::Result<()> {
    let c = s.rpc();
    let l = list(&c, listing("note", "t2")).await?;
    let mut w = watch_in(&c, "note", "t2", l.resume_point, l.log_epoch)
        .await
        .map_err(|e| anyhow::anyhow!("the watch: {}", e.code.as_str()))?;
    write(
        &c,
        vec![op(WireVerb::CREATE, addr("t2", "note", "heard"), b"v", 0)],
        "",
    )
    .await?;
    let m = w.msg().await?;
    ensure!(
        kind_of(&m) == ChangeType::CHANGE_TYPE_PUT && id_of(&m) == "heard",
        "heard {:?} of {:?}; want the put of heard",
        kind_of(&m),
        id_of(&m)
    );
    Ok(())
}

/// The config class over the source on its socket, its documents plain (record 0052), and the secret class.
async fn config_and_secrets(s: &Served) -> anyhow::Result<()> {
    let c = s.rpc();
    let rate = get(&c, addr("", "rate", "default")).await?;
    ensure!(
        rate.item.as_option().map(|i| i.value.as_slice()) == Some(RATE_BYTES),
        "the typed item's bytes"
    );
    let plan = get(&c, addr("", "plan", "basic")).await?;
    ensure!(
        plan.item.as_option().map(|i| i.value.as_slice()) == Some(br#"{"name":"b","seats":5}"#),
        "the untyped item is not canonical JSON"
    );
    let secret = get(&c, addr("", "token", "api")).await?;
    ensure!(
        secret.item.as_option().map(|i| i.value.as_slice()) == Some(SECRET),
        "the secret's bytes"
    );
    refused(
        get(&c, addr("", "notice", "default")).await,
        ErrorCode::PermissionDenied,
        RULE,
        "",
    )
    .context("a config kind with no rule")
}

/// A uid the guard admits and the rules file does not name is refused every call, `rule`.
async fn unnamed_uid(rig: &Rig) -> anyhow::Result<()> {
    write_json(
        &rig.path("other-rules.json"),
        &rules("someone", rig.uid.wrapping_add(1)),
    )?;
    let s = rig.serve("u", "other-rules.json").await?;
    refused(
        s.rpc().describe(DescribeRequest::default()).await,
        ErrorCode::PermissionDenied,
        "rule",
        "",
    )
}

/// The thin main does not start (exit 1) when its durable store is lossy and it was not told to accept one, or when its rules name a
/// kind that is not declared; a missing flag is a usage error (exit 2).
async fn start_refusals(rig: &Rig) -> anyhow::Result<()> {
    let code = rig
        .exit_code(&rig.serve_args("l", "rules.json", false))
        .await?;
    ensure!(code == 1, "a lossy durable store: exit {code}; want 1");
    write_undeclared(rig)?;
    let code = rig
        .exit_code(&rig.serve_args("n", "undeclared.json", true))
        .await?;
    ensure!(
        code == 1,
        "a rule of a kind not declared: exit {code}; want 1"
    );
    write_counter_write(rig)?;
    let code = rig
        .exit_code(&rig.serve_args("w", "counter-write.json", true))
        .await?;
    ensure!(
        code == 1,
        "a rule that writes a counter kind: exit {code}; want 1"
    );
    let mut no_scope = rig.serve_args("m", "rules.json", true);
    let at = no_scope
        .iter()
        .position(|a| a == "--scope")
        .context("--scope")?;
    no_scope.drain(at..at + 2);
    let code = rig.exit_code(&no_scope).await?;
    ensure!(code == 2, "no --scope: exit {code}; want 2");
    ensure!(
        !rig.path("l").exists() && !rig.path("n").exists() && !rig.path("w").exists(),
        "a refused start made its socket"
    );
    Ok(())
}

/// `check` passes the kit's files and documents (exit 0), and refuses a signed document (record 0052) and a rule of a kind that is not
/// declared (exit 3).
async fn check(rig: &Rig) -> anyhow::Result<()> {
    let p = |n: &str| rig.path(n).display().to_string();
    let args = |rules: &str, docs: &str| -> Vec<String> {
        vec![
            "check".into(),
            "--scope".into(),
            "kit".into(),
            "--declaration".into(),
            p("declaration.json"),
            "--rules".into(),
            p(rules),
            "--config-dir".into(),
            p(docs),
        ]
    };
    let code = rig.exit_code(&args("rules.json", "docs")).await?;
    ensure!(code == 0, "the kit's files: exit {code}; want 0");
    write_undeclared(rig)?;
    let code = rig.exit_code(&args("undeclared.json", "docs")).await?;
    ensure!(
        code == 3,
        "a rule of a kind not declared: exit {code}; want 3"
    );
    write_counter_write(rig)?;
    let code = rig.exit_code(&args("counter-write.json", "docs")).await?;
    ensure!(
        code == 3,
        "a rule that writes a counter kind: exit {code}; want 3"
    );
    std::fs::create_dir_all(rig.path("spoiled"))?;
    for segment in ["plan", "rate", "notice"] {
        std::fs::copy(
            rig.path("docs").join(format!("{segment}.jws")),
            rig.path("spoiled").join(format!("{segment}.jws")),
        )?;
    }
    std::fs::write(
        rig.path("spoiled").join("plan.jws"),
        super::config_secrets::jws(&super::config_secrets::plan_payload(20)),
    )?;
    let code = rig.exit_code(&args("rules.json", "spoiled")).await?;
    ensure!(code == 3, "a signed document: exit {code}; want 3");
    Ok(())
}
