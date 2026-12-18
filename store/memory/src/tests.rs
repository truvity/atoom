use atoom_store::atoom::store::v1alpha1::Durability;
use atoom_store_conformance::{Claims, item_suite, item_suite_expecting, report};

use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_memory_engine_passes_the_item_suite() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("durable.sock");
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let engine = MemoryEngine::new();
    let path = socket.clone();
    let server = tokio::spawn(async move {
        engine
            .serve(&path, async {
                let _ = stopped.await;
            })
            .await
    });
    for _ in 0..100 {
        if socket.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // The memory driver declares lossy: a restart loses every write (record 0017).
    let expect = Claims {
        durability: Some(Durability::DURABILITY_LOSSY),
        counter_idempotent: true,
    };
    let cases = item_suite_expecting(atoom_socket::dial(&socket), expect).await;
    let mut out = Vec::new();
    let verdict = report(&cases, &mut out);
    print!("{}", String::from_utf8_lossy(&out));
    let _ = stop.send(());
    server.await.unwrap().unwrap();
    verdict.unwrap();
    assert!(cases.len() >= 10, "the suite ran {} cases", cases.len());
}

/// A log made again (a reset, or a restore into a new engine) has another epoch, and a position saved before it is
/// refused after the new log has grown past the saved sequence: the same number there names another position. A
/// stream that is open when the log is made again ends with the same refusal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_log_made_again_has_another_epoch_and_a_saved_position_is_refused() {
    use atoom_store::atoom::store::v1alpha1::{ItemServiceClient, Put};
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("durable.sock");
    let engine = MemoryEngine::new();
    let (path, served) = (socket.clone(), engine.clone());
    tokio::spawn(async move { served.serve(&path, std::future::pending()).await });
    for _ in 0..100 {
        if socket.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let c = atoom_socket::dial(&socket);
    let rpc = ItemServiceClient::new(c.transport(), c.config());
    let write = |key: String| {
        let rpc = rpc.clone();
        async move {
            rpc.transact(TransactRequest {
                puts: vec![Put {
                    key: key.into_bytes(),
                    value: b"v".to_vec(),
                    log: true,
                    ..Put::default()
                }],
                ..TransactRequest::default()
            })
            .await
            .unwrap();
        }
    };
    let position = || {
        let rpc = rpc.clone();
        async move {
            let r = rpc
                .query(QueryRequest {
                    prefix: b"epoch/".to_vec(),
                    page_size: 1,
                    ..QueryRequest::default()
                })
                .await
                .unwrap()
                .into_owned();
            (r.log_head, r.log_epoch)
        }
    };
    let tail = |from_sequence: u64, log_epoch: u64| {
        let rpc = rpc.clone();
        async move {
            let mut s = rpc
                .tail_log(TailLogRequest {
                    from_sequence,
                    log_epoch,
                    ..TailLogRequest::default()
                })
                .await?;
            tokio::time::timeout(Duration::from_millis(400), s.message())
                .await
                .map_or(Ok(()), |m| m.map(|_| ()))
        }
    };
    for i in 0..5 {
        write(format!("epoch/a{i}")).await;
    }
    let (head, e1) = position().await;
    assert!(e1 != 0 && head >= 6);
    assert!(tail(head, e1).await.is_ok());
    let mut open = rpc
        .tail_log(TailLogRequest {
            from_sequence: head,
            log_epoch: e1,
            ..TailLogRequest::default()
        })
        .await
        .unwrap();

    engine.reset();
    for i in 0..10 {
        write(format!("epoch/b{i}")).await;
    }
    let (now, e2) = position().await;
    assert_ne!(e2, e1, "a log made again has another epoch");
    assert!(now >= head, "the new log has grown past the saved sequence");
    for epoch in [e1, 0] {
        let err = tail(head, epoch)
            .await
            .expect_err("a position of another log");
        assert_eq!(err.code, ErrorCode::FailedPrecondition);
        assert_eq!(refusal::reason(&err).as_deref(), Some("sequence_expired"));
    }
    assert!(
        tail(head, e2).await.is_ok(),
        "the same number in the new log is its own"
    );
    let end = tokio::time::timeout(Duration::from_secs(5), open.message())
        .await
        .expect("the old stream ends")
        .map(|_| ())
        .expect_err("the old stream is refused");
    assert_eq!(refusal::reason(&end).as_deref(), Some("sequence_expired"));
}

/// Serves `engine` on a socket of its own, and answers a client of it with the directory that holds the socket.
async fn served(
    engine: &MemoryEngine,
) -> (
    tempfile::TempDir,
    atoom_store::atoom::store::v1alpha1::ItemServiceClient<atoom_socket::Transport>,
) {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("durable.sock");
    let (path, engine) = (socket.clone(), engine.clone());
    tokio::spawn(async move { engine.serve(&path, std::future::pending()).await });
    for _ in 0..100 {
        if socket.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let c = atoom_socket::dial(&socket);
    (
        dir,
        atoom_store::atoom::store::v1alpha1::ItemServiceClient::new(c.transport(), c.config()),
    )
}

fn logged_put(key: &str, expires_ms: Option<i64>) -> TransactRequest {
    TransactRequest {
        puts: vec![atoom_store::atoom::store::v1alpha1::Put {
            key: key.as_bytes().to_vec(),
            value: b"v".to_vec(),
            log: true,
            expires_at: expires_ms.map(rules::ms_to_ts).into(),
            ..atoom_store::atoom::store::v1alpha1::Put::default()
        }],
        ..TransactRequest::default()
    }
}

/// Waits up to five seconds for `done`, and answers whether it came.
async fn eventually(mut done: impl FnMut() -> bool) -> bool {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        if done() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    done()
}

/// The sweeper lives no longer than the serve that started it: dropping the serve future, without its shutdown, stops the sweeper too,
/// so no task is left holding the engine.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_serve_leaves_no_sweeper_behind() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("durable.sock");
    let engine = MemoryEngine::new().with_sweep_interval(Duration::from_millis(20));
    let probe = Arc::clone(&engine.state);
    let path = socket.clone();
    let served = tokio::spawn(async move { engine.serve(&path, std::future::pending()).await });
    for _ in 0..100 {
        if socket.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        Arc::strong_count(&probe) > 1,
        "the engine is held while it serves"
    );
    served.abort();
    assert!(served.await.unwrap_err().is_cancelled());
    assert!(
        eventually(|| Arc::strong_count(&probe) == 1).await,
        "a task still holds the engine after its serve was dropped"
    );
}

/// A served engine frees an expired item on a timer, with no tail open, and logs the removal of one written with a log row: the
/// sweeper is the engine's, not a side effect of a watcher.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_items_are_freed_with_no_tail_open() {
    let engine = MemoryEngine::new().with_sweep_interval(Duration::from_millis(100));
    let (_dir, rpc) = served(&engine).await;
    rpc.transact(logged_put("sweep/a", Some(now_ms() + 100)))
        .await
        .unwrap();
    rpc.transact(logged_put("sweep/b", None)).await.unwrap();
    assert!(
        eventually(|| !engine.lock().items.contains_key(b"sweep/a".as_slice())).await,
        "an expired item stayed in memory with no tail open"
    );
    let st = engine.lock();
    assert!(
        st.items.contains_key(b"sweep/b".as_slice()),
        "an item with no expiry was swept"
    );
    let last = st.log.last().unwrap();
    assert!(
        last.deleted && last.key == b"sweep/a",
        "the sweep logged no delete row for the expired item"
    );
}

/// The log keeps its rows for the retention and no longer: the sweeper trims it and raises a floor, a tail from below the floor is
/// `sequence_expired`, the head never goes back, and a tail from the floor hears the next write.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_log_is_trimmed_past_its_retention_and_a_tail_below_it_is_refused() {
    // A retention far above the tail's poll (50 ms): the row of the write below is delivered long before a trim could take it.
    let engine = MemoryEngine::new()
        .with_log_retention(Duration::from_secs(1))
        .with_sweep_interval(Duration::from_millis(100));
    let (_dir, rpc) = served(&engine).await;
    for i in 0..5 {
        rpc.transact(logged_put(&format!("trim/a{i}"), None))
            .await
            .unwrap();
    }
    let position = || {
        let rpc = rpc.clone();
        async move {
            let r = rpc
                .query(QueryRequest {
                    prefix: b"trim/".to_vec(),
                    page_size: 1,
                    ..QueryRequest::default()
                })
                .await
                .unwrap()
                .into_owned();
            (r.log_head, r.log_epoch)
        }
    };
    let (head, epoch) = position().await;
    assert!(head >= 6, "the marker row and five writes: head {head}");
    assert!(
        eventually(|| engine.lock().log.is_empty()).await,
        "the log kept rows past its retention"
    );
    assert_eq!(position().await, (head, epoch), "the head went back");
    // A refusal of a stream comes at its opening or as its end, before any row.
    let below = async {
        let mut s = rpc
            .tail_log(TailLogRequest {
                from_sequence: 2,
                log_epoch: epoch,
                ..TailLogRequest::default()
            })
            .await?;
        s.message().await.map(|_| ())
    };
    let err = tokio::time::timeout(Duration::from_secs(5), below)
        .await
        .expect("a tail from below the floor answers")
        .expect_err("a tail from below the floor");
    assert_eq!(err.code, ErrorCode::FailedPrecondition);
    assert_eq!(refusal::reason(&err).as_deref(), Some("sequence_expired"));
    let mut tail = rpc
        .tail_log(TailLogRequest {
            from_sequence: head,
            log_epoch: epoch,
            ..TailLogRequest::default()
        })
        .await
        .expect("a tail from the floor");
    rpc.transact(logged_put("trim/after", None)).await.unwrap();
    let row = tokio::time::timeout(Duration::from_secs(5), tail.message())
        .await
        .expect("the next write is heard")
        .unwrap()
        .expect("a row")
        .to_owned_message();
    assert_eq!(
        (row.sequence, row.key.as_slice()),
        (head + 1, b"trim/after".as_slice())
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_run_of_the_suite_finds_the_engine_clean() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("durable.sock");
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let engine = MemoryEngine::new();
    let state = engine.clone();
    let path = socket.clone();
    let server = tokio::spawn(async move {
        engine
            .serve(&path, async {
                let _ = stopped.await;
            })
            .await
    });
    for _ in 0..100 {
        if socket.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    for _ in 0..2 {
        let cases = item_suite(atoom_socket::dial(&socket)).await;
        report(&cases, &mut Vec::new()).unwrap();
    }
    // The suite removes what it wrote.
    assert!(state.lock().items.is_empty(), "the suite left items behind");
    let _ = stop.send(());
    server.await.unwrap().unwrap();
}

/// The two functions a driver's crash test runs around a crash, here with no crash between them (the memory driver is lossy
/// and has none): what the first wrote and added, the second finds, the counter included, and removes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_crash_functions_find_the_items_and_the_counter_they_wrote() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("durable.sock");
    let engine = MemoryEngine::new();
    let (path, served) = (socket.clone(), engine.clone());
    tokio::spawn(async move { served.serve(&path, std::future::pending()).await });
    for _ in 0..100 {
        if socket.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let survivors = atoom_store_conformance::durability_before_crash(atoom_socket::dial(&socket))
        .await
        .unwrap();
    let counters: Vec<i64> = engine
        .lock()
        .items
        .values()
        .map(|r| r.counter)
        .filter(|c| *c != 0)
        .collect();
    assert_eq!(counters, [15], "the adds before the crash made one counter");
    atoom_store_conformance::durability_after_restart(atoom_socket::dial(&socket), &survivors)
        .await
        .unwrap();
    assert!(
        engine.lock().items.is_empty(),
        "the functions left items behind"
    );
}
