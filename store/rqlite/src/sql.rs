//! The SQL of the driver, one function per statement shape, so that what runs is readable in one
//! place (and testable without a database).
//!
//! Rules that hold for every statement here (store/rqlite/docs/design.md):
//!
//! - No `ATTACH`, no trigger, no default that is not deterministic: rqlite replicates the
//!   statement text and a replica would compute its own `now`. Every timestamp is a parameter.
//! - Bytes travel as hex text (`unhex(?)`, `hex(x)`), keys as text.
//! - A key range is `key >= prefix AND key < successor`, never `LIKE` with user bytes.

use atoom_store_conformance::rules::{Expected, prefix_successor};

use crate::client::{Param, Stmt, hex};

/// The version of the schema this build speaks, kept in `<ns>_meta`.
pub const SCHEMA_VERSION: i64 = 2;

/// The most log rows one poll of a tail takes.
pub const TAIL_BATCH: i64 = 500;

/// How many of the newest idempotency keys of an item the driver keeps (record 0044): the add that records a key past it forgets the
/// oldest of the item, in the same transaction, and no add is refused for it. The capability `counter_idempotent_keys` says it.
pub const IDEMPOTENT_KEYS: i64 = 128;

/// The tables of one namespace (`durable` or `temp`).
#[derive(Clone, Debug)]
pub struct Ns {
    /// `<ns>_items`.
    pub items: String,
    /// `<ns>_index`.
    pub index: String,
    /// `<ns>_log`.
    pub log: String,
    /// `<ns>_meta`.
    pub meta: String,
    /// `<ns>_keys`: the idempotency keys of the adds that made a counter, one row for each key of an item (record 0044).
    pub keys: String,
    /// `<ns>_guard`: always empty; a failed condition inserts a NULL into it.
    pub guard: String,
}

impl Ns {
    /// The tables of a namespace. Only the two ports of the item contract exist.
    ///
    /// # Errors
    ///
    /// For any name but `durable` and `temp`.
    pub fn new(name: &str) -> anyhow::Result<Self> {
        anyhow::ensure!(
            matches!(name, "durable" | "temp"),
            "--namespace: want durable or temp"
        );
        Ok(Self {
            items: format!("{name}_items"),
            index: format!("{name}_index"),
            log: format!("{name}_log"),
            meta: format!("{name}_meta"),
            keys: format!("{name}_keys"),
            guard: format!("{name}_guard"),
        })
    }

    /// The schema, idempotently (`serve` runs it, `check` does not). `epoch` is the epoch for a log that this creates: a new
    /// random value from [`atoom_store_conformance::rules::new_log_epoch`], a parameter because a replica must not draw its own.
    /// It is kept in `<ns>_meta` as `log_epoch`, with the log, and the statements that take it are conditional, so a
    /// schema that is run again, or run by a second node, keeps the epoch the log has.
    #[must_use]
    pub fn ddl(&self, epoch: i64) -> Vec<Stmt> {
        let Self {
            items,
            index,
            log,
            meta,
            keys,
            guard,
        } = self;
        let none = Vec::new;
        vec![
            Stmt::new(
                format!(
                    "CREATE TABLE IF NOT EXISTS {meta}(name TEXT PRIMARY KEY, value INTEGER NOT NULL)"
                ),
                none(),
            ),
            // The expiry is milliseconds since the epoch, as the consumer gave it. The counter is the one `Add` keeps beside the
            // value; a table made before it gains it with [`Ns::add_counter_column`].
            Stmt::new(
                format!(
                    "CREATE TABLE IF NOT EXISTS {items}(key TEXT PRIMARY KEY, version INTEGER NOT NULL, \
                     value BLOB NOT NULL, expires_at INTEGER, logged INTEGER NOT NULL DEFAULT 0, \
                     counter INTEGER NOT NULL DEFAULT 0)"
                ),
                none(),
            ),
            Stmt::new(
                format!(
                    "CREATE INDEX IF NOT EXISTS {items}_expiry ON {items}(expires_at) WHERE expires_at IS NOT NULL"
                ),
                none(),
            ),
            Stmt::new(
                format!(
                    "CREATE TABLE IF NOT EXISTS {index}(name TEXT NOT NULL, value BLOB NOT NULL, \
                     key TEXT NOT NULL, PRIMARY KEY(name, value, key))"
                ),
                none(),
            ),
            Stmt::new(
                format!("CREATE INDEX IF NOT EXISTS {index}_key ON {index}(key)"),
                none(),
            ),
            // `logged_at` is the driver's clock and is used only to trim old rows.
            Stmt::new(
                format!(
                    "CREATE TABLE IF NOT EXISTS {log}(seq INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT NOT NULL, \
                     version INTEGER NOT NULL, deleted INTEGER NOT NULL, logged_at INTEGER NOT NULL)"
                ),
                none(),
            ),
            // A log that never had a row is a new log and gets a new epoch, before its marker row makes it an old one: so
            // sequence numbers begin again only under an epoch that no saved resume point holds. A log table that was
            // dropped and made again has no counter left, and so gets one even if this table stayed.
            Stmt::new(
                format!(
                    "INSERT OR REPLACE INTO {meta}(name, value) SELECT 'log_epoch', ? \
                     WHERE NOT EXISTS (SELECT 1 FROM sqlite_sequence WHERE name = '{log}')"
                ),
                vec![Param::Int(epoch)],
            ),
            // The floor belongs to the log it trimmed. A log that never had a row is a new one that begins at sequence 1, so a
            // floor left by the old one (the meta table stayed, the log table did not) would stand above its first rows and
            // hide them: the head is the higher of the newest row and the floor.
            Stmt::new(
                format!(
                    "UPDATE {meta} SET value = 0 WHERE name = 'log_floor' \
                     AND NOT EXISTS (SELECT 1 FROM sqlite_sequence WHERE name = '{log}')"
                ),
                none(),
            ),
            // The log starts with a marker row, sequence 1, so that its head is never 0: a resume point
            // of 0 means "from now" and a snapshot taken from an empty log must still have a position to
            // watch from. Only a log that never had a row gets it (a trimmed log keeps its counter).
            Stmt::new(
                format!(
                    "INSERT INTO {log}(seq, key, version, deleted, logged_at) SELECT 1, '', 0, 0, 0 \
                     WHERE NOT EXISTS (SELECT 1 FROM sqlite_sequence WHERE name = '{log}')"
                ),
                none(),
            ),
            // The idempotency keys of an item (record 0044): the counter and the version the add that made the key answered. A
            // row lives as long as the item's index entries do: it goes when the item is put, deleted, swept, or made again after
            // its expiry. A store made before the keys gains the table here, with no row.
            Stmt::new(
                format!(
                    "CREATE TABLE IF NOT EXISTS {keys}(key TEXT NOT NULL, idem TEXT NOT NULL, counter INTEGER NOT NULL, \
                     version INTEGER NOT NULL, PRIMARY KEY(key, idem))"
                ),
                none(),
            ),
            Stmt::new(
                format!("CREATE TABLE IF NOT EXISTS {guard}(ok INTEGER NOT NULL)"),
                none(),
            ),
            Stmt::new(
                format!(
                    "INSERT OR IGNORE INTO {meta}(name, value) VALUES ('schema_version', ?), ('log_floor', 0), \
                     ('log_epoch', ?)"
                ),
                // The epoch of the log is the one above; this one only fills a row that is missing (a log made before
                // the epoch existed, or a row an operator deleted to make a new epoch after loading a database file).
                vec![Param::Int(SCHEMA_VERSION), Param::Int(epoch)],
            ),
        ]
    }

    /// Reads the schema version.
    #[must_use]
    pub fn schema_version(&self) -> Stmt {
        Stmt::new(
            format!(
                "SELECT value FROM {} WHERE name = 'schema_version'",
                self.meta
            ),
            vec![],
        )
    }

    /// Adds the column `counter` to an items table made before it (schema version 2 without the counter). It fails with
    /// "duplicate column name" when the column is there, which [`crate::Driver::ensure_schema`] takes as done: SQLite has no
    /// `ADD COLUMN IF NOT EXISTS`, and two nodes may run it at once. Every row gets 0, which is the counter of an item no `Add`
    /// changed: no data moves.
    #[must_use]
    pub fn add_counter_column(&self) -> Stmt {
        Stmt::new(
            format!(
                "ALTER TABLE {} ADD COLUMN counter INTEGER NOT NULL DEFAULT 0",
                self.items
            ),
            vec![],
        )
    }

    /// Reads no row, and fails when the items table has no column `counter`: the check that the schema is the one this build
    /// speaks.
    #[must_use]
    pub fn counter_column(&self) -> Stmt {
        Stmt::new(
            format!("SELECT counter FROM {} LIMIT 0", self.items),
            vec![],
        )
    }

    // ---- reads ------------------------------------------------------------------------------

    /// One live item with its index entries (one row per entry; one row with a NULL name when it
    /// has none). The columns are those of [`Ns::query`].
    #[must_use]
    pub fn get(&self, key: &str, now: i64) -> Stmt {
        Stmt::new(
            format!(
                "SELECT i.key, i.version, hex(i.value), i.expires_at, i.counter, x.name, hex(x.value) \
                 FROM {items} AS i LEFT JOIN {index} AS x ON x.key = i.key \
                 WHERE i.key = ? AND (i.expires_at IS NULL OR i.expires_at > ?) \
                 ORDER BY x.name, x.value",
                items = self.items,
                index = self.index
            ),
            vec![Param::Text(key.to_owned()), Param::Int(now)],
        )
    }

    /// One page of live items in key order: under `prefix`, after `after` (the last key of the
    /// previous page), optionally those with an index entry; `limit` items, each with its index
    /// entries. The limit applies to items, not rows, so it sits in a subquery.
    #[must_use]
    pub fn query(
        &self,
        prefix: &str,
        after: Option<&str>,
        index: Option<(&str, &[u8])>,
        limit: usize,
        now: i64,
    ) -> Stmt {
        let mut cond = vec!["(expires_at IS NULL OR expires_at > ?)".to_owned()];
        let mut params = vec![Param::Int(now)];
        if let Some(after) = after {
            cond.push("key > ?".into());
            params.push(Param::Text(after.to_owned()));
        } else if !prefix.is_empty() {
            cond.push("key >= ?".into());
            params.push(Param::Text(prefix.to_owned()));
        }
        if let Some(end) = prefix_successor(prefix.as_bytes()) {
            cond.push("key < ?".into());
            // A successor of printable ASCII is printable ASCII (rules::check_key).
            params.push(Param::Text(String::from_utf8_lossy(&end).into_owned()));
        }
        if let Some((name, value)) = index {
            cond.push(format!(
                "key IN (SELECT key FROM {} WHERE name = ? AND value = unhex(?))",
                self.index
            ));
            params.push(Param::Text(name.to_owned()));
            params.push(Param::Text(hex(value)));
        }
        params.push(Param::Int(i64::try_from(limit).unwrap_or(i64::MAX)));
        Stmt::new(
            format!(
                "SELECT i.key, i.version, hex(i.value), i.expires_at, i.counter, x.name, hex(x.value) \
                 FROM (SELECT key, version, value, expires_at, counter FROM {items} WHERE {cond} ORDER BY key LIMIT ?) AS i \
                 LEFT JOIN {index} AS x ON x.key = i.key \
                 ORDER BY i.key, x.name, x.value",
                items = self.items,
                index = self.index,
                cond = cond.join(" AND ")
            ),
            params,
        )
    }

    /// The highest sequence the log has given out: the newest row, or the floor when every row
    /// was trimmed. One row: the newest row's sequence (or 0), the floor and the epoch, read together.
    #[must_use]
    pub fn log_head(&self) -> Stmt {
        Stmt::new(
            format!(
                "SELECT COALESCE((SELECT MAX(seq) FROM {}), 0), \
                 (SELECT value FROM {m} WHERE name = 'log_floor'), \
                 (SELECT value FROM {m} WHERE name = 'log_epoch')",
                self.log,
                m = self.meta
            ),
            vec![],
        )
    }

    /// The floor of the log, the highest sequence that was trimmed, and its epoch. One row. A tail reads
    /// it after the rows, in the same query: a floor above the tail's position means rows after that
    /// position may be gone, and an epoch that is not the tail's means the rows are of another log,
    /// whatever the rows read look like.
    #[must_use]
    pub fn log_state(&self) -> Stmt {
        Stmt::new(
            format!(
                "SELECT (SELECT value FROM {m} WHERE name = 'log_floor'), \
                 (SELECT value FROM {m} WHERE name = 'log_epoch')",
                m = self.meta
            ),
            vec![],
        )
    }

    /// The rows after `seq`, in order.
    #[must_use]
    pub fn log_after(&self, seq: i64) -> Stmt {
        Stmt::new(
            format!(
                "SELECT seq, key, version, deleted FROM {} WHERE seq > ? ORDER BY seq LIMIT ?",
                self.log
            ),
            vec![Param::Int(seq), Param::Int(TAIL_BATCH)],
        )
    }

    // ---- writes (one Transact is guards, deletes, then puts, in one transaction) -----------

    /// A condition as a statement that fails, with `SQLITE_CONSTRAINT_NOTNULL`, when the
    /// condition does not hold, and inserts nothing when it does. rqlite stops at the first failed
    /// statement of a transaction and rolls it back, so a failed guard aborts the whole request
    /// and the position of the failure is the index of the condition. An item past its expiry
    /// does not exist for a condition, as for a read.
    #[must_use]
    pub fn guard(&self, key: &str, expect: Expected, now: i64) -> Stmt {
        let live = format!(
            "SELECT 1 FROM {} WHERE key = ? AND (expires_at IS NULL OR expires_at > ?)",
            self.items
        );
        match expect {
            Expected::Absent => Stmt::new(
                format!(
                    "INSERT INTO {}(ok) SELECT NULL WHERE EXISTS ({live})",
                    self.guard
                ),
                vec![Param::Text(key.to_owned()), Param::Int(now)],
            ),
            Expected::Version(v) => Stmt::new(
                // A version beyond i64 matches nothing: versions start at 1 and only grow by 1.
                format!(
                    "INSERT INTO {}(ok) SELECT NULL WHERE NOT EXISTS ({live} AND version = ?)",
                    self.guard
                ),
                vec![
                    Param::Text(key.to_owned()),
                    Param::Int(now),
                    Param::Int(i64::try_from(v).unwrap_or(-1)),
                ],
            ),
        }
    }

    /// The change-log row of a delete: the item as it is now, if it is there at all, expired or not, and it was
    /// written with a log row or the delete asks for one. It runs before the delete, so the row holds the version
    /// the item had. An item that had a log row is never removed without one, whatever the path: an expired item
    /// that is not swept yet and is deleted would otherwise leave nothing for the sweeper to log.
    #[must_use]
    pub fn log_delete(&self, key: &str, now: i64, asked: bool) -> Stmt {
        Stmt::new(
            format!(
                "INSERT INTO {log}(key, version, deleted, logged_at) \
                 SELECT key, version, 1, ? FROM {items} WHERE key = ? AND (logged = 1 OR ?)",
                log = self.log,
                items = self.items
            ),
            vec![
                Param::Int(now),
                Param::Text(key.to_owned()),
                Param::Int(i64::from(asked)),
            ],
        )
    }

    /// Removes the index entries of a key.
    #[must_use]
    pub fn delete_index(&self, key: &str) -> Stmt {
        Stmt::new(
            format!("DELETE FROM {} WHERE key = ?", self.index),
            vec![Param::Text(key.to_owned())],
        )
    }

    /// Removes the idempotency keys of a key (record 0044): with the item's put or delete, as for its index entries.
    #[must_use]
    pub fn delete_keys(&self, key: &str) -> Stmt {
        Stmt::new(
            format!("DELETE FROM {} WHERE key = ?", self.keys),
            vec![Param::Text(key.to_owned())],
        )
    }

    /// Removes an item, live or not.
    #[must_use]
    pub fn delete_item(&self, key: &str) -> Stmt {
        Stmt::new(
            format!("DELETE FROM {} WHERE key = ?", self.items),
            vec![Param::Text(key.to_owned())],
        )
    }

    /// Writes an item and returns its version: 1 at creation, plus 1 at each change. A create over
    /// an item that is past its expiry but not yet swept continues from that item's version, so a
    /// version never goes back while the row is there (an ABA on a version condition); only a
    /// delete, or the sweeper freeing the row, starts the key again at 1. The statement is the
    /// whole conditional update: the condition is a guard in front of it in the same transaction,
    /// and `RETURNING` hands back the version it wrote, so no second read is needed and no race
    /// exists.
    #[must_use]
    pub fn upsert(&self, key: &str, value: &[u8], expires_ms: Option<i64>, logged: bool) -> Stmt {
        let items = &self.items;
        Stmt::new(
            format!(
                "INSERT INTO {items}(key, version, value, expires_at, logged) VALUES (?, 1, unhex(?), ?, ?) \
                 ON CONFLICT(key) DO UPDATE SET \
                 version = {items}.version + 1, \
                 value = excluded.value, expires_at = excluded.expires_at, logged = excluded.logged, counter = 0 \
                 RETURNING version"
            ),
            vec![
                Param::Text(key.to_owned()),
                Param::Text(hex(value)),
                expires_ms.map_or(Param::Null, Param::Int),
                Param::Int(i64::from(logged)),
            ],
        )
    }

    /// The guard of an `Add`: fails, with `SQLITE_CONSTRAINT_NOTNULL`, when the item is live and its counter is above `most`
    /// (the ceiling less the delta), so that the add would pass the ceiling; inserts nothing otherwise. An absent or expired item
    /// starts from 0, and `most` is 0 or more by then ([`crate::Driver`] refuses a negative one before it writes). An add whose
    /// idempotency key the item holds (`idem`, empty for none; the keys of an expired item are removed before the guard) is a
    /// repeat, and is never refused for the counter (record 0044).
    #[must_use]
    pub fn counter_guard(&self, key: &str, most: i64, now: i64, idem: &str) -> Stmt {
        Stmt::new(
            format!(
                "INSERT INTO {}(ok) SELECT NULL WHERE EXISTS (SELECT 1 FROM {} WHERE key = ? \
                 AND (expires_at IS NULL OR expires_at > ?) AND counter > ?) \
                 AND NOT EXISTS (SELECT 1 FROM {} WHERE key = ? AND idem = ?)",
                self.guard, self.items, self.keys
            ),
            vec![
                Param::Text(key.to_owned()),
                Param::Int(now),
                Param::Int(most),
                Param::Text(key.to_owned()),
                Param::Text(idem.to_owned()),
            ],
        )
    }

    /// Removes the idempotency keys of an item that is past its expiry, before an `Add` makes the item again; a live item keeps
    /// them (record 0044).
    #[must_use]
    pub fn delete_expired_keys(&self, key: &str, now: i64) -> Stmt {
        Stmt::new(
            format!(
                "DELETE FROM {keys} WHERE key = ? AND NOT EXISTS \
                 (SELECT 1 FROM {items} WHERE key = ? AND (expires_at IS NULL OR expires_at > ?))",
                keys = self.keys,
                items = self.items
            ),
            vec![
                Param::Text(key.to_owned()),
                Param::Text(key.to_owned()),
                Param::Int(now),
            ],
        )
    }

    /// Records the idempotency key of the add that was just made: the item's counter and version, as the add answered them. It
    /// inserts nothing for an empty key, nor for a key the item already holds (a repeat), so it follows [`Ns::add`] in the same
    /// transaction.
    #[must_use]
    pub fn record_key(&self, key: &str, idem: &str) -> Stmt {
        Stmt::new(
            format!(
                "INSERT INTO {keys}(key, idem, counter, version) SELECT key, ?, counter, version FROM {items} \
                 WHERE key = ? AND ? <> '' AND NOT EXISTS (SELECT 1 FROM {keys} WHERE key = ? AND idem = ?)",
                keys = self.keys,
                items = self.items
            ),
            vec![
                Param::Text(idem.to_owned()),
                Param::Text(key.to_owned()),
                Param::Text(idem.to_owned()),
                Param::Text(key.to_owned()),
                Param::Text(idem.to_owned()),
            ],
        )
    }

    /// Forgets the oldest idempotency keys of an item beyond its newest `keep` (record 0044), by the order the rows were made in
    /// (`rowid`, which only grows while the item holds keys): the add that recorded a key past `keep` leaves `keep`. It follows
    /// [`Ns::record_key`] in the same transaction and deletes nothing while the item holds `keep` keys or fewer.
    #[must_use]
    pub fn evict_keys(&self, key: &str, keep: i64) -> Stmt {
        Stmt::new(
            format!(
                "DELETE FROM {keys} WHERE key = ? AND rowid <= \
                 (SELECT rowid FROM {keys} WHERE key = ? ORDER BY rowid DESC LIMIT 1 OFFSET ?)",
                keys = self.keys
            ),
            vec![
                Param::Text(key.to_owned()),
                Param::Text(key.to_owned()),
                Param::Int(keep),
            ],
        )
    }

    /// The counter and the version that the add with an idempotency key answered the first time (record 0044): the answer to a
    /// repeat.
    #[must_use]
    pub fn get_key(&self, key: &str, idem: &str) -> Stmt {
        Stmt::new(
            format!(
                "SELECT counter, version FROM {} WHERE key = ? AND idem = ?",
                self.keys
            ),
            vec![Param::Text(key.to_owned()), Param::Text(idem.to_owned())],
        )
    }

    /// Removes the index entries of an item that is past its expiry, before an `Add` makes the item again; a live item keeps
    /// them.
    #[must_use]
    pub fn delete_expired_index(&self, key: &str, now: i64) -> Stmt {
        Stmt::new(
            format!(
                "DELETE FROM {index} WHERE key = ? AND NOT EXISTS \
                 (SELECT 1 FROM {items} WHERE key = ? AND (expires_at IS NULL OR expires_at > ?))",
                index = self.index,
                items = self.items
            ),
            vec![
                Param::Text(key.to_owned()),
                Param::Text(key.to_owned()),
                Param::Int(now),
            ],
        )
    }

    /// The write of an `Add`, behind [`Ns::counter_guard`] in the same transaction: on a live item it adds `delta` to the
    /// counter and raises the version, and keeps the value, the expiry and whether it is logged; an absent item is made with an
    /// empty value, the counter `delta` and the expiry `expires_ms`; over an expired item not yet swept the same, with the
    /// version continuing. `RETURNING` hands back the counter and the version it wrote. Every assignment reads the row as it was
    /// before the statement, so `live` is the old row's. An add whose idempotency key the item holds (`idem`, empty for none) is a
    /// repeat and changes nothing: the update does not apply, and `RETURNING` hands back no row (record 0044).
    #[must_use]
    pub fn add(
        &self,
        key: &str,
        delta: i64,
        expires_ms: Option<i64>,
        now: i64,
        idem: &str,
    ) -> Stmt {
        let items = &self.items;
        let live = format!("({items}.expires_at IS NULL OR {items}.expires_at > ?)");
        let expires = || expires_ms.map_or(Param::Null, Param::Int);
        let (key, delta, now) = (
            Param::Text(key.to_owned()),
            Param::Int(delta),
            Param::Int(now),
        );
        let (skey, sidem) = (key.clone(), Param::Text(idem.to_owned()));
        Stmt::new(
            format!(
                "INSERT INTO {items}(key, version, value, expires_at, logged, counter) VALUES (?, 1, x'', ?, 0, ?) \
                 ON CONFLICT(key) DO UPDATE SET \
                 version = {items}.version + 1, \
                 counter = CASE WHEN {live} THEN {items}.counter + ? ELSE ? END, \
                 value = CASE WHEN {live} THEN {items}.value ELSE x'' END, \
                 expires_at = CASE WHEN {live} THEN {items}.expires_at ELSE ? END, \
                 logged = CASE WHEN {live} THEN {items}.logged ELSE 0 END \
                 WHERE NOT EXISTS (SELECT 1 FROM {keys} WHERE key = ? AND idem = ?) \
                 RETURNING counter, version",
                keys = self.keys
            ),
            // In the order of the placeholders.
            vec![
                key,
                expires(),
                delta.clone(),
                now.clone(),
                delta.clone(),
                delta,
                now.clone(),
                now.clone(),
                expires(),
                now,
                skey,
                sidem,
            ],
        )
    }

    /// One index entry of an item.
    #[must_use]
    pub fn insert_index(&self, key: &str, name: &str, value: &[u8]) -> Stmt {
        Stmt::new(
            format!(
                "INSERT OR IGNORE INTO {}(name, value, key) VALUES (?, unhex(?), ?)",
                self.index
            ),
            vec![
                Param::Text(name.to_owned()),
                Param::Text(hex(value)),
                Param::Text(key.to_owned()),
            ],
        )
    }

    /// The change-log row of a put: the item as it was just written.
    #[must_use]
    pub fn log_put(&self, key: &str, now: i64) -> Stmt {
        Stmt::new(
            format!(
                "INSERT INTO {log}(key, version, deleted, logged_at) \
                 SELECT key, version, 0, ? FROM {items} WHERE key = ?",
                log = self.log,
                items = self.items
            ),
            vec![Param::Int(now), Param::Text(key.to_owned())],
        )
    }

    // ---- the sweeper ------------------------------------------------------------------------

    /// The four statements that free one batch of expired items, their index entries and their idempotency keys, and log
    /// the removal of each one that was written with a log row (expiry is delivered to a watcher as
    /// a delete, store/docs/store-port.md "The change log"). The last one's `rows_affected` is the batch
    /// size. All four pick the same keys: they run in one transaction.
    #[must_use]
    pub fn sweep_expired(&self, now: i64, batch: i64) -> [Stmt; 4] {
        let pick = format!(
            "SELECT key FROM {} WHERE expires_at IS NOT NULL AND expires_at <= ? \
             ORDER BY expires_at, key LIMIT ?",
            self.items
        );
        let params = vec![Param::Int(now), Param::Int(batch)];
        [
            Stmt::new(
                format!(
                    "INSERT INTO {log}(key, version, deleted, logged_at) \
                     SELECT key, version, 1, ? FROM {items} WHERE logged = 1 AND key IN ({pick}) ORDER BY key",
                    log = self.log,
                    items = self.items
                ),
                [vec![Param::Int(now)], params.clone()].concat(),
            ),
            Stmt::new(
                format!("DELETE FROM {} WHERE key IN ({pick})", self.index),
                params.clone(),
            ),
            Stmt::new(
                format!("DELETE FROM {} WHERE key IN ({pick})", self.keys),
                params.clone(),
            ),
            Stmt::new(
                format!("DELETE FROM {} WHERE key IN ({pick})", self.items),
                params,
            ),
        ]
    }

    /// The two statements that trim the change log: raise the floor to the newest sequence logged
    /// before `cutoff`, then delete every row up to the floor. Trimming up to a sequence, not by
    /// time row by row, keeps the log contiguous when two nodes' clocks differ.
    #[must_use]
    pub fn trim_log(&self, cutoff: i64) -> [Stmt; 2] {
        [
            Stmt::new(
                format!(
                    "UPDATE {meta} SET value = MAX(value, COALESCE((SELECT MAX(seq) FROM {log} WHERE logged_at < ?), 0)) \
                     WHERE name = 'log_floor'",
                    meta = self.meta,
                    log = self.log
                ),
                vec![Param::Int(cutoff)],
            ),
            Stmt::new(
                format!(
                    "DELETE FROM {log} WHERE seq <= (SELECT value FROM {meta} WHERE name = 'log_floor')",
                    meta = self.meta,
                    log = self.log
                ),
                vec![],
            ),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ns() -> Ns {
        Ns::new("durable").unwrap()
    }

    #[test]
    fn only_the_two_ports_have_a_namespace() {
        assert!(Ns::new("temp").is_ok());
        for bad in ["", "durable_items", "x; DROP TABLE y", "Durable"] {
            assert!(Ns::new(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_prefix_is_a_range_never_like() {
        let s = ns().query("a/b/", None, None, 11, 5);
        assert!(!s.sql.contains("LIKE"));
        assert!(s.sql.contains("key >= ?") && s.sql.contains("key < ?"));
        assert_eq!(
            s.params,
            vec![
                Param::Int(5),
                Param::Text("a/b/".into()),
                Param::Text("a/b0".into()),
                Param::Int(11)
            ]
        );
        let after = ns().query("a/b/", Some("a/b/m"), None, 1, 5);
        assert!(after.sql.contains("key > ?") && !after.sql.contains("key >= ?"));
        // The number of placeholders is the number of parameters, for every shape.
        for s in [
            s,
            after,
            ns().query("", None, Some(("n", b"v")), 3, 1),
            ns().guard("k", Expected::Version(2), 1),
            ns().upsert("k", b"v", Some(9), true),
            ns().sweep_expired(1, 500)[0].clone(),
            ns().counter_guard("k", 4, 1, "i"),
            ns().delete_expired_index("k", 1),
            ns().delete_expired_keys("k", 1),
            ns().record_key("k", "i"),
            ns().evict_keys("k", 3),
            ns().get_key("k", "i"),
            ns().add("k", 2, Some(9), 1, "i"),
            ns().add("k", 2, None, 1, ""),
        ] {
            assert_eq!(s.sql.matches('?').count(), s.params.len(), "{}", s.sql);
        }
    }

    #[test]
    fn user_bytes_are_never_in_the_sql_text() {
        let s = ns().upsert("k'; DROP TABLE x; --", b"v", None, false);
        assert!(!s.sql.contains("DROP"));
        let g = ns().guard("k'; DROP TABLE x; --", Expected::Absent, 1);
        assert!(!g.sql.contains("DROP"));
    }

    /// No statement of the driver, the schema included, reads a clock or a random source, and no column has a default
    /// that does: a replica would compute its own value. Every time a statement uses is a parameter that the consumer or the
    /// driver's request handler passed in, and the expiry of an item is stored exactly as the consumer gave it.
    #[test]
    fn no_statement_reads_a_clock_and_no_column_defaults_to_one() {
        let n = ns();
        let mut all: Vec<Stmt> = n.ddl(7);
        all.push(n.schema_version());
        all.push(n.get("k", 1));
        all.push(n.query("a/", Some("a/b"), Some(("i", b"v")), 3, 1));
        all.push(n.log_head());
        all.push(n.log_state());
        all.push(n.log_after(4));
        for e in [Expected::Absent, Expected::Version(2)] {
            all.push(n.guard("k", e, 1));
        }
        for asked in [true, false] {
            all.push(n.log_delete("k", 1, asked));
        }
        all.push(n.delete_index("k"));
        all.push(n.delete_item("k"));
        for expiry in [None, Some(9)] {
            all.push(n.upsert("k", b"v", expiry, true));
        }
        all.push(n.insert_index("k", "i", b"v"));
        all.push(n.add_counter_column());
        all.push(n.counter_column());
        all.push(n.counter_guard("k", 3, 1, "i"));
        all.push(n.delete_expired_index("k", 1));
        all.push(n.delete_expired_keys("k", 1));
        all.push(n.delete_keys("k"));
        all.push(n.record_key("k", "i"));
        all.push(n.evict_keys("k", 3));
        all.push(n.get_key("k", "i"));
        for expiry in [None, Some(9)] {
            all.push(n.add("k", 2, expiry, 1, "i"));
        }
        all.push(n.log_put("k", 1));
        all.extend(n.sweep_expired(1, 5));
        all.extend(n.trim_log(1));
        assert!(all.len() > 20, "the sweep saw {} statements", all.len());

        // A new builder cannot escape the scan: every public function of this file is named below, or the test fails.
        let covered = [
            "new",
            "ddl",
            "schema_version",
            "get",
            "query",
            "log_head",
            "log_state",
            "log_after",
            "guard",
            "log_delete",
            "delete_index",
            "delete_item",
            "upsert",
            "add_counter_column",
            "counter_column",
            "counter_guard",
            "delete_expired_index",
            "delete_expired_keys",
            "delete_keys",
            "record_key",
            "evict_keys",
            "get_key",
            "add",
            "insert_index",
            "log_put",
            "sweep_expired",
            "trim_log",
        ];
        let src = include_str!("sql.rs");
        let production = &src[..src.find("#[cfg(test)]").unwrap()];
        let declared: Vec<&str> = production
            .lines()
            .filter_map(|l| l.trim().strip_prefix("pub fn "))
            .map(|rest| rest.split(['(', '<']).next().unwrap())
            .collect();
        assert_eq!(declared.len(), covered.len(), "{declared:?}");
        for name in &declared {
            assert!(
                covered.contains(name),
                "`Ns::{name}` is not in the clock scan: add it to the statements above and to `covered`"
            );
        }

        let banned = [
            "now",
            "current_timestamp",
            "current_date",
            "current_time",
            "datetime",
            "strftime",
            "julianday",
            "unixepoch",
            "random",
            "date(",
            "time(",
        ];
        for s in &all {
            let sql = s.sql.to_ascii_lowercase();
            for word in banned {
                assert!(!sql.contains(word), "`{word}` in: {}", s.sql);
            }
        }

        // The expiry travels as a parameter, in milliseconds, exactly as given.
        let put = n.upsert("k", b"v", Some(1_234_567), false);
        assert!(put.params.contains(&Param::Int(1_234_567)));
        assert!(put.sql.contains("excluded.expires_at"));
    }
}
