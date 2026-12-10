package postgres

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/fnv"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// SchemaVersion is the version of the tables this build speaks, kept in the meta row. Another version is refused at start: the driver
// migrates no data, and how a host recreates the data of a store is the host's.
const SchemaVersion = 1

// DefaultSchema is the PostgreSQL schema of a store when the host names none.
const DefaultSchema = "atoom_store"

var schemaName = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

// CheckSchemaName holds a schema name to what the driver accepts: lower-case letters, digits and '_', not starting with a digit, at
// most 63 bytes (PostgreSQL's limit of a name). The name is quoted in every statement all the same.
func CheckSchemaName(name string) error {
	if !schemaName.MatchString(name) {
		return fmt.Errorf("postgres: the schema name %q must be 1 to 63 of a-z, 0-9 and _, not starting with a digit", name)
	}
	if strings.HasPrefix(name, "pg_") {
		return fmt.Errorf("postgres: the schema name %q starts with pg_, which PostgreSQL reserves", name)
	}
	return nil
}

// tables are the qualified, quoted names of the tables of one store.
type tables struct {
	schema  string // the name, unquoted
	items   string
	entries string
	keys    string
	log     string
	meta    string
}

func tablesOf(schema string) tables {
	q := pgx.Identifier{schema}.Sanitize() // the quoted name: a quote inside it is doubled, so no name breaks out
	return tables{schema: schema, items: q + ".items", entries: q + ".entries", keys: q + ".keys", log: q + ".log", meta: q + ".meta"}
}

// SchemaSQL is the SQL that makes the tables of a store in the schema name, as EnsureSchema runs it. The one parameter, $1, is the epoch
// of a log that the statement makes: a random number above 0 (EnsureSchema draws it). A host whose role may not create tables runs it
// once with another role (`store-postgres schema` prints it with an epoch filled in), and gives the driver's role SELECT, INSERT, UPDATE
// and DELETE on the five tables (the table `keys` is newer than the others: a role that gave the rights before it gives them on it too).
func SchemaSQL(name string) ([]string, error) {
	if err := CheckSchemaName(name); err != nil {
		return nil, err
	}
	t := tablesOf(name)
	return []string{
		"CREATE SCHEMA IF NOT EXISTS " + pgx.Identifier{name}.Sanitize(),
		// The one row of the store: the version of the tables, the epoch of the log, the newest sequence the log has given out (its head)
		// and the highest sequence trimmed (its floor). A transaction that writes a log row raises the head, and so holds this row until it
		// commits: the log's rows commit in the order of their sequences.
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
	id smallint PRIMARY KEY CHECK (id = 1),
	schema_version integer NOT NULL,
	log_epoch bigint NOT NULL CHECK (log_epoch > 0),
	log_head bigint NOT NULL,
	log_floor bigint NOT NULL
)`, t.meta),
		// A key is printable ASCII; the collation "C" orders it byte by byte, which is the order of the contract. The expiry is
		// milliseconds since the epoch, as the consumer gave it; logged says that the item was written with a log row, so that its removal
		// leaves one whatever removes it; counter is the one Add keeps beside the value (0 after a put).
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
	key text COLLATE "C" PRIMARY KEY,
	version bigint NOT NULL,
	value bytea NOT NULL,
	expires_at bigint,
	logged boolean NOT NULL,
	counter bigint NOT NULL DEFAULT 0
)`, t.items),
		fmt.Sprintf(`CREATE INDEX IF NOT EXISTS items_expiry ON %s (expires_at) WHERE expires_at IS NOT NULL`, t.items),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
	name text COLLATE "C" NOT NULL,
	value bytea NOT NULL,
	key text COLLATE "C" NOT NULL REFERENCES %s (key) ON DELETE CASCADE,
	PRIMARY KEY (name, value, key)
)`, t.entries, t.items),
		fmt.Sprintf(`CREATE INDEX IF NOT EXISTS entries_key ON %s (key)`, t.entries),
		// The idempotency keys of an item (record 0044): the counter and the version that the add which made the key answered. A row goes
		// with its item (a delete, the sweeper), and the driver removes a row when the item is put, or made again after its expiry. A store
		// made before the keys gains this table when the driver starts (EnsureSchema), with no row.
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
	key text COLLATE "C" NOT NULL REFERENCES %s (key) ON DELETE CASCADE,
	idem text COLLATE "C" NOT NULL,
	counter bigint NOT NULL,
	version bigint NOT NULL,
	n bigint GENERATED ALWAYS AS IDENTITY,
	PRIMARY KEY (key, idem)
)`, t.keys, t.items),
		// n orders the keys of an item by age: the add that records a key beyond the newest N removes the oldest of the item.
		fmt.Sprintf(`CREATE INDEX IF NOT EXISTS keys_by_age ON %s (key, n)`, t.keys),
		// logged_at is the driver's clock, used only to trim old rows.
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
	seq bigint PRIMARY KEY,
	key text COLLATE "C" NOT NULL,
	version bigint NOT NULL,
	deleted boolean NOT NULL,
	logged_at bigint NOT NULL
)`, t.log),
		// The log begins with its head at 1, so that a head is never 0 (0 asks for "from now"); its first row is sequence 2. A meta row
		// that is there keeps its epoch: only a store made again gets a new one.
		fmt.Sprintf(`INSERT INTO %s (id, schema_version, log_epoch, log_head, log_floor) VALUES (1, %d, $1, 1, 0) ON CONFLICT (id) DO NOTHING`,
			t.meta, SchemaVersion),
	}, nil
}

// newEpoch draws the epoch of a new log: a random number from 1 to 2^63-1 (the rule of the kit, store/conformance/src/rules.rs).
func newEpoch() (int64, error) {
	var b [8]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			return 0, err
		}
		if e := int64(binary.BigEndian.Uint64(b[:]) >> 1); e != 0 {
			return e, nil
		}
	}
}

// lockID is the advisory lock of a name in a store: the 64-bit FNV-1a of the schema, a NUL and the name. A key holds no NUL, so the
// sweeper's and the schema's names, which begin with one, never meet a key's. Two names with one hash share a lock, which only makes
// them wait for each other.
func lockID(schema, name string) int64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(schema))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(name))
	return int64(h.Sum64()) //nolint:gosec // a lock id is any 64 bits
}

// ErrSchemaVersion is a store whose tables are of another version than this build speaks.
var ErrSchemaVersion = errors.New("postgres: the tables of the store are of another schema version than this driver speaks; the driver migrates no data, so the host recreates the data of this store")

// ErrFsync is a server that runs with fsync off, where an acknowledged write does not survive a crash.
var ErrFsync = errors.New("postgres: the server runs with fsync off, so an acknowledged write does not survive a crash: the driver declares strict durability and refuses it")

// ErrStandby is a server in recovery, a standby: the driver writes and reads on the primary only.
var ErrStandby = errors.New("postgres: the server is a standby (in recovery): the driver writes and reads on the primary only")

// ErrNoSchema is a store whose tables are not there.
var ErrNoSchema = errors.New("postgres: the tables of the store are not there: run serve once (it makes them), or the SQL of `store-postgres schema`")

// EnsureSchema makes the tables of the store in schema if they are absent, in one transaction under an advisory lock (so that several
// drivers may start at once), and then checks them (CheckSchema). It is idempotent: tables that are there and right are left as they
// are, and nothing is created then, so a role that may not create tables starts on tables that another role made.
func EnsureSchema(ctx context.Context, pool *pgxpool.Pool, schema string) error {
	stmts, err := SchemaSQL(schema)
	if err != nil {
		return err
	}
	if err := CheckSchema(ctx, pool, schema); err == nil || !errors.Is(err, ErrNoSchema) {
		return err
	}
	epoch, err := newEpoch()
	if err != nil {
		return fmt.Errorf("postgres: no random epoch for the log: %w", err)
	}
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, lockID(schema, "\x00schema")); err != nil {
			return err
		}
		for i, s := range stmts {
			var args []any
			if i == len(stmts)-1 {
				args = []any{epoch}
			}
			if _, err := tx.Exec(ctx, s, args...); err != nil {
				return fmt.Errorf("schema statement %d: %w", i, err)
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("postgres: make the tables: %w", err)
	}
	return CheckSchema(ctx, pool, schema)
}

// CheckSchema checks that the server can hold the store to strict durability (fsync on) and is not a standby, and that the tables are
// there and of the version this build speaks.
func CheckSchema(ctx context.Context, pool *pgxpool.Pool, schema string) error {
	if err := CheckSchemaName(schema); err != nil {
		return err
	}
	var fsync string
	var recovery bool
	if err := pool.QueryRow(ctx, `SELECT current_setting('fsync'), pg_is_in_recovery()`).Scan(&fsync, &recovery); err != nil {
		return fmt.Errorf("postgres: read the server's settings: %w", err)
	}
	if fsync != "on" {
		return ErrFsync
	}
	if recovery {
		return ErrStandby
	}
	var reg *string
	if err := pool.QueryRow(ctx, `SELECT to_regclass($1)::text`, tablesOf(schema).meta).Scan(&reg); err != nil {
		return fmt.Errorf("postgres: look for the tables: %w", err)
	}
	if reg == nil {
		return ErrNoSchema
	}
	// The table of the idempotency keys is newer than the others (record 0044): a store without it has its other tables right, and
	// gets it when the driver starts.
	var keys *string
	if err := pool.QueryRow(ctx, `SELECT to_regclass($1)::text`, tablesOf(schema).keys).Scan(&keys); err != nil {
		return fmt.Errorf("postgres: look for the tables: %w", err)
	}
	if keys == nil {
		return ErrNoSchema
	}
	var version int
	if err := pool.QueryRow(ctx, fmt.Sprintf(`SELECT schema_version FROM %s WHERE id = 1`, tablesOf(schema).meta)).Scan(&version); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoSchema
		}
		return fmt.Errorf("postgres: read the version of the tables: %w", err)
	}
	if version != SchemaVersion {
		return fmt.Errorf("%w (the tables are version %d, this driver speaks %d)", ErrSchemaVersion, version, SchemaVersion)
	}
	return nil
}

// EnsureSchemaWithin is EnsureSchema, tried again every second until it succeeds or within has passed: a driver that starts with its
// database may begin before the database accepts connections. A refusal that waiting does not change (ErrSchemaVersion, ErrFsync,
// ErrStandby, a bad schema name) ends it at once. retry, when not nil, is told of each failure that is tried again.
func EnsureSchemaWithin(ctx context.Context, pool *pgxpool.Pool, schema string, within time.Duration, retry func(error)) error {
	if err := CheckSchemaName(schema); err != nil {
		return err
	}
	deadline := time.Now().Add(within)
	for {
		err := EnsureSchema(ctx, pool, schema)
		if err == nil || errors.Is(err, ErrSchemaVersion) || errors.Is(err, ErrFsync) || errors.Is(err, ErrStandby) ||
			ctx.Err() != nil || time.Now().After(deadline) {
			return err
		}
		if retry != nil {
			retry(err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// SchemaScript is the SQL of SchemaSQL as one script, with the epoch of the log filled in (0 draws a random one), for a host that makes
// the tables with another role than the driver's.
func SchemaScript(name string, epoch int64) (string, error) {
	stmts, err := SchemaSQL(name)
	if err != nil {
		return "", err
	}
	if epoch < 0 {
		return "", errors.New("postgres: the epoch must be above 0")
	}
	if epoch == 0 {
		if epoch, err = newEpoch(); err != nil {
			return "", err
		}
	}
	var b strings.Builder
	b.WriteString("BEGIN;\n")
	for i, s := range stmts {
		if i == len(stmts)-1 {
			s = strings.Replace(s, "$1", strconv.FormatInt(epoch, 10), 1)
		}
		b.WriteString(s)
		b.WriteString(";\n")
	}
	b.WriteString("COMMIT;\n")
	return b.String(), nil
}
