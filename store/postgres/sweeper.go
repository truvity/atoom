package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// sweepBatch is the most items one transaction of the sweeper frees; maxSweepBatches bounds one run, so a very large backlog does not
// hold it for ever.
const (
	sweepBatch      = 500
	maxSweepBatches = 200
)

// SweepOptions say how often the sweeper runs and how long the change log keeps a row.
type SweepOptions struct {
	// Interval is the time between two runs; 0 is DefaultSweepInterval.
	Interval time.Duration
	// Retention is how long the log keeps a row; 0 is DefaultRetention, more than MaxRetention is refused.
	Retention time.Duration
}

func (o *SweepOptions) check() error {
	if o.Interval == 0 {
		o.Interval = DefaultSweepInterval
	}
	if o.Retention == 0 {
		o.Retention = DefaultRetention
	}
	switch {
	case o.Interval < 0:
		return errors.New("postgres: the sweep interval must be above 0")
	case o.Retention < 0 || o.Retention > MaxRetention:
		return fmt.Errorf("postgres: the change-log retention must be above 0 and at most %s", MaxRetention)
	}
	return nil
}

// SweepOnce frees expired items and trims the change log once, and says how many items it freed. Several drivers on one store may run
// it at once: a batch runs only in the driver that holds the sweeper's advisory lock, and the others free nothing in that turn. It only
// frees space: a read checks the expiry itself. An item written with a log row leaves its delete row when it is freed, so a watcher sees
// the expiry as a delete. An item with no expiry is never swept.
func (s *Service) SweepOnce(ctx context.Context, retention time.Duration) (int, error) {
	freed := 0
	for range maxSweepBatches {
		n, err := s.sweepBatch(ctx)
		if err != nil {
			return freed, err
		}
		freed += n
		if n < sweepBatch {
			break
		}
	}
	cutoff := s.nowMs() - retention.Milliseconds()
	// The floor rises to the newest sequence logged before the cutoff, then every row up to the floor goes. Trimming up to a sequence,
	// not row by row by time, keeps the log contiguous when the clocks of two drivers differ.
	_, err := s.pool.Exec(ctx, fmt.Sprintf(`WITH f AS (
	UPDATE %[1]s SET log_floor = GREATEST(log_floor, COALESCE((SELECT max(seq) FROM %[2]s WHERE logged_at < $1), 0)) WHERE id = 1 RETURNING log_floor)
DELETE FROM %[2]s WHERE seq <= (SELECT log_floor FROM f)`, s.t.meta, s.t.log), cutoff)
	if err != nil {
		return freed, fmt.Errorf("trim the change log: %w", err)
	}
	return freed, nil
}

// sweepBatch frees one batch of expired items, under the sweeper's lock and the locks of their keys (taken in the order of a Transact,
// so that the two never wait for each other in a circle), with a delete row for each that was written with a log row.
func (s *Service) sweepBatch(ctx context.Context) (int, error) {
	freed := 0
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var mine bool
		if err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock($1)`, lockID(s.t.schema, "\x00sweep")).Scan(&mine); err != nil {
			return err
		}
		if !mine {
			return nil
		}
		now := s.nowMs()
		rows, err := tx.Query(ctx, fmt.Sprintf(`SELECT key FROM %s WHERE expires_at IS NOT NULL AND expires_at <= $1 ORDER BY expires_at, key LIMIT %d`,
			s.t.items, sweepBatch), now)
		if err != nil {
			return err
		}
		keys, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil || len(keys) == 0 {
			return err
		}
		raw := make([][]byte, 0, len(keys))
		for _, k := range keys {
			raw = append(raw, []byte(k))
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(id) FROM unnest($1::bigint[]) AS id`, s.lockIDs(raw)); err != nil {
			return err
		}
		// Under the locks, the expiry is checked again: a put may have renewed an item between the pick and the locks.
		return tx.QueryRow(ctx, fmt.Sprintf(`WITH d AS (
	DELETE FROM %[1]s WHERE key = ANY($1) AND expires_at IS NOT NULL AND expires_at <= $2 RETURNING key, version, logged),
l AS (SELECT key, version, row_number() OVER (ORDER BY key) AS n, count(*) OVER () AS c FROM d WHERE logged),
h AS (UPDATE %[2]s SET log_head = log_head + (SELECT count(*) FROM l) WHERE id = 1 AND EXISTS (SELECT 1 FROM l) RETURNING log_head),
i AS (INSERT INTO %[3]s (seq, key, version, deleted, logged_at) SELECT h.log_head - l.c + l.n, l.key, l.version, true, $2 FROM l, h)
SELECT count(*) FROM d`, s.t.items, s.t.meta, s.t.log), keys, now).Scan(&freed)
	})
	return freed, err
}

// RunSweeper runs SweepOnce every interval until ctx ends. A failed run is logged and tried again at the next tick.
func (s *Service) RunSweeper(ctx context.Context, o SweepOptions) {
	if err := o.check(); err != nil {
		s.log().Error("the sweeper does not run", "error", err.Error())
		return
	}
	tick := time.NewTicker(o.Interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		n, err := s.SweepOnce(ctx, o.Retention)
		switch {
		case err != nil && ctx.Err() == nil:
			s.log().Warn("sweep failed", "error", err.Error())
		case n > 0:
			s.log().Info("swept expired items", "freed", n)
		}
	}
}
