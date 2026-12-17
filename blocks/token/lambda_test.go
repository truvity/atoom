package token_test

import (
	"context"
	"testing"
	"time"

	"connectrpc.com/connect"

	tokenv1alpha1 "github.com/truvity/atoom/blocks/token/gen/atoom/token/v1alpha1"
	"github.com/truvity/atoom/socket/lambdahost"
)

// The minter's step as a scheduled job on Lambda (record 0054): one Reconcile of the minter. A scheduler delivers at least once, so the
// same job comes twice in one period, and the second makes no new generation.
func TestAMintJobDeliveredTwiceMakesOneGeneration(t *testing.T) {
	e := newWrapped(t, nil)
	h, err := lambdahost.New(lambdahost.Options{Jobs: map[string]lambdahost.Job{
		"token.mint": func(ctx context.Context) error {
			_, err := e.minter.Reconcile(ctx, connect.NewRequest(&tokenv1alpha1.ReconcileRequest{}))
			return err
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	mint := func() {
		t.Helper()
		if _, err := h.Invoke(context.Background(), []byte(`{"type":"atoom.job","job":"token.mint"}`)); err != nil {
			t.Fatal(err)
		}
	}
	base := e.generation()
	// The minter made the generation of today at its start; a delivery at noon and its duplicate make nothing.
	mint()
	mint()
	if got := e.states(base); got != "g0:active" || e.mintRoot.Generates.Load() != 1 {
		t.Fatalf("at noon the ring is %q after %d pairs", got, e.mintRoot.Generates.Load())
	}
	// 23:40, the minter's time for tomorrow: the first delivery makes the next generation, the duplicate finds it made.
	e.clock.add(11*time.Hour + 40*time.Minute)
	mint()
	mint()
	if got := e.states(base); got != "g0:active g1:pre_published" || e.mintRoot.Generates.Load() != 2 {
		t.Fatalf("at 23:40 the ring is %q after %d pairs", got, e.mintRoot.Generates.Load())
	}
	// A late delivery after midnight (a retry of the scheduler) still makes no second pair for that generation.
	e.clock.add(30 * time.Minute)
	mint()
	if e.mintRoot.Generates.Load() != 2 || len(e.ring().GetKeys()) != 2 {
		t.Fatalf("after a late delivery: %d pairs, %d keys", e.mintRoot.Generates.Load(), len(e.ring().GetKeys()))
	}
}
