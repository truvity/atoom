package token_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

	sealv1alpha1 "github.com/truvity/atoom/blocks/seal/gen/atoom/seal/v1alpha1"
	"github.com/truvity/atoom/blocks/seal/gen/atoom/seal/v1alpha1/sealv1alpha1connect"
	"github.com/truvity/atoom/blocks/token"
	tokenv1alpha1 "github.com/truvity/atoom/blocks/token/gen/atoom/token/v1alpha1"
	"github.com/truvity/atoom/blocks/token/gen/atoom/token/v1alpha1/tokenv1alpha1connect"

	"github.com/truvity/atoom/blocks/seal"
)

// restartable is the client of a seal block that runs as its own process: restart puts a new block behind it, and the token server that
// holds the client is not told.
type restartable struct {
	sealv1alpha1connect.SealServiceClient // not used: every method the token block calls is below

	mu   sync.Mutex
	host sealv1alpha1connect.SealServiceClient

	// noStartID makes the block one from before start_id.
	noStartID bool
	// lose says what happens to a RevokeWrapped: "request", it does not arrive; "answer", the block takes it and the answer is lost.
	lose string
	// noCapabilities makes Capabilities fail.
	noCapabilities bool
	// hang makes Capabilities answer only when the caller gives up.
	hang  bool
	asked int // the Capabilities calls
	// hangRevoke makes RevokeWrapped answer only when the caller gives up.
	hangRevoke bool
	sent       int // the RevokeWrapped calls
}

var errLost = connect.NewError(connect.CodeUnavailable, errors.New("lost"))

func (r *restartable) now() sealv1alpha1connect.SealServiceClient {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.host
}

func (r *restartable) Capabilities(ctx context.Context, req *connect.Request[sealv1alpha1.CapabilitiesRequest]) (*connect.Response[sealv1alpha1.CapabilitiesResponse], error) {
	r.mu.Lock()
	r.asked++
	r.mu.Unlock()
	if r.hang {
		select {
		case <-ctx.Done():
			return nil, errLost
		case <-time.After(30 * time.Second):
			return nil, errors.New("the caller never gave up")
		}
	}
	if r.noCapabilities {
		return nil, errLost
	}
	res, err := r.now().Capabilities(ctx, req)
	if err == nil && r.noStartID {
		res.Msg.StartId = ""
	}
	return res, err
}

func (r *restartable) SignWrapped(ctx context.Context, req *connect.Request[sealv1alpha1.SignWrappedRequest]) (*connect.Response[sealv1alpha1.SignWrappedResponse], error) {
	res, err := r.now().SignWrapped(ctx, req)
	if err == nil && r.noStartID {
		res.Msg.StartId = ""
	}
	return res, err
}

func (r *restartable) RevokeWrapped(ctx context.Context, req *connect.Request[sealv1alpha1.RevokeWrappedRequest]) (*connect.Response[sealv1alpha1.RevokeWrappedResponse], error) {
	r.mu.Lock()
	r.sent++
	r.mu.Unlock()
	if r.hangRevoke {
		select {
		case <-ctx.Done():
			return nil, errLost
		case <-time.After(30 * time.Second):
			return nil, errors.New("the caller never gave up")
		}
	}
	if r.lose == "request" {
		return nil, errLost
	}
	res, err := r.now().RevokeWrapped(ctx, req)
	if r.lose == "answer" {
		return nil, errLost
	}
	if err == nil && r.noStartID {
		res.Msg.StartId = ""
	}
	return res, err
}

type restartEnv struct {
	*wrappedEnv
	rules *signRules
	seal  *restartable
	srv   tokenv1alpha1connect.TokenServiceClient
	pair  *tokenv1alpha1.RingKey // the first pair, with its blob
}

// newRestartEnv starts a server over a restartable seal block and revokes the first pair, which the seal block takes.
func newRestartEnv(t *testing.T, mutate func(*restartable)) *restartEnv {
	t.Helper()
	rules := &signRules{}
	e := &restartEnv{wrappedEnv: newWrappedRules(t, nil, rules), rules: rules, seal: &restartable{}}
	if mutate != nil {
		mutate(e.seal)
	}
	e.restart()
	e.pair = e.ring().GetKeys()[0]
	var err error
	if e.srv, err = e.block(token.RoleServer, e.serveRoot, func(o *token.Options) { o.Seal = e.seal }); err != nil {
		t.Fatal(err)
	}
	if _, err := e.sign(e.srv); err != nil {
		t.Fatal(err)
	}
	if err := e.revoke(e.srv, e.pair.GetKid()); err != nil {
		t.Fatal(err)
	}
	e.refused()
	return e
}

func (e *restartEnv) restart() {
	e.t.Helper()
	h, err := e.sealHost(e.serveRoot, []token.Purpose{e.purpose})
	if err != nil {
		e.t.Fatal(err)
	}
	e.seal.mu.Lock()
	e.seal.host = h
	e.seal.mu.Unlock()
}

// later moves the clock past the wait between two questions for the start_id, and reads the ring.
func (e *restartEnv) later() {
	e.t.Helper()
	e.clock.add(token.SealStartEvery)
	e.reconcile(e.srv)
}

// refused and signs are what a holder of the blob that calls the seal block itself gets.
func (e *restartEnv) refused() {
	e.t.Helper()
	wantRefusal(e.t, signAround(e.seal, e.pair), connect.CodeFailedPrecondition, seal.ReasonRevoked)
}

func (e *restartEnv) signs() {
	e.t.Helper()
	if err := signAround(e.seal, e.pair); err != nil {
		e.t.Fatalf("a restarted seal block that was not told: %v", err)
	}
}

func (e *restartEnv) told(want int) {
	e.t.Helper()
	if n := len(e.rules.revokes()); n != want {
		e.t.Fatalf("%d RevokeWrapped calls taken by the rules, want %d", n, want)
	}
}

// A seal block that was started again is told the revoked pair again, with no new Revoke, once for each of its starts.
func TestARestartedSealBlockIsToldAgain(t *testing.T) {
	e := newRestartEnv(t, nil)
	for range 3 {
		e.later()
	}
	e.told(1) // a repeated read tells nothing new
	for start := 2; start <= 3; start++ {
		e.restart()
		e.signs() // the restart lost the set
		e.later()
		e.refused()
		e.later()
		e.told(start)
	}
}

// The block asks for the start_id once in SealStartEvery, however often the ring is read, and not at all while it holds no told pair.
func TestTheStartOfTheSealBlockIsAskedNoMoreThanOnceASecond(t *testing.T) {
	e := newRestartEnv(t, nil)
	e.later()
	n := e.seal.asked
	for range 5 {
		e.reconcile(e.srv)
	}
	if e.seal.asked != n {
		t.Fatalf("%d more Capabilities calls inside one wait", e.seal.asked-n)
	}
	e.later()
	if e.seal.asked != n+1 {
		t.Fatalf("%d more Capabilities calls after one wait, want 1", e.seal.asked-n)
	}

	quiet := newWrapped(t, nil)
	r := &restartable{}
	var err error
	if r.host, err = quiet.sealHost(quiet.serveRoot, []token.Purpose{quiet.purpose}); err != nil {
		t.Fatal(err)
	}
	srv, err := quiet.block(token.RoleServer, quiet.serveRoot, func(o *token.Options) { o.Seal = r })
	if err != nil {
		t.Fatal(err)
	}
	n = r.asked
	for range 3 {
		quiet.clock.add(token.SealStartEvery)
		quiet.reconcile(srv)
	}
	if r.asked != n {
		t.Fatalf("%d Capabilities calls with no revoked pair", r.asked-n)
	}
}

// A signature of a restarted seal block says so: the revoked pair is told again within that Sign, with no wait and no question.
func TestASignatureOfARestartedSealBlockTellsItAtOnce(t *testing.T) {
	e := newRestartEnv(t, nil)
	e.reconcile(e.minter) // the replacement of the revoked pair
	if _, err := e.sign(e.srv); err != nil {
		t.Fatal(err)
	}
	asked := e.seal.asked
	e.restart()
	if _, err := e.sign(e.srv); err != nil { // the clock has not moved since the last question
		t.Fatal(err)
	}
	e.refused()
	e.told(2)
	if e.seal.asked != asked {
		t.Fatalf("%d Capabilities calls, want none", e.seal.asked-asked)
	}
}

// A notice that is lost, on the way there or on the way back, is made again after the wait, and one that is repeated changes nothing.
func TestALostNoticeToARestartedSealBlockIsMadeAgain(t *testing.T) {
	for _, lose := range []string{"request", "answer"} {
		t.Run(lose, func(t *testing.T) {
			e := newRestartEnv(t, nil)
			e.restart()
			e.seal.lose = lose
			e.later()
			e.later()
			if lose == "request" {
				e.signs()
			} else {
				e.refused() // the block took it, and the server does not know
			}
			e.seal.lose = ""
			for range 8 { // past the longest wait that the failures set
				e.clock.add(token.SealStartEvery * 60)
				e.reconcile(e.srv)
			}
			e.refused()
			before := len(e.rules.revokes())
			e.later()
			e.told(before) // taken and known: not told again
		})
	}
}

// A question for the start_id that fails changes nothing, and is asked again.
func TestAFailedQuestionForTheStartIsAskedAgain(t *testing.T) {
	e := newRestartEnv(t, nil)
	e.restart()
	e.seal.noCapabilities = true
	e.later()
	e.signs()
	e.seal.noCapabilities = false
	e.later()
	e.refused()
}

// A pair retired by a change of its item is told again too.
func TestARestartedSealBlockIsToldARetiringPairAgain(t *testing.T) {
	rules := &signRules{}
	env := newWrappedRules(t, nil, rules)
	e := &restartEnv{wrappedEnv: env, rules: rules, seal: &restartable{}}
	e.restart()
	e.pair = e.ring().GetKeys()[0]
	var err error
	if e.srv, err = e.block(token.RoleServer, e.serveRoot, func(o *token.Options) { o.Seal = e.seal }); err != nil {
		t.Fatal(err)
	}
	e.rewriteRing(func(st *tokenv1alpha1.RingState) { st.Keys[0].NotBeforeUnixMs++ })
	e.reconcile(e.srv)
	e.refused()
	e.restart()
	e.signs()
	e.later()
	e.refused()
}

// A seal block that hangs on Capabilities does not hold a read of the ring: the question has a timeout of its own.
func TestAHungQuestionForTheStartDoesNotHoldTheRead(t *testing.T) {
	e := newRestartEnv(t, nil)
	e.seal.hang = true
	began := time.Now()
	e.later() // the context of the read has no deadline
	if took := time.Since(began); took > 10*time.Second {
		t.Fatalf("the read took %s", took)
	}
	e.seal.hang = false
	e.restart()
	e.later()
	e.refused()
}

// A seal block that answers Capabilities and hangs on RevokeWrapped holds one read for the call's own bound, and the reads after it not at
// all until the wait of the failed call has passed.
func TestAHungRevokeWrappedDoesNotHoldEveryRead(t *testing.T) {
	e := newRestartEnv(t, nil)
	e.restart()
	e.seal.hangRevoke = true
	before := e.seal.sent
	began := time.Now()
	e.later() // the context of the read has no deadline
	if took := time.Since(began); took > 10*time.Second {
		t.Fatalf("the read took %s", took)
	}
	e.reconcile(e.srv) // no time has passed: the wait holds the call back
	e.reconcile(e.srv)
	if n := e.seal.sent - before; n != 1 {
		t.Fatalf("%d RevokeWrapped calls, want 1", n)
	}
	e.seal.hangRevoke = false
	e.clock.add(time.Minute) // past the longest wait
	e.reconcile(e.srv)
	e.refused()
}

// A caller that gives up before the call's own bound does not spare a hung seal block the wait: the next read is not held again.
func TestACallerThatGivesUpStillLeavesAWaitForAHungRevokeWrapped(t *testing.T) {
	e := newRestartEnv(t, nil)
	e.restart()
	e.seal.hangRevoke = true
	before := e.seal.sent
	e.clock.add(token.SealStartEvery)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_, _ = e.srv.Reconcile(ctx, connect.NewRequest(&tokenv1alpha1.ReconcileRequest{}))
	time.Sleep(2 * time.Second) // the server's call ends at its own bound
	e.reconcile(e.srv)
	if n := e.seal.sent - before; n != 1 {
		t.Fatalf("%d RevokeWrapped calls, want 1", n)
	}
}

// The seal block is started again while many signatures and reads are under way: no revoked pair is ever named, and every start ends up
// told. Run with -race.
func TestRestartsUnderConcurrentSignaturesEndWithTheNewStartTold(t *testing.T) {
	e := newRestartEnv(t, nil)
	e.reconcile(e.minter) // the replacement of the revoked pair
	// A server whose facts go nowhere: the environment's observer is not made for concurrent calls.
	srv, err := e.block(token.RoleServer, e.serveRoot, func(o *token.Options) {
		o.Seal = e.seal
		o.Observe = func(context.Context, token.Event) {}
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.sign(srv); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		start := make(chan struct{})
		var wg sync.WaitGroup
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				for range 5 {
					res, err := e.sign(srv)
					if err != nil {
						t.Error(err)
						return
					}
					if res.GetKid() == e.pair.GetKid() {
						t.Error("the server signed with the revoked pair")
						return
					}
				}
			}()
		}
		close(start)
		e.restart() // while the signatures run
		wg.Wait()
		if _, err := e.sign(srv); err != nil { // at least this one is the new start's
			t.Fatal(err)
		}
		e.refused() // the signatures said the new start, so it has been told, with no wait
	}
}

// A seal block with no start_id (of an older release) is told once, as before.
func TestASealBlockWithNoStartIDIsToldOnce(t *testing.T) {
	e := newRestartEnv(t, func(r *restartable) { r.noStartID = true })
	e.restart()
	e.later()
	e.later()
	e.told(1)
	e.signs()
}
