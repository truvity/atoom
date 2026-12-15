package jwks_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/truvity/atoom/socket/jwks"
)

func TestNewMakesNoRequestAndTheFirstRequestFetches(t *testing.T) {
	iss := newTestIssuer(t)
	c := newClock()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	// By discovery: New asks nobody.
	v, err := jwks.New(ctx, jwks.Options{Profile: baseProfile(), Issuers: []jwks.Issuer{{Name: iss.URL, CAFile: iss.CAFile, AllowPrivate: true}}, Now: c.Now})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if iss.Hits() != 0 || v.Ready() {
		t.Fatalf("%d requests after New; ready %v", iss.Hits(), v.Ready())
	}
	// The first request fetches the discovery document and the key set, once, and verifies.
	if _, err := v.Verify(context.Background(), iss.mint(t, "ec-1", nil, claimsAt(iss.URL, c.Now()))); err != nil {
		t.Fatal(err)
	}
	if iss.Fetches() != 1 || !v.Ready() {
		t.Fatalf("%d key-set fetches; ready %v", iss.Fetches(), v.Ready())
	}
	if _, err := v.Verify(context.Background(), iss.mint(t, "rsa-1", nil, claimsAt(iss.URL, c.Now()))); err != nil || iss.Fetches() != 1 {
		t.Fatalf("%v, %d fetches", err, iss.Fetches())
	}
}

func TestAMissingDiscoveryDocumentIsATypedErrorPerRequest(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	ca := writeFile(t, "ca.pem", "")
	writeCert(t, ca, srv)
	c := newClock()
	v, err := jwks.New(context.Background(), jwks.Options{Profile: baseProfile(), Issuers: []jwks.Issuer{{Name: srv.URL, CAFile: ca, AllowPrivate: true}}, Now: c.Now})
	if err != nil {
		t.Fatalf("New must not fetch: %v", err)
	}
	key := ownKey(t, "k", jwks.ES256)
	tok := sign(t, key, nil, claimsAt(srv.URL, c.Now()))
	for range 3 {
		_, err := v.Verify(context.Background(), tok)
		wantErr(t, "no discovery document", err, jwks.ErrKeys)
	}
	// The failed attempts are not one fetch per request: one attempt per retry interval.
	c.Add(time.Minute)
	_, err = v.Verify(context.Background(), tok)
	wantErr(t, "after the retry interval", err, jwks.ErrKeys)
}

func TestPrefetchFailsFastAndNamesTheIssuer(t *testing.T) {
	good, bad := newTestIssuer(t), newTestIssuer(t)
	bad.set(func() { bad.failing = true })
	v, err := jwks.New(context.Background(), jwks.Options{Profile: baseProfile(), Issuers: []jwks.Issuer{issuerOf(good), issuerOf(bad)}})
	if err != nil {
		t.Fatal(err)
	}
	err = v.Prefetch(context.Background())
	if err == nil || !strings.Contains(err.Error(), bad.URL) || strings.Contains(err.Error(), "issuer \""+good.URL) {
		t.Fatalf("%v", err)
	}
	if !v.IssuerReady(good.URL) || v.IssuerReady(bad.URL) {
		t.Fatal("the good issuer's set is in, the bad one's is not")
	}
	bad.set(func() { bad.failing = false })
	if err := v.Prefetch(context.Background()); err != nil || !v.Ready() {
		t.Fatalf("%v", err)
	}
	// Static keys have nothing to fetch.
	sv, _ := jwks.New(context.Background(), jwks.Options{Profile: baseProfile(), Issuers: []jwks.Issuer{{Name: "s", StaticKeys: good.JWKS()}}})
	if err := sv.Prefetch(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestAStaleSetIsRefreshedByTheFirstRequestThatSeesItDue(t *testing.T) {
	iss := newTestIssuer(t)
	c := newClock()
	v, _ := jwks.New(context.Background(), jwks.Options{Profile: baseProfile(), Issuers: []jwks.Issuer{issuerOf(iss)}, Now: c.Now})
	if err := v.Prefetch(context.Background()); err != nil {
		t.Fatal(err)
	}
	before := iss.Fetches()
	c.Add(jwks.RefreshEvery - time.Second)
	if _, err := v.Verify(context.Background(), iss.mint(t, "ec-1", nil, claimsAt(iss.URL, c.Now()))); err != nil || iss.Fetches() != before {
		t.Fatalf("%v, %d fetches before the refresh is due", err, iss.Fetches()-before)
	}
	c.Add(2 * time.Second)
	if _, err := v.Verify(context.Background(), iss.mint(t, "ec-1", nil, claimsAt(iss.URL, c.Now()))); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for iss.Fetches() == before && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if iss.Fetches() != before+1 {
		t.Fatalf("%d fetches; want one refresh", iss.Fetches()-before)
	}
}

// Many goroutines verify through the middleware while the issuer rotates its keys: the unknown kid is fetched once, and every request
// that waits shares the fetch. Run with -race.
func TestManyRequestsAndOneKeyRotation(t *testing.T) {
	iss := newTestIssuer(t)
	c := newClock()
	v := newVerifier(t, jwks.Options{Profile: baseProfile(), Issuers: []jwks.Issuer{issuerOf(iss)}, Now: c.Now})
	waitReady(t, v)
	var admitted atomic.Int64
	h := jwks.Middleware(v, "X-Workload-Token")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := jwks.FromContext(r.Context()); !ok {
			http.Error(w, "no result", http.StatusInternalServerError)
			return
		}
		admitted.Add(1)
	}))
	const goroutines, rounds = 32, 40
	var rotated atomic.Bool
	before := iss.Fetches()
	errs := make(chan string, goroutines*rounds)
	var wg sync.WaitGroup
	for g := range goroutines {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := range rounds {
				kid := []string{"rsa-1", "ec-1", "ec384-1"}[(g+n)%3]
				if rotated.Load() && n%2 == 0 {
					kid = "rotated"
				}
				cl := claimsAt(iss.URL, c.Now())
				cl["jti"] = strconv.Itoa(g*rounds + n)
				r := httptest.NewRequest(http.MethodGet, "/", nil)
				r.Header.Set("X-Workload-Token", iss.mint(t, kid, nil, cl))
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != 200 {
					errs <- kid + ": " + strconv.Itoa(w.Code) + " " + w.Body.String()
				}
				if g == 0 && n == rounds/2 {
					iss.AddKey(t, "rotated", jwks.ES256)
					rotated.Store(true)
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
	if admitted.Load() != goroutines*rounds {
		t.Fatalf("%d admitted of %d", admitted.Load(), goroutines*rounds)
	}
	if got := iss.Fetches() - before; got != 1 {
		t.Fatalf("%d key-set fetches for one rotation; want 1", got)
	}
}
