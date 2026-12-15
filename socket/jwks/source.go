package jwks

import (
	"context"
	"net/url"
	"sync"
	"time"
)

// source is the key set of one issuer: fetched in the background, refetched for an unknown kid at most once per floor by one fetch that
// every waiting request shares, and kept for the keep-last-good window when a refresh fails. A static source never fetches and never
// goes stale.
type source struct {
	v       *Verifier
	cfg     Issuer
	srcHost string
	static  bool

	mu           sync.Mutex
	keys         map[string][]key // by kid
	fetched      time.Time        // when the keys were fetched (v.now)
	inflight     chan struct{}
	lastKidFetch time.Time
	lastAttempt  time.Time     // when the last fetch started (v.now)
	lastErr      string        // why the last fetch failed; "" after a good one
	next         time.Duration // when the loop fetches again
}

func newSource(v *Verifier, cfg Issuer) (*source, error) {
	s := &source{v: v, cfg: cfg, next: RefreshEvery}
	if len(cfg.StaticKeys) > 0 {
		keys, err := parseKeySet(cfg.StaticKeys)
		if err != nil {
			return nil, errorf("the static keys of issuer %q: %v", cfg.Name, err)
		}
		s.static, s.keys = true, keys
		return s, nil
	}
	src := cfg.JWKSURI
	if src == "" {
		src = cfg.Name
	}
	u, err := url.Parse(src)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		if cfg.JWKSURI == "" {
			return nil, errorf("issuer %q: without a key-set URL the issuer is an https URL (its discovery document)", cfg.Name)
		}
		return nil, errorf("issuer %q: the key-set URL is an https URL", cfg.Name)
	}
	s.srcHost = u.Host
	if cfg.CAFile != "" {
		if _, err := rootsOf(cfg.CAFile); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// ready reports whether the source holds a key set recent enough to verify with.
func (s *source) ready() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.freshLocked()
}

func (s *source) freshLocked() bool {
	if s.static {
		return true
	}
	return s.keys != nil && s.v.o.Now().Sub(s.fetched) <= s.v.o.KeepLastGood
}

// fetchIfDueLocked returns the fetch in flight, or starts one when the last attempt is at least RetryEvery old (or there was none), or
// returns nil. s.mu is held.
func (s *source) fetchIfDueLocked() chan struct{} {
	if s.inflight != nil {
		return s.inflight
	}
	if s.lastAttempt.IsZero() || s.v.o.Now().Sub(s.lastAttempt) >= RetryEvery {
		return s.startFetchLocked(s.v.ctx)
	}
	return nil
}

// refreshIfDueLocked starts a background refresh of a fresh set that is older than its refresh interval, on the first request that sees
// it: the request goes on with the set it has. s.mu is held.
func (s *source) refreshIfDueLocked() {
	if !s.static && s.inflight == nil && s.v.o.Now().Sub(s.fetched) >= s.next {
		s.fetchIfDueLocked()
	}
}

// key finds the key of kid and alg. With no key set recent enough it asks for a fetch (one, shared, at most every RetryEvery) and waits
// for it; with a warm cache and a known kid it makes no network call; an unknown kid is fetched once more, at most once per floor.
func (s *source) key(ctx context.Context, kid string, alg Algorithm) ([]key, error) {
	s.mu.Lock()
	if !s.freshLocked() {
		wait := s.fetchIfDueLocked()
		s.mu.Unlock()
		if wait == nil {
			return nil, ErrKeys
		}
		select {
		case <-wait:
		case <-ctx.Done():
			return nil, ErrKeys
		}
		s.mu.Lock()
		if !s.freshLocked() {
			s.mu.Unlock()
			return nil, ErrKeys
		}
	} else {
		s.refreshIfDueLocked()
	}
	if ks := s.lookupLocked(kid, alg); ks != nil {
		s.mu.Unlock()
		return ks, nil
	}
	if _, known := s.keys[kid]; known || s.static {
		// The kid is known with another algorithm, or the keys are static: a fetch would not change that.
		s.mu.Unlock()
		return nil, ErrKid
	}
	var wait chan struct{}
	switch {
	case s.inflight != nil:
		wait = s.inflight
	case s.lastKidFetch.IsZero() || s.v.o.Now().Sub(s.lastKidFetch) >= s.v.o.UnknownKidFloor:
		s.lastKidFetch = s.v.o.Now()
		wait = s.startFetchLocked(s.v.ctx)
	}
	s.mu.Unlock()
	if wait == nil {
		return nil, ErrKid
	}
	select {
	case <-wait:
	case <-ctx.Done():
		return nil, ErrKid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.freshLocked() {
		return nil, ErrKeys
	}
	if ks := s.lookupLocked(kid, alg); ks != nil {
		return ks, nil
	}
	return nil, ErrKid
}

func (s *source) lookupLocked(kid string, alg Algorithm) []key {
	var out []key
	for _, k := range s.keys[kid] {
		if k.alg == alg {
			out = append(out, k)
		}
	}
	return out
}

// loop fetches the key set at the start and then at each refresh, until ctx ends.
func (s *source) loop(ctx context.Context) {
	for {
		s.mu.Lock()
		wait := s.inflight
		if wait == nil {
			wait = s.startFetchLocked(ctx)
		}
		s.mu.Unlock()
		select {
		case <-wait:
		case <-ctx.Done():
			return
		}
		s.mu.Lock()
		next := s.next
		s.mu.Unlock()
		t := time.NewTimer(next)
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return
		}
	}
}

// startFetchLocked starts one fetch, which every caller shares, and returns the channel closed when it is done. s.mu is held.
func (s *source) startFetchLocked(ctx context.Context) chan struct{} {
	done := make(chan struct{})
	s.inflight = done
	s.lastAttempt = s.v.o.Now()
	go func() {
		keys, maxAge, err := s.fetch(ctx)
		s.mu.Lock()
		if err != nil {
			s.lastErr = err.Error()
			s.next = RetryEvery
			s.v.o.Logger.Warn("jwks: the key set was not fetched; the last one is kept", "issuer", s.cfg.Name, "error", err,
				"last_fetched", s.fetched)
		} else {
			s.keys, s.fetched, s.lastErr = keys, s.v.o.Now(), ""
			s.next = NextRefresh(maxAge)
		}
		s.inflight = nil
		s.mu.Unlock()
		close(done)
	}()
	return done
}
