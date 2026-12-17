package policy

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestTrustSourceLoadsAPlainDocument(t *testing.T) {
	src := newFakeSource(0)
	doc := bundleOf(t, permitAll)
	src.set(doc)
	l, err := New(context.Background(), Options{Source: src.client(t), Trust: TrustSource})
	if err != nil {
		t.Fatal(err)
	}
	if !allowed(t, l) {
		t.Fatal("the plain bundle does not permit")
	}
	if got, want := l.Current().Digest(), sha384hex(doc); got != want {
		t.Fatalf("digest %s, want the SHA-384 of the bytes %s", got, want)
	}
	if l.Current().Seq() != 0 {
		t.Fatalf("seq %d, want 0: a plain document has none", l.Current().Seq())
	}
}

func TestTrustSourceRefusesPublishers(t *testing.T) {
	src := newFakeSource(0)
	src.set(bundleOf(t, permitAll))
	s := newSigner(t, "k")
	_, err := New(context.Background(), Options{Source: src.client(t), Trust: TrustSource, Publishers: []Publisher{s.publisher()}})
	if err == nil || !strings.Contains(err.Error(), "Options.Publishers must be empty") {
		t.Fatalf("a mix of TrustSource and publishers: %v", err)
	}
	if src.readCount() != 0 {
		t.Fatal("the source was read before the options were refused")
	}
}

func TestTrustIsExplicit(t *testing.T) {
	src := newFakeSource(0)
	src.set(bundleOf(t, permitAll))
	// The zero value is TrustSigned: a plain document with no publishers is not loaded by omission.
	_, err := New(context.Background(), Options{Source: src.client(t)})
	if err == nil || err.Error() != "policy: Options.Publishers is required" {
		t.Fatalf("no trust and no publishers: %v", err)
	}
	_, err = New(context.Background(), Options{Source: src.client(t), Trust: Trust(7)})
	if err == nil || !strings.Contains(err.Error(), "neither TrustSigned nor TrustSource") {
		t.Fatalf("an unknown trust: %v", err)
	}
	// A signed loader refuses a plain document.
	s := newSigner(t, "k")
	_, err = New(context.Background(), Options{Source: src.client(t), Trust: TrustSigned, Publishers: []Publisher{s.publisher()}})
	var r *Refused
	if !errors.As(err, &r) {
		t.Fatalf("a signed loader and a plain document: %v", err)
	}
}

func TestTrustSourceRefusesASignedDocument(t *testing.T) {
	src := newFakeSource(0)
	s := newSigner(t, "k")
	src.set(sign(t, 1, bundleOf(t, permitAll), s))
	_, err := New(context.Background(), Options{Source: src.client(t), Trust: TrustSource})
	if !errors.Is(err, ErrNotPlain) {
		t.Fatalf("a JWS given to the source mode: %v", err)
	}
	if !strings.Contains(err.Error(), "not a plain document") {
		t.Fatalf("the refusal does not say so: %v", err)
	}
}

func TestTrustSourceRefusals(t *testing.T) {
	for name, doc := range map[string][]byte{
		"not an object":    []byte(`["a"]`),
		"an unknown field": []byte(`{"schema":"x","policies":{},"extra":1}`),
		"too large":        make([]byte, MaxDocument+1),
	} {
		t.Run(name, func(t *testing.T) {
			src := newFakeSource(0)
			src.set(doc)
			if _, err := New(context.Background(), Options{Source: src.client(t), Trust: TrustSource}); err == nil {
				t.Fatal("a cold start with no valid document started")
			}
		})
	}
}

func TestTrustSourceReloadKeepsTheLastGoodSet(t *testing.T) {
	src := newFakeSource(0)
	good := bundleOf(t, permitAll)
	src.set(good)
	var seen []Outcome
	l, err := New(context.Background(), Options{Source: src.client(t), Trust: TrustSource, OnReload: func(o Outcome) { seen = append(seen, o) }})
	if err != nil {
		t.Fatal(err)
	}
	digest := l.Current().Digest()

	// The same bytes under a new version label: unchanged.
	src.set(good)
	if out := l.Reload(context.Background()); out.Result != Unchanged {
		t.Fatalf("same bytes: %v %v", out.Result, out.Err)
	}

	// A bad document is rejected, and the set in force stays.
	for _, bad := range [][]byte{[]byte(`not json`), bundleOf(t, map[string]string{"x": `permit (`})} {
		src.set(bad)
		out := l.Reload(context.Background())
		if out.Result != Rejected || out.Err == nil {
			t.Fatalf("a bad document: %v %v", out.Result, out.Err)
		}
		if l.Current().Digest() != digest || !allowed(t, l) {
			t.Fatal("a bad reload changed the set in force")
		}
	}

	// A source that is down keeps it too.
	src.setDown(true)
	if out := l.Reload(context.Background()); out.Result != Unavailable || l.Current().Digest() != digest {
		t.Fatalf("the source down: %v", out.Result)
	}
	src.setDown(false)

	// No sequence floor: a different valid document replaces the set, and so does the one before it.
	forbid := bundleOf(t, permitNone)
	src.set(forbid)
	if out := l.Reload(context.Background()); out.Result != Applied || out.Digest != sha384hex(forbid) {
		t.Fatalf("a new document: %v %v", out.Result, out.Err)
	}
	if allowed(t, l) {
		t.Fatal("the new bundle forbids")
	}
	src.set(good)
	if out := l.Reload(context.Background()); out.Result != Applied || out.Digest != digest {
		t.Fatalf("the document before: %v %v", out.Result, out.Err)
	}
	if !allowed(t, l) {
		t.Fatal("the old bundle permits again")
	}
	if len(seen) == 0 || seen[0].Result != Applied {
		t.Fatalf("OnReload heard %v", seen)
	}
}
