package restapi

import (
	"net/http"
	"testing"
	"time"
)

func TestAHostClientIsBounded(t *testing.T) {
	host := &http.Client{}
	for _, c := range []*http.Client{Bounded(nil), Bounded(host)} {
		if c.Timeout != defaultTimeout || c.CheckRedirect == nil {
			t.Errorf("timeout %s", c.Timeout)
		}
	}
	if host.Timeout != 0 || host.CheckRedirect != nil {
		t.Error("the host's client was changed")
	}
	if got := Bounded(&http.Client{Timeout: time.Second}).Timeout; got != time.Second {
		t.Errorf("timeout %s, want the host's own", got)
	}
}
