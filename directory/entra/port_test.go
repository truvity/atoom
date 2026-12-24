package entra_test

import (
	"context"
	"testing"

	"atoom.id/directory"
	"atoom.id/directory/conformance"
	"atoom.id/directory/directorytest"
	"atoom.id/directory/entra"
	"atoom.id/directory/entra/entratest"
	"atoom.id/directory/fixture"
)

// The driver behind the port, over the simulated tenant.
func TestPortConformance(t *testing.T) {
	faults := map[conformance.Failure]directorytest.Fault{
		conformance.Down: directorytest.Down, conformance.Refused: directorytest.Refuse, conformance.BrokenList: directorytest.FailLaterPage,
		conformance.Throttled: directorytest.ThrottleAlways,
	}
	for _, r := range conformance.Run(context.Background(), func() (conformance.Harness, error) {
		s := entratest.New(t, fixture.WithGuest())
		o := s.Options()
		o.ReadsHiddenMembers = true
		d, err := entra.New(o)
		if err != nil {
			return conformance.Harness{}, err
		}
		client, stop := conformance.InProcess(d, directory.HandlerOptions{})
		t.Cleanup(stop)
		return conformance.Harness{
			Client: client, Guests: true,
			Break: func(f conformance.Failure) { s.Inject(faults[f]) },
			Limited: func(n int) conformance.Client {
				c, stop := conformance.InProcess(d, directory.HandlerOptions{MaxGroupMembers: n})
				t.Cleanup(stop)
				return c
			},
		}, nil
	}) {
		if r.Err != nil {
			t.Errorf("%s: %v", r.Name, r.Err)
		}
	}
}
