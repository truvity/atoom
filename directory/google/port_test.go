package google_test

import (
	"context"
	"testing"

	"atoom.id/directory"
	"atoom.id/directory/conformance"
	"atoom.id/directory/directorytest"
	"atoom.id/directory/fixture"
	"atoom.id/directory/google"
	"atoom.id/directory/google/googletest"
)

// The driver behind the port, over the simulated Workspace. Google has no guests.
func TestPortConformance(t *testing.T) {
	faults := map[conformance.Failure]directorytest.Fault{
		conformance.Down: directorytest.Down, conformance.Refused: directorytest.Refuse, conformance.BrokenList: directorytest.FailLaterPage,
		conformance.Throttled: directorytest.ThrottleAlways,
	}
	for _, r := range conformance.Run(context.Background(), func() (conformance.Harness, error) {
		s := googletest.New(t, fixture.WithEveryone(fixture.New()))
		d, err := google.New(s.Options())
		if err != nil {
			return conformance.Harness{}, err
		}
		client, stop := conformance.InProcess(d, directory.HandlerOptions{})
		t.Cleanup(stop)
		return conformance.Harness{
			Client: client, Everyone: true,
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
