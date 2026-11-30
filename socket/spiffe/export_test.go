package spiffe

import "time"

// SetReloadEvery sets how often the bundle is read again, and returns the function that puts the old value back. For the tests only:
// a test that calls it does not run in parallel, and calls it before New.
func SetReloadEvery(d time.Duration) (restore func()) {
	old := reloadEvery
	reloadEvery = d
	return func() { reloadEvery = old }
}
