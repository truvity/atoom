package socket

import "time"

// SetReloadEvery sets how often a server reads its certificate again and a client its CA file, and returns the function that puts the
// old value back. For the tests only: a test that calls it does not run in parallel.
func SetReloadEvery(d time.Duration) (restore func()) {
	old := reloadEvery
	reloadEvery = d
	return func() { reloadEvery = old }
}

// SetIdleTimeout sets how long the network listener keeps an idle connection, and returns the function that puts the old value back.
// For the tests only: a test that calls it does not run in parallel, and calls it before ServeTLS.
func SetIdleTimeout(d time.Duration) (restore func()) {
	old := idleTimeout
	idleTimeout = d
	return func() { idleTimeout = old }
}
