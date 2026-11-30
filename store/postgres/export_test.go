package postgres

import "time"

// SetClock replaces the driver's clock, for a test of the sweeper and the trim.
func (s *Service) SetClock(now func() time.Time) { s.now = now }
