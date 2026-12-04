package pivtest

import "time"

// The touch: a key or a management key with a touch policy waits for a person to touch the card. The card cannot see a person, so the
// test says, before the command, what the next wait gets: a touch after a time (Touch), or none (NoTouch). With nothing said, the next
// wait gets none. A wait is returned from Exchange as the time the card makes the reader wait; the model itself never waits.

// TouchTimeout is how long the card waits for a touch before it gives up and refuses the command with 6982 (assumed: R40; the research
// page "PIN, touch, delete, move and reset" reads about 15 seconds).
const TouchTimeout time.Duration = 15_000_000_000

// touchAnswer is the person's answer to one wait.
type touchAnswer struct {
	given bool
	after time.Duration
}

// Touch says that the next wait for a touch, after the ones already said, is answered by a touch after the duration: the command then
// goes on, and Exchange returns the duration as its wait. A duration of TouchTimeout or more is no touch, as the card has given up by
// then; a negative one is zero.
func (card *Card) Touch(after time.Duration) {
	c := card.st()
	c.mu.Lock()
	defer c.mu.Unlock()
	after = max(after, 0)
	c.touches = append(c.touches, touchAnswer{given: after < TouchTimeout, after: min(after, TouchTimeout)})
}

// NoTouch says that the next wait for a touch, after the ones already said, gets none: the card refuses the command with 6982 after
// TouchTimeout.
func (card *Card) NoTouch() {
	c := card.st()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.touches = append(c.touches, touchAnswer{after: TouchTimeout})
}

// Touches is how many answers the test has said that no wait has taken yet.
func (card *Card) Touches() int {
	c := card.st()
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.touches)
}

// touch takes the answer of one wait: the first one said, or none.
func (c *state) touch() (given bool, wait time.Duration) {
	if len(c.touches) == 0 {
		return false, TouchTimeout // assumed: R40
	}
	a := c.touches[0]
	c.touches = c.touches[1:]
	return a.given, a.after
}
