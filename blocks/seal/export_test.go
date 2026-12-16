package seal

// SetAfterGet sets the seam of SignWrapped between the cache lookup and the use of the entry: a test makes a Forget or an Erase happen
// exactly there.
func (b *Block) SetAfterGet(f func()) { b.afterGet = f }

// SetAfterEpoch sets the seam of SignWrapped between the read of the wipe epoch and the check of the set of the revoked: a test makes a
// RevokeWrapped happen exactly there, which pins the order the two are read in.
func (b *Block) SetAfterEpoch(f func()) { b.afterEpoch = f }

// SetBetweenRevoke sets the seam of RevokeWrapped between the put in the set of the revoked and the move of the wipe epoch: a test makes
// a SignWrapped happen exactly there, which pins the order the two are written in.
func (b *Block) SetBetweenRevoke(f func()) { b.betweenRevoke = f }

// CachedPairs is the number of opened wrapped pairs the cache holds.
func (b *Block) CachedPairs() int {
	b.pairs.mu.Lock()
	defer b.pairs.mu.Unlock()
	return len(b.pairs.m)
}

// RevokedCount is the number of pairs in the set of the revoked, expired ones that nothing has removed yet included.
func (b *Block) RevokedCount() int {
	b.revokeMu.Lock()
	defer b.revokeMu.Unlock()
	return len(b.revoked)
}
