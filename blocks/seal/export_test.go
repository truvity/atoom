package seal

// SetAfterGet sets the seam of SignWrapped between the cache lookup and the use of the entry: a test makes a Forget or an Erase happen
// exactly there.
func (b *Block) SetAfterGet(f func()) { b.afterGet = f }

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
