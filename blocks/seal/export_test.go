package seal

// SetAfterGet sets the seam of SignWrapped between the cache lookup and the use of the entry: a test makes a Forget or an Erase happen
// exactly there.
func (b *Block) SetAfterGet(f func()) { b.afterGet = f }
