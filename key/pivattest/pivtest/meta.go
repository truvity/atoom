package pivtest

// The tags of GET METADATA (the vendor's command, INS F7).
const (
	tagAlgorithm = 0x01
	tagPolicy    = 0x02 // the PIN policy and the touch policy, one byte each
	tagOrigin    = 0x03 // 01: generated on the card
	tagPublic    = 0x04 // the public key, as GENERATE returns it inside 7F49
	tagIsDefault = 0x05
	tagRetries   = 0x06

	algorithmNone = 0xFF // the algorithm that a PIN and a PUK state: assumed: R14
)

// getMetadata answers for the PIN (P2 80) and the PUK (P2 81): the algorithm (none), whether the value is the default, and the tries in
// all and left; for the management key (P2 9B): its algorithm, its touch policy and whether it is the default; for a key slot (9A, 9C,
// 9D, 9E, 82 to 95): the algorithm, the policies, the origin and the public key of its key, or 6A88 when it holds none. Any other
// reference is 6A88 too.
func (c *state) getMetadata(cmd *command) reply {
	if cmd.p1 != 0 {
		return status(swWrongP1P2) // assumed: R8
	}
	if len(cmd.data) != 0 && (cmd.p2 == refMgmt || slotObject(cmd.p2) != 0) {
		return status(swWrongLength) // assumed: R8
	}
	if cmd.p2 == refMgmt {
		return c.mgmtMetadata()
	}
	if slotObject(cmd.p2) != 0 {
		return c.slotMetadata(cmd.p2)
	}
	r := c.ref(cmd.p2)
	if r == nil {
		return status(swRefNotFound)
	}
	if len(cmd.data) != 0 {
		return status(swWrongLength) // assumed: R8
	}
	def := byte(0)
	if r.isDefault {
		def = 1
	}
	return reply{sw: swOK, data: append(append(
		tlv(tagAlgorithm, []byte{algorithmNone}), // assumed: R14
		tlv(tagIsDefault, []byte{def})...),
		tlv(tagRetries, []byte{r.max, r.left})...)}
}
