// Package token is the token block of atoom (docs/token-block.md, record 0020): compact JWS (RFC 7515) of a host's claims, signed by
// purpose through the seal block, the key set (RFC 7517) of the current key of each purpose and of the public keys the host hands in, and
// the verification of a token against those keys.
//
// The block is built from the seal block alone, and holds no key: seal hashes what the block hands it and the key port signs the digest.
// Its host passes in the client of seal, declares the purposes (the types each signs and the rule of its kid), supplies the rules, and
// serves Block.Handler, in its process (socket.InProcess) or on a socket (socket.Serve, or the thin main cmd/token). The claims are the
// host's: the block checks that they are one strict JSON object and signs those bytes, and never reads a claim. A purpose without a ring
// is stateless: its key set is its current key and the keys the host hands in. A purpose with a ring (Purpose.Ring, record 0024) keeps
// its keys in one item of the store port (Options.Items): a key published before it signs and kept after it stops, held in slots of the
// seal block, a key per node, revocations and the host's confirmations of publication.
//
// Every purpose declares its class (Purpose.Class, record 0049): ClassAnchor, whose keys never leave a store of the key port, or
// ClassWorking; there is no default, and a purpose without a class is refused at the start. A working purpose's ring may mint its own
// generations (Ring.Wrapped, record 0050): the minter (Options.Role) makes a signing pair for each generation through the root layer of
// the key port (Options.Keys) and the ring keeps it as a blob under the root; a server signs through the seal block's SignWrapped, which opens it in its own memory under the root's decrypt side (Options.Keys is the minter's only). An anchor
// purpose refuses that source.
package token
