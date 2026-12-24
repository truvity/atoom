package state

import (
	"fmt"
	"strings"

	"connectrpc.com/connect"

	"github.com/truvity/atoom/common/refusal"
)

// The limits of an address (docs/state-block.md, "Addresses").
const (
	maxPart    = 128
	maxAddress = 300

	// NoTenant is the tenant part of the text form of the address of a kind that has none. It is never on the wire.
	NoTenant = "-"
)

func partChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.'
}

// ValidPart reports whether s is a part of an address: 1 to 128 characters of lower-case letters, digits, "-", "_" and ".", and never
// "." or "..".
func ValidPart(s string) bool {
	if s == "" || len(s) > maxPart || s == "." || s == ".." {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !partChar(s[i]) {
			return false
		}
	}
	return true
}

// ValidIDPart reports whether s is a part of an id: a part of an address (ValidPart) that may also hold ":" between two other characters,
// one at a time (record 0060). A tenant, a scope and a kind never hold one.
func ValidIDPart(s string) bool {
	if len(s) > maxPart {
		return false
	}
	for piece := range strings.SplitSeq(s, ":") {
		if !ValidPart(piece) {
			return false
		}
	}
	return true
}

func badAddress(path string) error {
	return refusal.New(connect.CodeInvalidArgument, "address", path)
}

// ValidateID checks the id of an address: one or more parts separated by "/", each a valid part of an id. The error is a Connect error,
// invalid_argument with the reason "address" and the path id[i] of the part at fault, as the block would refuse it.
func ValidateID(id string) error {
	for i, part := range strings.Split(id, "/") {
		if !ValidIDPart(part) {
			return badAddress(fmt.Sprintf("id[%d]", i))
		}
	}
	return nil
}

// ValidateAddress checks a whole address <scope>/<tenant | ->/<kind>/<id>: every part by the rules of ValidateID, the tenant "-" when
// the kind has none, and at most 300 bytes in all. The client sends no scope; this function is for tools and the shared vectors, which
// test the whole text.
func ValidateAddress(scope, tenant, kind, id string) error {
	if !ValidPart(scope) {
		return badAddress("scope")
	}
	if !ValidPart(tenant) {
		return badAddress("tenant")
	}
	if !ValidPart(kind) {
		return badAddress("kind")
	}
	if err := ValidateID(id); err != nil {
		return err
	}
	if n := len(scope) + len(tenant) + len(kind) + len(id) + 3; n > maxAddress {
		return badAddress("address")
	}
	return nil
}

// wireTenant checks the tenant of a call and returns it as the Address field carries it: empty for a kind that has none, or for an
// item of an either kind (SCOPE_EITHER) written with none. Only the text form of an address carries "-" there; a tenant id is never
// "-". Whether the kind takes a tenant is the block's check.
func wireTenant(tenant string) (string, error) {
	if tenant == "" {
		return "", nil
	}
	if tenant == NoTenant || !ValidPart(tenant) {
		return "", badAddress("tenant")
	}
	return tenant, nil
}
