package postgres

import (
	"bytes"
	"fmt"
	"strings"

	"connectrpc.com/connect"

	"github.com/truvity/atoom/common/refusal"
	storev1alpha1 "github.com/truvity/atoom/store/gen/atoom/store/v1alpha1"
)

// The rules of the item contract that every engine applies in the same way (store/conformance/src/rules.rs, the Rust engines' copy; the
// DynamoDB driver has its own copy, since no driver requires another), and the limits of this engine.
const (
	// maxPage is the most items a page of Query holds.
	maxPage = 500
	// defaultPage is the page size of a Query that names none.
	defaultPage = 100
	// maxOps is the most operations (conditions, puts and deletes together) one Transact carries, by the contract.
	maxOps = 256
	// maxKey is the longest key a driver takes.
	maxKey = 512

	// maxIdempotencyKey is the longest idempotency key of an Add (record 0044).
	maxIdempotencyKey = 64

	// maxIndexName and maxIndexValue bound an index entry. Its name, value and key are one row of a B-tree index, whose rows PostgreSQL
	// holds to about 2,700 bytes; the bounds keep the three below that with room to spare. They are the DynamoDB driver's bounds too.
	maxIndexName  = 255
	maxIndexValue = 1024
)

func refuse(code connect.Code, reason, field string) *connect.Error {
	return refusal.New(code, reason, field)
}

func batch(field string) *connect.Error { return refuse(connect.CodeInvalidArgument, "batch", field) }

// checkKey holds a key to the contract: printable ASCII without a space, 1 to 512 bytes.
func checkKey(key []byte, path string) error {
	if len(key) == 0 || len(key) > maxKey {
		return refuse(connect.CodeInvalidArgument, "address", path)
	}
	for _, b := range key {
		if b < 0x21 || b > 0x7e {
			return refuse(connect.CodeInvalidArgument, "address", path)
		}
	}
	return nil
}

// pageSize is the page size of a Query: 0 is the default, more than the maximum is the maximum, a negative size is refused.
func pageSize(n int32) (int, error) {
	switch {
	case n < 0:
		return 0, batch("page_size")
	case n == 0:
		return defaultPage, nil
	case int(n) > maxPage:
		return maxPage, nil
	}
	return int(n), nil
}

// checkToken holds a page token to the contract: the last key of the previous page, so a key under the prefix.
func checkToken(token, prefix []byte) error {
	if len(token) == 0 {
		return nil
	}
	if err := checkKey(token, "page_token"); err != nil {
		return err
	}
	if !bytes.HasPrefix(token, prefix) {
		return refuse(connect.CodeInvalidArgument, "address", "page_token")
	}
	return nil
}

// prefixSuccessor is the first key after every key that starts with prefix: the prefix with its last byte raised by one. A key range is
// `key >= prefix AND key < successor`, never LIKE with the consumer's bytes. A key is printable ASCII, so the last byte is at most 0x7e and
// the successor is at most 0x7f, which still orders after every key under the collation "C".
func prefixSuccessor(prefix []byte) []byte {
	if len(prefix) == 0 {
		return nil
	}
	end := bytes.Clone(prefix)
	end[len(end)-1]++
	return end
}

// expectation is what a condition expects of its key.
type expectation struct {
	absent  bool
	version uint64
}

// checkTransact checks a Transact request before anything is read and returns what each condition expects, in order.
func checkTransact(req *storev1alpha1.TransactRequest) ([]expectation, error) {
	if len(req.GetConditions())+len(req.GetPuts())+len(req.GetDeletes()) > maxOps {
		return nil, batch("conditions")
	}
	expected := make([]expectation, 0, len(req.GetConditions()))
	for i, c := range req.GetConditions() {
		if err := checkKey(c.GetKey(), fmt.Sprintf("conditions[%d].key", i)); err != nil {
			return nil, err
		}
		switch e := c.GetExpect().(type) {
		case *storev1alpha1.Condition_Absent:
			if !e.Absent {
				// absent: false says nothing a driver could enforce.
				return nil, batch(fmt.Sprintf("conditions[%d].expect", i))
			}
			expected = append(expected, expectation{absent: true})
		case *storev1alpha1.Condition_Version:
			expected = append(expected, expectation{version: e.Version})
		default:
			return nil, batch(fmt.Sprintf("conditions[%d].expect", i))
		}
	}
	written := map[string]bool{}
	for i, p := range req.GetPuts() {
		if err := checkKey(p.GetKey(), fmt.Sprintf("puts[%d].key", i)); err != nil {
			return nil, err
		}
		if written[string(p.GetKey())] {
			return nil, batch(fmt.Sprintf("puts[%d].key", i))
		}
		written[string(p.GetKey())] = true
		for j, e := range p.GetIndexes() {
			path := fmt.Sprintf("puts[%d].indexes[%d]", i, j)
			switch {
			case e.GetName() == "":
				return nil, refuse(connect.CodeInvalidArgument, "index", path+".name")
			case len(e.GetName()) > maxIndexName || strings.ContainsRune(e.GetName(), 0):
				// PostgreSQL text holds no NUL.
				return nil, refuse(connect.CodeInvalidArgument, "index", path+".name")
			case len(e.GetValue()) > maxIndexValue:
				return nil, refuse(connect.CodeInvalidArgument, "index", path+".value")
			}
		}
	}
	for i, d := range req.GetDeletes() {
		if err := checkKey(d.GetKey(), fmt.Sprintf("deletes[%d].key", i)); err != nil {
			return nil, err
		}
		if written[string(d.GetKey())] {
			return nil, batch(fmt.Sprintf("deletes[%d].key", i))
		}
		written[string(d.GetKey())] = true
	}
	return expected, nil
}

// checkAdd holds an Add to the contract before anything is read (rules::check_add of the Rust engines) and returns the most the counter
// may hold before the add: ceiling - delta. With delta at least 1 and ceiling at least 0 the subtraction cannot overflow, and a counter at
// most that bound plus delta cannot either; below 0, no add fits, an absent item's included.
func checkAdd(req *storev1alpha1.AddRequest) (int64, error) {
	if err := checkKey(req.GetKey(), "key"); err != nil {
		return 0, err
	}
	if err := checkIdempotencyKey(req.GetIdempotencyKey()); err != nil {
		return 0, err
	}
	if req.GetDelta() < 1 {
		return 0, refuse(connect.CodeInvalidArgument, "counter", "delta")
	}
	if req.GetCeiling() < 0 {
		return 0, refuse(connect.CodeInvalidArgument, "counter", "ceiling")
	}
	return req.GetCeiling() - req.GetDelta(), nil
}

// checkIdempotencyKey holds the idempotency key of an Add (record 0044) to the contract: none (empty), or 1 to maxIdempotencyKey bytes of
// printable ASCII without a space (rules::check_idempotency_key of the Rust engines).
func checkIdempotencyKey(key string) error {
	if len(key) > maxIdempotencyKey {
		return refuse(connect.CodeInvalidArgument, "idempotency_key", "idempotency_key")
	}
	for i := range len(key) {
		if key[i] < 0x21 || key[i] > 0x7e {
			return refuse(connect.CodeInvalidArgument, "idempotency_key", "idempotency_key")
		}
	}
	return nil
}

// ceilingRefused is the refusal of an Add whose sum would pass its ceiling: nothing is written.
func ceilingRefused() *connect.Error {
	return refuse(connect.CodeResourceExhausted, "ceiling", "ceiling")
}
