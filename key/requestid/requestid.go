// Package requestid carries the identifier that a key service gave a call of a key driver (the KMS request id for key/awskms) on a refusal
// of the key port: the detail atoom.key.v1alpha1.StoreRequestInfo, beside the Refusal detail of common/refusal. The answers of the root
// layer carry the same identifier in their field store_request_id.
//
// The identifier lets an operator find the entry of a refused call in the key service's own log (a key policy that denied it, a blob that
// did not open). It is a correlation string, never a secret and never a value of the request, and a caller decides nothing on it. A
// driver that called no service (a refusal it made itself, a store with no service) attaches none. An edge that faces a public caller
// removes it with the rest of the detail (refusal.Strip).
package requestid

import (
	"errors"

	"connectrpc.com/connect"

	keyv1alpha1 "github.com/truvity/atoom/key/gen/atoom/key/v1alpha1"
)

// Attach adds the identifier to the refusal as the detail StoreRequestInfo and returns the refusal. An empty identifier adds nothing.
func Attach(err *connect.Error, id string) *connect.Error {
	if err == nil || id == "" {
		return err
	}
	if d, derr := connect.NewErrorDetail(&keyv1alpha1.StoreRequestInfo{RequestId: id}); derr == nil {
		err.AddDetail(d)
	}
	return err
}

// Of returns the identifier of the StoreRequestInfo detail of err, or false when err is not a Connect error or carries none.
func Of(err error) (string, bool) {
	var cerr *connect.Error
	if !errors.As(err, &cerr) {
		return "", false
	}
	for _, d := range cerr.Details() {
		v, derr := d.Value()
		if derr != nil {
			continue
		}
		if info, ok := v.(*keyv1alpha1.StoreRequestInfo); ok && info.GetRequestId() != "" {
			return info.GetRequestId(), true
		}
	}
	return "", false
}
