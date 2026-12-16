package purpose

import keyv1alpha1 "github.com/truvity/atoom/key/gen/atoom/key/v1alpha1"

// MaxContextValue is the longest value of a field of the encryption context, in octets: the limit that every driver of the root layer and
// every caller of it holds to (key/docs/key-port.md, "The root layer"). KMS limits the whole context and answers a mistake with an error
// that is not the caller's refusal; this limit makes it a refusal, before the store is asked.
const MaxContextValue = 1024

// ValidateContext checks an encryption context of the root layer and returns the path of the field at fault, or "" when it is valid. It is
// the one rule of the context, for the drivers (reason "context", with this path) and for the blocks that build a context from their
// callers' words:
//
//   - the context is present ("context");
//   - the domain, the installation, the scope and the purpose are each 1 to MaxContextValue octets ("context.domain",
//     "context.installation", "context.scope", "context.purpose"); the first that is not is the one named;
//   - the generation is any uint64, 0 included (the type of the key proto's field).
//
// The values are opaque to the check: no character set is required, and a block that holds a narrower rule for its own names applies it
// before it builds the context.
func ValidateContext(c *keyv1alpha1.EncryptionContext) string {
	if c == nil {
		return "context"
	}
	for _, f := range []struct{ name, value string }{
		{"domain", c.GetDomain()}, {"installation", c.GetInstallation()}, {"scope", c.GetScope()}, {"purpose", c.GetPurpose()},
	} {
		if f.value == "" || len(f.value) > MaxContextValue {
			return "context." + f.name
		}
	}
	return ""
}
