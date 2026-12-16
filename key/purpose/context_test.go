package purpose

import (
	"strings"
	"testing"

	keyv1alpha1 "github.com/truvity/atoom/key/gen/atoom/key/v1alpha1"
)

func TestValidateContext(t *testing.T) {
	good := func() *keyv1alpha1.EncryptionContext {
		return &keyv1alpha1.EncryptionContext{Domain: "d", Installation: "i", Scope: "s", Purpose: "p", Generation: 0}
	}
	if f := ValidateContext(good()); f != "" {
		t.Fatalf("a good context (generation 0) is refused at %q", f)
	}
	// The longest values and the largest generation are allowed: one rule for every caller, the key proto's types.
	long := good()
	long.Domain, long.Installation, long.Scope, long.Purpose, long.Generation = strings.Repeat("d", MaxContextValue), strings.Repeat("i", MaxContextValue), strings.Repeat("s", MaxContextValue), strings.Repeat("p", MaxContextValue), ^uint64(0)
	if f := ValidateContext(long); f != "" {
		t.Fatalf("a context at the limits is refused at %q", f)
	}
	if f := ValidateContext(nil); f != "context" {
		t.Fatalf("no context: %q", f)
	}
	for field, change := range map[string]func(*keyv1alpha1.EncryptionContext, string){
		"domain":       func(c *keyv1alpha1.EncryptionContext, v string) { c.Domain = v },
		"installation": func(c *keyv1alpha1.EncryptionContext, v string) { c.Installation = v },
		"scope":        func(c *keyv1alpha1.EncryptionContext, v string) { c.Scope = v },
		"purpose":      func(c *keyv1alpha1.EncryptionContext, v string) { c.Purpose = v },
	} {
		for name, v := range map[string]string{"empty": "", "over the limit": strings.Repeat("x", MaxContextValue+1)} {
			c := good()
			change(c, v)
			if f := ValidateContext(c); f != "context."+field {
				t.Errorf("%s %s: %q", field, name, f)
			}
		}
	}
}
