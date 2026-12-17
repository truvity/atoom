package strictjson

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// The vectors of the strict reader: the same file the Rust crate (tests/vectors.rs) runs.
type vectors struct {
	Cases []struct {
		Name       string `json:"name"`
		Text       string `json:"text"`
		TextBase64 string `json:"text_base64"`
		Read       bool   `json:"read"`
	} `json:"cases"`
}

func TestVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/strict-json.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Cases) < 20 {
		t.Fatalf("only %d cases", len(v.Cases))
	}
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			text := []byte(c.Text)
			if c.TextBase64 != "" {
				if text, err = base64.StdEncoding.DecodeString(c.TextBase64); err != nil {
					t.Fatal(err)
				}
			}
			o, ok := ParseObject(text)
			if ok != c.Read {
				t.Fatalf("read %v, want %v", ok, c.Read)
			}
			if ok && o == nil {
				t.Fatal("read with no object")
			}
		})
	}
}

// nested is n objects, each the only member "a" of the one around it, the innermost holding inner.
func nested(n int, inner string) []byte {
	return []byte(strings.Repeat(`{"a":`, n-1) + "{" + inner + "}" + strings.Repeat("}", n-1))
}

func TestDepth(t *testing.T) {
	// The top object is at depth 0: 65 objects put the innermost at depth 64, the bound.
	if _, ok := ParseObject(nested(MaxDepth+1, "")); !ok {
		t.Fatal("the deepest object allowed is refused")
	}
	if _, ok := ParseObject(nested(MaxDepth+2, "")); ok {
		t.Fatal("an object deeper than the bound is read")
	}
	// A scalar counts as a level too.
	if _, ok := ParseObject(nested(MaxDepth, `"a":1`)); !ok {
		t.Fatal("a scalar at the bound is refused")
	}
	if _, ok := ParseObject(nested(MaxDepth+1, `"a":1`)); ok {
		t.Fatal("a scalar deeper than the bound is read")
	}
	arrays := `{"a":` + strings.Repeat("[", MaxDepth+1) + strings.Repeat("]", MaxDepth+1) + "}"
	if _, ok := ParseObject([]byte(arrays)); ok {
		t.Fatal("arrays deeper than the bound are read")
	}
}

func TestObject(t *testing.T) {
	o, ok := ParseObject([]byte(`{"s":"x","n":12,"a":[1,2],"o":{}}`))
	if !ok {
		t.Fatal("refused")
	}
	if got, want := strings.Join(o.Keys, ","), "s,n,a,o"; got != want {
		t.Fatalf("keys %s, want them in order %s", got, want)
	}
	if s, ok := o.Str("s"); !ok || s != "x" {
		t.Fatalf("Str: %q %v", s, ok)
	}
	if _, ok := o.Str("n"); ok {
		t.Fatal("Str of a number")
	}
	if n, ok := o.Num("n"); !ok || n != "12" {
		t.Fatalf("Num: %q %v", n, ok)
	}
	if a, ok := o.Arr("a"); !ok || len(a) != 2 {
		t.Fatalf("Arr: %v %v", a, ok)
	}
	if v, ok := o.Get("o"); !ok {
		t.Fatal("Get of a member")
	} else if _, isObj := v.(*Object); !isObj {
		t.Fatalf("Get of an object: %T", v)
	}
	if _, ok := o.Get("missing"); ok {
		t.Fatal("Get of no member")
	}
	if !o.Exactly("o", "a", "n", "s") || o.Exactly("s", "n", "a") || o.Exactly("s", "n", "a", "x") {
		t.Fatal("Exactly")
	}
	if !o.Only("s", "n", "a", "o", "extra") || o.Only("s", "n") {
		t.Fatal("Only")
	}
}
