package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"slices"
	"strconv"
	"unicode/utf8"
)

// MaxDepth bounds the nesting that the reader follows: the top object is at depth 0, and a value deeper than MaxDepth is refused.
const MaxDepth = 64

// Object is a JSON object read with the one rule encoding/json does not have: a duplicate key is an error, at any depth. Its members are
// kept in order.
type Object struct {
	Keys   []string
	Values []any // *Object, []any, json.Number, string, bool or nil
}

// Get is the member k.
func (o *Object) Get(k string) (any, bool) {
	i := slices.Index(o.Keys, k)
	if i < 0 {
		return nil, false
	}
	return o.Values[i], true
}

// Exactly reports whether the keys of the object are exactly names, in any order.
func (o *Object) Exactly(names ...string) bool {
	if len(o.Keys) != len(names) {
		return false
	}
	for _, n := range names {
		if !slices.Contains(o.Keys, n) {
			return false
		}
	}
	return true
}

// Only reports whether every key of the object is one of names.
func (o *Object) Only(names ...string) bool {
	for _, k := range o.Keys {
		if !slices.Contains(names, k) {
			return false
		}
	}
	return true
}

// Str is the member k when it is a string.
func (o *Object) Str(k string) (string, bool) {
	v, _ := o.Get(k)
	s, ok := v.(string)
	return s, ok
}

// Arr is the member k when it is an array.
func (o *Object) Arr(k string) ([]any, bool) {
	v, _ := o.Get(k)
	a, ok := v.([]any)
	return a, ok
}

// Num returns the text of a number member. A number that is not a plain non-negative integer fails to parse as one where it is used,
// which is how a float, an exponent or a negative number is refused.
func (o *Object) Num(k string) (string, bool) {
	v, _ := o.Get(k)
	n, ok := v.(json.Number)
	return string(n), ok
}

// ParseObject reads bytes as one JSON object, and nothing after it. Bytes that are not UTF-8 are refused, as the Rust reader does;
// encoding/json would replace them. A number too large for a 64-bit float (1e400) is refused, as the Rust reader does; encoding/json
// with UseNumber would keep its text.
func ParseObject(b []byte) (*Object, bool) {
	if !utf8.Valid(b) || loneSurrogate(b) {
		return nil, false
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	v, err := readAt(d, 0)
	if err != nil {
		return nil, false
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return nil, false
	}
	o, ok := v.(*Object)
	return o, ok
}

// loneSurrogate reports whether the JSON text has a \u escape of a surrogate that is not half of a pair. The Rust reader refuses it;
// encoding/json would read it as U+FFFD, and the two would then disagree about a document.
func loneSurrogate(b []byte) bool {
	hex4 := func(i int) (rune, bool) {
		if i+6 > len(b) || b[i] != '\\' || b[i+1] != 'u' {
			return 0, false
		}
		var r rune
		for _, c := range b[i+2 : i+6] {
			switch {
			case c >= '0' && c <= '9':
				r = r<<4 | rune(c-'0')
			case c >= 'a' && c <= 'f':
				r = r<<4 | rune(c-'a'+10)
			case c >= 'A' && c <= 'F':
				r = r<<4 | rune(c-'A'+10)
			default:
				return 0, false
			}
		}
		return r, true
	}
	for i := 0; i < len(b); i++ {
		if b[i] != '\\' {
			continue
		}
		if i+1 < len(b) && b[i+1] == 'u' {
			r, ok := hex4(i)
			switch {
			case ok && r >= 0xD800 && r <= 0xDBFF:
				low, ok2 := hex4(i + 6)
				if !ok2 || low < 0xDC00 || low > 0xDFFF {
					return true
				}
				i += 11
			case ok && r >= 0xDC00 && r <= 0xDFFF:
				return true
			default:
				i += 5
			}
			continue
		}
		i++ // the escaped character: \\ and \" are skipped as a pair
	}
	return false
}

// finite reports whether a number is one a 64-bit float holds: one whose magnitude rounds to infinity (1e400, an integer of 400
// digits) is refused, as the Rust reader refuses it, and one that rounds to zero (1e-400) is read, as there. The text is kept as
// it is; only its range is checked.
func finite(n json.Number) bool {
	f, err := strconv.ParseFloat(string(n), 64)
	return err == nil || !math.IsInf(f, 0)
}

func readAt(d *json.Decoder, depth int) (any, error) {
	if depth > MaxDepth {
		return nil, errors.New("too deep")
	}
	t, err := d.Token()
	if err != nil {
		return nil, err
	}
	if n, isNum := t.(json.Number); isNum && !finite(n) {
		return nil, errors.New("a number too large to hold")
	}
	delim, isDelim := t.(json.Delim)
	if !isDelim {
		return t, nil // string, json.Number, bool or nil
	}
	switch delim {
	case '{':
		o := &Object{}
		seen := map[string]struct{}{}
		for d.More() {
			kt, err := d.Token()
			if err != nil {
				return nil, err
			}
			k, ok := kt.(string)
			if !ok {
				return nil, errors.New("key")
			}
			if _, dup := seen[k]; dup {
				return nil, errors.New("duplicate key")
			}
			seen[k] = struct{}{}
			v, err := readAt(d, depth+1)
			if err != nil {
				return nil, err
			}
			o.Keys = append(o.Keys, k)
			o.Values = append(o.Values, v)
		}
		if _, err := d.Token(); err != nil {
			return nil, err
		}
		return o, nil
	case '[':
		a := []any{}
		for d.More() {
			v, err := readAt(d, depth+1)
			if err != nil {
				return nil, err
			}
			a = append(a, v)
		}
		if _, err := d.Token(); err != nil {
			return nil, err
		}
		return a, nil
	}
	return nil, errors.New("unexpected delimiter")
}
