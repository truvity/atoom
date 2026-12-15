package jwks

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"time"
)

// strictObject reads one JSON object with no duplicate member and nothing after it.
func strictObject(b []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return nil, errors.New("not an object")
	}
	out := map[string]json.RawMessage{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := tok.(string)
		if !ok {
			return nil, errors.New("not a member name")
		}
		if _, dup := out[key]; dup {
			return nil, errors.New("a member twice")
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, err
		}
		out[key] = raw
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, errors.New("not an object")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("something after the object")
	}
	return out, nil
}

// stringOf reads a member that is a JSON string; ok is false when the member is absent, and err set when it is not a string.
func stringOf(m map[string]json.RawMessage, key string) (s string, ok bool, err error) {
	raw, ok := m[key]
	if !ok {
		return "", false, nil
	}
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", true, err
	}
	return s, true, nil
}

// numericDate reads a NumericDate member; ok is false when it is absent.
func numericDate(m map[string]json.RawMessage, key string) (t time.Time, ok bool, err error) {
	raw, ok := m[key]
	if !ok {
		return time.Time{}, false, nil
	}
	var n json.Number
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&n); err != nil {
		return time.Time{}, true, err
	}
	f, err := n.Float64()
	if err != nil || math.IsNaN(f) || f < 0 || f > 1e11 {
		return time.Time{}, true, errors.New("not a date")
	}
	sec, frac := math.Modf(f)
	return time.Unix(int64(sec), int64(frac*1e9)), true, nil
}

// audiences reads aud, a string or an array of strings; ok is false when it is absent or of another shape.
func audiences(raw json.RawMessage) (list []string, ok bool) {
	if raw == nil {
		return nil, false
	}
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return []string{one}, true
	}
	var many []string
	if json.Unmarshal(raw, &many) != nil || many == nil {
		return nil, false
	}
	return many, true
}

// audienceMatches applies the rule to the token's aud against the accepted audiences.
func audienceMatches(have, accepted []string, rule AudienceRule) bool {
	if len(have) == 0 {
		return false
	}
	if rule == AudienceExact && len(have) != 1 {
		return false
	}
	for _, h := range have {
		for _, a := range accepted {
			if h == a {
				return true
			}
		}
	}
	return false
}

// header is the checked JOSE header of a token.
type header struct {
	alg Algorithm
	kid string
	typ string
}

// parseHeader checks the header's shape: one strict object, none of the forbidden members, a known alg, a kid, a typ that is a
// string when present. The profile's allow-sets are checked by the caller.
func parseHeader(b []byte) (header, error) {
	h, err := strictObject(b)
	if err != nil {
		return header{}, ErrMalformed
	}
	for _, forbidden := range []string{"crit", "jku", "jwk", "x5u", "x5c"} {
		if _, ok := h[forbidden]; ok {
			return header{}, ErrMalformed
		}
	}
	alg, ok, err := stringOf(h, "alg")
	if err != nil || !ok {
		return header{}, ErrMalformed
	}
	kid, ok, err := stringOf(h, "kid")
	if err != nil || !ok || kid == "" {
		return header{}, ErrMalformed
	}
	typ, present, err := stringOf(h, "typ")
	if err != nil {
		return header{}, ErrMalformed
	}
	out := header{alg: Algorithm(alg), kid: kid, typ: typ}
	switch out.alg {
	case RS256, ES256, ES384:
	default:
		return header{}, ErrAlgorithm
	}
	if present && typ == "" {
		return header{}, ErrType
	}
	return out, nil
}
