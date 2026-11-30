package satoken

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"time"
)

const (
	algRS256 = "RS256"
	algES256 = "ES256"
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

// parseHeader checks the header and returns its algorithm and kid.
func parseHeader(b []byte) (alg, kid string, err error) {
	h, err := strictObject(b)
	if err != nil {
		return "", "", ErrMalformed
	}
	for _, forbidden := range []string{"crit", "jku", "jwk", "x5u", "x5c"} {
		if _, ok := h[forbidden]; ok {
			return "", "", ErrMalformed
		}
	}
	alg, ok, err := stringOf(h, "alg")
	if err != nil || !ok || (alg != algRS256 && alg != algES256) {
		return "", "", ErrMalformed
	}
	kid, ok, err = stringOf(h, "kid")
	if err != nil || !ok || kid == "" {
		return "", "", ErrMalformed
	}
	if typ, ok, err := stringOf(h, "typ"); err != nil || (ok && typ != "JWT") {
		return "", "", ErrMalformed
	}
	return alg, kid, nil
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

// claims checks the claims in the order of record 0027 and returns the identity.
func (v *Verifier) claims(b []byte) (Identity, error) {
	c, err := strictObject(b)
	if err != nil {
		return Identity{}, ErrMalformed
	}
	if iss, _, err := stringOf(c, "iss"); err != nil || iss != v.o.Issuer {
		return Identity{}, ErrIssuer
	}
	if !hasAudience(c["aud"], v.o.Audience) {
		return Identity{}, ErrAudience
	}
	now, skew := v.o.Now(), v.o.Skew
	exp, okExp, errExp := numericDate(c, "exp")
	iat, okIat, errIat := numericDate(c, "iat")
	if !okExp || !okIat || errExp != nil || errIat != nil {
		return Identity{}, ErrClaims
	}
	if !now.Before(exp.Add(skew)) {
		return Identity{}, ErrExpired
	}
	if iat.After(now.Add(skew)) {
		return Identity{}, ErrNotYetValid
	}
	if exp.Sub(iat) > v.o.MaxLifetime {
		return Identity{}, ErrLifetime
	}
	if !exp.After(iat) {
		return Identity{}, ErrClaims
	}
	if nbf, ok, err := numericDate(c, "nbf"); err != nil {
		return Identity{}, ErrClaims
	} else if ok && nbf.After(now.Add(skew)) {
		return Identity{}, ErrNotYetValid
	}
	id := Identity{Issuer: v.o.Issuer, Expiry: exp}
	if err := kubernetesClaims(c, &id); err != nil {
		return Identity{}, err
	}
	sub, _, err := stringOf(c, "sub")
	if err != nil || sub != "system:serviceaccount:"+id.Namespace+":"+id.ServiceAccount {
		return Identity{}, ErrClaims
	}
	if jti, ok, err := stringOf(c, "jti"); err != nil {
		return Identity{}, ErrClaims
	} else if ok {
		id.TokenID = jti
	}
	return id, nil
}

// hasAudience reports whether aud, a string or an array of strings, holds want.
func hasAudience(raw json.RawMessage, want string) bool {
	if raw == nil {
		return false
	}
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return one == want
	}
	var many []string
	if json.Unmarshal(raw, &many) != nil {
		return false
	}
	for _, a := range many {
		if a == want {
			return true
		}
	}
	return false
}

// kubernetesClaims reads kubernetes.io: the namespace, the ServiceAccount and the pod are required, the node is carried when present.
func kubernetesClaims(c map[string]json.RawMessage, id *Identity) error {
	raw, ok := c["kubernetes.io"]
	if !ok {
		return ErrClaims
	}
	k, err := strictObject(raw)
	if err != nil {
		return ErrClaims
	}
	ns, _, err := stringOf(k, "namespace")
	if err != nil || ns == "" {
		return ErrClaims
	}
	id.Namespace = ns
	ref := func(key string, required bool) (name, uid string, err error) {
		raw, ok := k[key]
		if !ok {
			if required {
				return "", "", ErrClaims
			}
			return "", "", nil
		}
		o, err := strictObject(raw)
		if err != nil {
			return "", "", ErrClaims
		}
		name, _, err1 := stringOf(o, "name")
		uid, _, err2 := stringOf(o, "uid")
		if err1 != nil || err2 != nil || name == "" || uid == "" {
			return "", "", ErrClaims
		}
		return name, uid, nil
	}
	if id.ServiceAccount, id.ServiceAccountUID, err = ref("serviceaccount", true); err != nil {
		return err
	}
	if id.Pod, id.PodUID, err = ref("pod", true); err != nil {
		return err
	}
	if id.Node, id.NodeUID, err = ref("node", false); err != nil {
		return err
	}
	return nil
}
