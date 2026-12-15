package satoken

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

// strictObject reads one JSON object with no duplicate member and nothing after it: the rule of the nested claims that this profile
// reads itself (the package jwks applies it to the header and to the top level of the payload).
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

// identity reads the kubernetes.io claims of a verified payload into an Identity, and checks that sub agrees with them.
func identity(payload []byte) (Identity, error) {
	c, err := strictObject(payload)
	if err != nil {
		return Identity{}, ErrMalformed
	}
	var id Identity
	if err := kubernetesClaims(c, &id); err != nil {
		return Identity{}, err
	}
	sub, _, err := stringOf(c, "sub")
	if err != nil || sub != "system:serviceaccount:"+id.Namespace+":"+id.ServiceAccount {
		return Identity{}, ErrClaims
	}
	return id, nil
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
