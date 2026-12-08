package driver

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

// Decode reads settings into a value of type T, strictly: a key that T does not have is an error that names it (record 0037, rule 2), a
// value of the wrong type is an error, and nil settings give the zero T. T is the settings type of a driver, with `json` tags for the
// keys; a driver's Open calls it first. The keys are the ones the tags name, and a host that keeps its configuration in another format
// converts it to JSON-like values (maps, lists, strings, numbers, booleans) before it passes them.
func Decode[T any](s Settings) (T, error) {
	var out T
	if len(s) == 0 {
		return out, nil
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return out, fail(ErrSettings, err, "settings refused")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		return out, fail(ErrSettings, err, "settings refused")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return out, fail(ErrSettings, nil, "settings refused")
	}
	return out, nil
}

// SettingsError is the error of an entry that finds its settings wrong after they decoded: a required key missing, a value out of range.
// It wraps [ErrSettings], as the error of [Decode] does, so that the registry and the host tell it from a driver that did not open.
func SettingsError(format string, args ...any) error {
	return fail(ErrSettings, nil, "settings refused: "+format, args...)
}
