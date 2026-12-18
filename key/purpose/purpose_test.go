package purpose

import (
	"errors"
	"strings"
	"testing"
)

func TestAGoodDeclarationIsKept(t *testing.T) {
	s, err := New([]Declaration{
		{Name: "client-assertion", Algorithm: ES256, Operations: []Operation{Sign}},
		{Name: "identity-header", Algorithm: ES384, Operations: []Operation{Sign}},
		{Name: "agree", Algorithm: ECDHP384, Operations: []Operation{Agree}},
		{Name: "only-made", Algorithm: ES384},
	})
	if err != nil {
		t.Fatal(err)
	}
	if s.Len() != 4 || strings.Join(s.Names(), ",") != "agree,client-assertion,identity-header,only-made" {
		t.Fatalf("names: %v", s.Names())
	}
	d, ok := s.Lookup("client-assertion")
	if !ok || !d.Allows(Sign) || d.Allows(Agree) || d.Algorithm != ES256 {
		t.Fatalf("lookup: %+v %v", d, ok)
	}
	if d, _ := s.Lookup("only-made"); d.Allows(Sign) {
		t.Fatal("a purpose with no operation allows sign")
	}
	if _, ok := s.Lookup("other"); ok {
		t.Fatal("an undeclared name was found")
	}
	if _, ok := (*Set)(nil).Lookup("x"); ok {
		t.Fatal("a nil set holds a purpose")
	}
	infos := s.Infos()
	if len(infos) != 4 || infos[0].GetName() != "client-assertion" || infos[0].GetOperations()[0] != "sign" || len(infos[3].GetOperations()) != 0 {
		t.Fatalf("infos: %v", infos)
	}
	// The list is a copy.
	l := s.List()
	l[0].Operations[0] = Agree
	if d, _ := s.Lookup("client-assertion"); !d.Allows(Sign) {
		t.Fatal("List returned the set's own operations")
	}
}

// A ROOT purpose allows encrypt and decrypt, one of them or both, or none; the signing and agreement operations are refused on it, and
// encrypt and decrypt on every other algorithm.
func TestARootPurposeAllowsEncryptAndDecryptOnly(t *testing.T) {
	s, err := New([]Declaration{
		{Name: "minter", Algorithm: ROOT, Operations: []Operation{Encrypt}},
		{Name: "server", Algorithm: ROOT, Operations: []Operation{Decrypt}},
		{Name: "both", Algorithm: ROOT, Operations: []Operation{Decrypt, Encrypt}},
		{Name: "found-only", Algorithm: ROOT},
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string][2]bool{"minter": {true, false}, "server": {false, true}, "both": {true, true}, "found-only": {false, false}} {
		d, _ := s.Lookup(name)
		if d.Allows(Encrypt) != want[0] || d.Allows(Decrypt) != want[1] || d.Allows(Sign) || d.Allows(Agree) {
			t.Errorf("%s allows %v", name, d.Operations)
		}
	}
	if infos := s.Infos(); infos[0].GetAlgorithm() != "ROOT" || infos[0].GetOperations()[0] != "encrypt" {
		t.Fatalf("infos: %v", infos)
	}
	_, err = New([]Declaration{
		{Name: "root-signs", Algorithm: ROOT, Operations: []Operation{Sign}},
		{Name: "root-agrees", Algorithm: ROOT, Operations: []Operation{Agree}},
		{Name: "root-twice", Algorithm: ROOT, Operations: []Operation{Encrypt, Encrypt}},
		{Name: "es-encrypts", Algorithm: ES256, Operations: []Operation{Encrypt}},
		{Name: "es-decrypts", Algorithm: ES384, Operations: []Operation{Decrypt}},
		{Name: "rs-encrypts", Algorithm: RS256, Operations: []Operation{Encrypt}},
		{Name: "agree-decrypts", Algorithm: ECDHP384, Operations: []Operation{Decrypt}},
	})
	var pe *Error
	if !errors.As(err, &pe) || len(pe.Problems) != 7 {
		t.Fatalf("err = %v", err)
	}
	for _, want := range []string{
		"purposes[0].operations[0]: the algorithm cannot do it (it allows encrypt and decrypt)", "purposes[1].operations[0]: the algorithm cannot do it",
		"purposes[2].operations[1]: listed twice", "purposes[3].operations[0]: the algorithm cannot do it (it allows sign)",
		"purposes[4].operations[0]", "purposes[5].operations[0]", "purposes[6].operations[0]: the algorithm cannot do it (it allows agree)",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("no %q in: %s", want, err)
		}
	}
	// The JSON form takes the words.
	if _, err := Parse(strings.NewReader(`{"purposes":[{"name":"root","algorithm":"ROOT","operations":["encrypt","decrypt"]}]}`)); err != nil {
		t.Fatalf("the JSON form of a root purpose: %v", err)
	}
}

func TestEveryProblemIsCollectedWithoutAValue(t *testing.T) {
	_, err := New([]Declaration{
		{Name: "Bad_Name", Algorithm: ES384, Operations: []Operation{Sign}},
		{Name: "dup", Algorithm: ES384},
		{Name: "dup", Algorithm: ES256},
		{Name: "no-alg", Algorithm: "PS256"},
		{Name: "twice", Algorithm: ES384, Operations: []Operation{Sign, Sign}},
		{Name: "wrong-op", Algorithm: ES384, Operations: []Operation{Agree}},
		{Name: "wrong-op-2", Algorithm: ECDHP384, Operations: []Operation{Sign}},
		{Name: "-lead", Algorithm: ES384},
		{Name: "", Algorithm: ES384},
		{Name: strings.Repeat("a", 65), Algorithm: ES384},
	})
	var pe *Error
	if !errors.As(err, &pe) {
		t.Fatalf("err = %v", err)
	}
	got := err.Error()
	for _, want := range []string{
		"purposes[0].name: not a name", "purposes[2].name: declared twice", "purposes[3].algorithm: not ES384",
		"purposes[4].operations[1]: listed twice", "purposes[5].operations[0]: the algorithm cannot do it",
		"purposes[6].operations[0]: the algorithm cannot do it", "purposes[7].name", "purposes[8].name", "purposes[9].name",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in: %s", want, got)
		}
	}
	if strings.Contains(got, "Bad_Name") || strings.Contains(got, "no-alg") {
		t.Errorf("the refusal repeats a value: %s", got)
	}
	if _, err := New(nil); !errors.Is(err, ErrNone) {
		t.Errorf("an empty declaration: %v", err)
	}
	many := make([]Declaration, MaxPurposes+1)
	for i := range many {
		many[i] = Declaration{Name: "p" + strings.Repeat("a", i%5) + string(rune('a'+i%26)) + string(rune('a'+i/26%26)) + string(rune('a'+i/676)), Algorithm: ES384}
	}
	if _, err := New(many); err == nil || !strings.Contains(err.Error(), "more than 256") {
		t.Errorf("too many: %v", err)
	}
}

func TestTheJSONFormRoundTripsAndRefusesWhatItDoesNotKnow(t *testing.T) {
	const good = `{"purposes":[{"name":"a","algorithm":"ES256","operations":["sign"],"slot":"90"},{"name":"b","algorithm":"ECDH-P384","operations":["agree"]}]}`
	s, err := Parse(strings.NewReader(good))
	if err != nil {
		t.Fatal(err)
	}
	if d, _ := s.Lookup("a"); d.Slot != "90" {
		t.Fatalf("slot: %+v", d)
	}
	raw, err := Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	again, err := Parse(strings.NewReader(string(raw)))
	if err != nil || again.Len() != 2 {
		t.Fatalf("round trip: %v", err)
	}
	for name, in := range map[string]string{
		"empty":         ``,
		"syntax":        `{"purposes":`,
		"unknown field": `{"purposes":[{"name":"a","algorithm":"ES256","operation":["sign"]}]}`,
		"unknown top":   `{"purposes":[{"name":"a","algorithm":"ES256"}],"extra":1}`,
		"two documents": good + good,
		"wrong type":    `{"purposes":[{"name":5,"algorithm":"ES256"}]}`,
		"no purposes":   `{"purposes":[]}`,
		"a bad purpose": `{"purposes":[{"name":"A","algorithm":"ES256"}]}`,
	} {
		if _, err := Parse(strings.NewReader(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Parse(strings.NewReader(`{"purposes":[],"x":"` + strings.Repeat("a", MaxFile) + `"}`)); err == nil || !strings.Contains(err.Error(), "larger") {
		t.Errorf("an oversize file: %v", err)
	}
}

// The file is read under the strict profile of a configuration document (record 0058): one object, no member twice at any depth,
// nothing after the object, valid UTF-8 and no lone surrogate; and a member's name matches exactly. A file that a reviewer reads as one
// declaration and a driver as another is refused, with a path and a word and never a value.
func TestTheFileIsReadUnderTheStrictProfile(t *testing.T) {
	const good = `{"purposes":[{"name":"a","algorithm":"ES256","operations":["sign"],"slot":"90"}]}`
	const u = "\\" + "u" // the start of a JSON \u escape, spelt in two parts
	for name, in := range map[string]string{
		"the plain form":           good,
		"a final newline":          good + "\n",
		"white space around":       " \t\r\n" + good + " \n\n",
		"an escaped member name":   `{"purposes":[{"n` + u + `0061me":"a","algorithm":"ES256","operations":["sign"]}]}`,
		"no operations":            `{"purposes":[{"name":"a","algorithm":"ES256","operations":[]}]}`,
		"operations left out":      `{"purposes":[{"name":"a","algorithm":"ES256"}]}`,
		"the card fields":          `{"purposes":[{"name":"a","algorithm":"ES384","operations":["sign"],"slot":"9a","pin_policy":"always","touch_policy":"never"}]}`,
		"an escaped value":         `{"purposes":[{"name":"` + u + `0061","algorithm":"ES256","operations":["sign"]}]}`,
		"a surrogate pair in slot": `{"purposes":[{"name":"a","algorithm":"ES256","slot":"` + u + `d83d` + u + `de00"}]}`,
		"members in another order": `{"purposes":[{"operations":["sign"],"algorithm":"ES256","name":"a"}]}`,
		"an indented file":         "{\n  \"purposes\": [\n    {\n      \"name\": \"a\",\n      \"algorithm\": \"ES256\",\n      \"operations\": [\n        \"sign\"\n      ]\n    }\n  ]\n}\n",
	} {
		if _, err := Parse(strings.NewReader(in)); err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
	}
	for name, in := range map[string]string{
		"operations twice, the second allows sign": `{"purposes":[{"name":"a","algorithm":"ES256","operations":[],"operations":["sign"]}]}`,
		"a member in another case":                 `{"purposes":[{"name":"a","algorithm":"ES256","operations":[],"Operations":["sign"]}]}`,
		"only a member in another case":            `{"purposes":[{"name":"a","algorithm":"ES256","OPERATIONS":["sign"]}]}`,
		"purposes in another case":                 `{"Purposes":[{"name":"a","algorithm":"ES256","operations":["sign"]}]}`,
		"purposes twice":                           `{"purposes":[],"purposes":[{"name":"a","algorithm":"ES256","operations":["sign"]}]}`,
		"name twice":                               `{"purposes":[{"name":"a","name":"b","algorithm":"ES256"}]}`,
		"name twice, once escaped":                 `{"purposes":[{"name":"a","n` + u + `0061me":"b","algorithm":"ES256"}]}`,
		"slot twice":                               `{"purposes":[{"name":"a","algorithm":"ES256","slot":"90","slot":"91"}]}`,
		"a trailing ]":                             good + "]",
		"a trailing }":                             good + "}",
		"a trailing ] after a newline":             good + "\n]\n",
		"bytes that are not UTF-8":                 `{"purposes":[{"name":"a","algorithm":"ES256","slot":"9` + "\xff" + `"}]}`,
		"a lone surrogate":                         `{"purposes":[{"name":"a","algorithm":"ES256","slot":"\ud800"}]}`,
		"null":                                     `null`,
		"an array":                                 `[` + good + `]`,
	} {
		_, err := Parse(strings.NewReader(in))
		var pe *Error
		if !errors.As(err, &pe) {
			t.Errorf("%s: accepted or not a refusal: %v", name, err)
			continue
		}
		if strings.Contains(err.Error(), "Operations") || strings.Contains(err.Error(), "Purposes") || strings.Contains(err.Error(), "OPERATIONS") {
			t.Errorf("%s: the refusal repeats a name of the file: %v", name, err)
		}
	}
	for in, want := range map[string]string{
		`{"purposes":[{"name":"a","algorithm":"ES256","Operations":["sign"]}]}`: "purposes[0]: a member that is not",
		`{"Purposes":[{"name":"a","algorithm":"ES256"}]}`:                       "file: a member that is not purposes",
		good + "]": "file: not a declaration of purposes",
		`{"purposes":[{"name":"a","algorithm":"ES256","operations":[],"operations":["sign"]}]}`: "a member twice",
	} {
		if _, err := Parse(strings.NewReader(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: want %q, got %v", in, want, err)
		}
	}
}

// The reference is sluis's eleven purposes with the algorithm each had in the closed lists, and it is a valid declaration.
func TestTheReferenceIsSluisAsItWas(t *testing.T) {
	s, err := New(Reference())
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"wrapping": ECDHP384, "token-signing": ES384, "audit-log": ES256, "pin-release": ES384, "workload-issuer": ES384,
		"x509-intermediate": ES384, "ssh-user": ES384, "ssh-host": ES384, "issuance-log": ES384, "release-signing": ES384,
		"token-signing-rs256": RS256,
	}
	if s.Len() != len(want) {
		t.Fatalf("%d purposes", s.Len())
	}
	for name, alg := range want {
		d, ok := s.Lookup(name)
		if !ok || d.Algorithm != alg {
			t.Errorf("%s: %+v %v", name, d, ok)
		}
		if alg == ECDHP384 != d.Allows(Agree) || alg != ECDHP384 != d.Allows(Sign) {
			t.Errorf("%s: operations %v", name, d.Operations)
		}
	}
	a, b := Reference(), Reference()
	a[0].Name = "changed"
	if b[0].Name == "changed" {
		t.Error("Reference shares its slice")
	}
}

func TestDigestLen(t *testing.T) {
	for alg, n := range map[string]int{ES384: 48, ES256: 32, RS256: 32, ECDHP384: 0, "x": 0} {
		if DigestLen(alg) != n {
			t.Errorf("%s: %d", alg, DigestLen(alg))
		}
	}
}

func TestTheCardPoliciesAreHeldToTheirWords(t *testing.T) {
	good := []Declaration{
		{Name: "a", Algorithm: ES384, Operations: []Operation{Sign}, Slot: "90", PINPolicy: PolicyAlways, TouchPolicy: PolicyAlways},
		{Name: "b", Algorithm: ES256, Operations: []Operation{Sign}, Slot: "91", PINPolicy: PolicyNever, TouchPolicy: PolicyNever},
		{Name: "c", Algorithm: ES256, Operations: []Operation{Sign}, Slot: "92", PINPolicy: PolicyOnce},
		{Name: "d", Algorithm: ES256, Operations: []Operation{Sign}},
	}
	s, err := New(good)
	if err != nil {
		t.Fatal(err)
	}
	if d, _ := s.Lookup("a"); d.PINPolicy != PolicyAlways || d.TouchPolicy != PolicyAlways {
		t.Errorf("policies not kept: %+v", d)
	}
	for _, bad := range []Declaration{
		{Name: "a", Algorithm: ES384, PINPolicy: "sometimes"},
		{Name: "a", Algorithm: ES384, PINPolicy: "Always"},
		{Name: "a", Algorithm: ES384, TouchPolicy: "cached"},
		{Name: "a", Algorithm: ES384, TouchPolicy: PolicyOnce},
	} {
		_, err := New([]Declaration{bad})
		var pe *Error
		if !errors.As(err, &pe) {
			t.Fatalf("%+v: %v", bad, err)
		}
		if strings.Contains(err.Error(), "sometimes") || strings.Contains(err.Error(), "cached") || strings.Contains(err.Error(), "Always") {
			t.Errorf("the refusal repeats a value: %v", err)
		}
	}
	raw, err := Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	again, err := Parse(strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if d, _ := again.Lookup("a"); d.PINPolicy != PolicyAlways || d.TouchPolicy != PolicyAlways {
		t.Errorf("the JSON form lost the policies: %s", raw)
	}
	if !strings.Contains(string(raw), `"pin_policy": "always"`) || strings.Contains(string(raw), `"pin_policy": ""`) {
		t.Errorf("the JSON form: %s", raw)
	}
}
