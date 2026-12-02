package signed

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
)

// The vectors of the signed document: the same file the Rust crate (tests/vectors.rs) and the policy module run.

type signedVectors struct {
	Kind          string `json:"kind"`
	PublisherSets map[string][]struct {
		KID     string   `json:"kid"`
		SPKIDER string   `json:"spki_der"`
		CoSigns []string `json:"co_signs"`
	} `json:"publisher_sets"`
	Cases []struct {
		Name        string `json:"name"`
		Document    string `json:"document"`
		DocumentB64 string `json:"document_base64"`
		Publishers  string `json:"publishers"`
		RefusedStep int    `json:"refused_step"`
		Read        *struct {
			Seq     uint64 `json:"seq"`
			SHA384  string `json:"sha384"`
			Payload string `json:"payload"`
		} `json:"read"`
	} `json:"cases"`
	Sequence []struct {
		Name    string `json:"name"`
		InForce *held  `json:"in_force"`
		Doc     held   `json:"document"`
		Verdict string `json:"verdict"`
	} `json:"sequence"`
}

type held struct {
	Seq    uint64 `json:"seq"`
	SHA384 string `json:"sha384"`
}

func readJSON(t *testing.T, file string, into any) {
	t.Helper()
	raw, err := os.ReadFile(file) // #nosec G304 -- a test vector of this package
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, into); err != nil {
		t.Fatalf("%s: %v", file, err)
	}
}

func digest48(t *testing.T, h string) [48]byte {
	t.Helper()
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != 48 {
		t.Fatalf("not a SHA-384: %q", h)
	}
	return [48]byte(b)
}

func TestSignedDocumentVectors(t *testing.T) {
	var v signedVectors
	readJSON(t, "testdata/signed-document.json", &v)
	sets := map[string][]Publisher{}
	for name, ps := range v.PublisherSets {
		for _, p := range ps {
			der, err := base64.StdEncoding.DecodeString(p.SPKIDER)
			if err != nil {
				t.Fatal(err)
			}
			pub, err := PublisherFromSPKI(p.KID, der, p.CoSigns...)
			if err != nil {
				t.Fatal(err)
			}
			sets[name] = append(sets[name], pub)
		}
	}
	if len(v.Cases) < 60 {
		t.Fatalf("only %d cases", len(v.Cases))
	}
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			doc := []byte(c.Document)
			if c.DocumentB64 != "" {
				var err error
				if doc, err = base64.StdEncoding.DecodeString(c.DocumentB64); err != nil {
					t.Fatal(err)
				}
			}
			ps, ok := sets[c.Publishers]
			if !ok {
				t.Fatalf("no publisher set %q", c.Publishers)
			}
			got, err := VerifyDocument(doc, v.Kind, ps)
			if c.Read != nil {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				if got.Seq != c.Read.Seq || got.DigestHex() != c.Read.SHA384 || string(got.Payload) != c.Read.Payload {
					t.Fatalf("read seq %d sha384 %s payload %q", got.Seq, got.DigestHex(), got.Payload)
				}
				return
			}
			var r *Refused
			if !errors.As(err, &r) {
				t.Fatalf("want a refusal at step %d, got %v", c.RefusedStep, err)
			}
			if r.Step != c.RefusedStep {
				t.Fatalf("refused at step %d (%s), want step %d", r.Step, r.Rule, c.RefusedStep)
			}
		})
	}
	for _, c := range v.Sequence {
		t.Run("sequence/"+c.Name, func(t *testing.T) {
			doc := &Verified{Seq: c.Doc.Seq, Digest: digest48(t, c.Doc.SHA384)}
			var got Sequence
			if c.InForce == nil {
				got = Compare(false, 0, [48]byte{}, doc)
			} else {
				got = Compare(true, c.InForce.Seq, digest48(t, c.InForce.SHA384), doc)
			}
			if got.String() != c.Verdict {
				t.Fatalf("got %s, want %s", got, c.Verdict)
			}
		})
	}
}
