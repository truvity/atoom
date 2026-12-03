package main

import (
	"archive/zip"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestTheLayoutLambdaExpects(t *testing.T) {
	exe := []byte("\x7fELF not really an executable")
	when := time.Unix(1_764_720_000, 0)
	var buf bytes.Buffer
	if err := Write(&buf, "atoom-store-memory", exe, when); err != nil {
		t.Fatal(err)
	}
	r, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.File) != 1 || r.Comment != "" {
		t.Fatalf("%d entries, comment %q: want exactly one, no comment", len(r.File), r.Comment)
	}
	f := r.File[0]
	if f.Name != "extensions/atoom-store-memory" {
		t.Fatalf("the entry is %q", f.Name)
	}
	if m := f.Mode(); !m.IsRegular() || m.Perm() != 0o755 {
		t.Fatalf("the mode is %v, want a regular file 0755", m)
	}
	if f.CreatorVersion>>8 != 3 {
		t.Fatalf("made by %d, want 3 (Unix), or the mode is not read", f.CreatorVersion>>8)
	}
	if !f.Modified.Equal(when) {
		t.Fatalf("the time is %v, want %v", f.Modified, when)
	}
	rc, err := f.Open()
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, exe) {
		t.Fatal("the entry is not the executable, byte for byte")
	}
}

func TestTheSameInputGivesTheSameBytes(t *testing.T) {
	exe := bytes.Repeat([]byte("atoom"), 10_000)
	var a, b bytes.Buffer
	when := time.Unix(1_764_720_000, 0)
	if err := Write(&a, "atoom-x", exe, when); err != nil {
		t.Fatal(err)
	}
	if err := Write(&b, "atoom-x", exe, when.In(time.FixedZone("elsewhere", 5*3600))); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.Bytes(), b.Bytes()) {
		t.Fatal("two zips of the same executable and time differ (the time zone of the build leaks in)")
	}
	var c bytes.Buffer
	if err := Write(&c, "atoom-x", exe, when.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a.Bytes(), c.Bytes()) {
		t.Fatal("the time is not in the zip")
	}
}

func TestRefusals(t *testing.T) {
	for _, name := range []string{"", "a/b", ".", "..", `a\b`} {
		if err := Write(io.Discard, name, []byte("x"), time.Unix(0, 0)); err == nil {
			t.Errorf("the name %q was taken", name)
		}
	}
	if err := Write(io.Discard, "atoom-x", nil, time.Unix(0, 0)); err == nil {
		t.Error("an empty executable was taken")
	}
}

func TestTheCommand(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "atoom-x")
	if err := os.WriteFile(exe, []byte("bin"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "x.zip")
	if code := run([]string{"-name", "atoom-x", "-mtime", "1764720000", "-o", out, exe}, io.Discard); code != 0 {
		t.Fatalf("status %d", code)
	}
	if _, err := zip.OpenReader(out); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"-name", "atoom-x", "-o", out, exe}, io.Discard); code != 2 {
		t.Fatalf("no -mtime: status %d, want 2", code)
	}
}
