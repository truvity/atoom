package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"nope"},
		{"serve"},
		{"serve", "--socket", "/tmp/x", "extra"},
		{"serve", "--socket", "/tmp/x", "--changelog-retention", "169h"},
		{"serve", "--socket", "/tmp/x", "--sweep-interval", "0s"},
		{"serve", "--socket", "/tmp/x", "--schema", "Bad-Name"},
		{"serve", "--socket", "/tmp/x", "--port", "70000"},
		{"check", "--schema", "pg_x"},
		{"schema", "--schema", "9x"},
		{"schema", "--epoch", "-1"},
	} {
		var out, errOut bytes.Buffer
		if code := run(args, &out, &errOut); code != 2 {
			t.Errorf("%v: exit %d, want 2 (%s)", args, code, errOut.String())
		}
	}
}

func TestVersion(t *testing.T) {
	for _, a := range []string{"version", "--version"} {
		var out bytes.Buffer
		if code := run([]string{a}, &out, &bytes.Buffer{}); code != 0 || strings.TrimSpace(out.String()) == "" {
			t.Errorf("%s: exit %d, %q", a, code, out.String())
		}
	}
}

func TestSchemaPrintsTheSQL(t *testing.T) {
	var out bytes.Buffer
	if code := run([]string{"schema", "--schema", "store_durable", "--epoch", "5"}, &out, &bytes.Buffer{}); code != 0 {
		t.Fatalf("exit %d", code)
	}
	sql := out.String()
	for _, want := range []string{"BEGIN;", `CREATE SCHEMA IF NOT EXISTS "store_durable"`, `"store_durable".items`, "VALUES (1, 1, 5, 1, 0)", "COMMIT;"} {
		if !strings.Contains(sql, want) {
			t.Errorf("the SQL holds no %q", want)
		}
	}
}

// A server that is not there: check says so with exit 3, and its error holds no password of the connection string.
func TestCheckOfAServerThatIsNotThere(t *testing.T) {
	var errOut bytes.Buffer
	code := run([]string{"check", "--dsn", "host=127.0.0.1 port=1 user=u password=s3cret dbname=d sslmode=disable connect_timeout=2"}, &bytes.Buffer{}, &errOut)
	if code != 3 {
		t.Fatalf("exit %d, want 3: %s", code, errOut.String())
	}
	if strings.Contains(errOut.String(), "s3cret") {
		t.Fatalf("the error holds the password: %s", errOut.String())
	}
}
