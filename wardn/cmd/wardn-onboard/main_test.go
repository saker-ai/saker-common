package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/saker-ai/saker-common/wardn"
)

func TestPrivateFilesAndNoOverwrite(t *testing.T) {
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	p := filepath.Join(dir, "config.json")
	cfg := wardn.Config{Issuer: "https://wardn.example/identity", ClientID: "fixture", ClientSecret: "private-fixture-secret"}
	if e := writeConfig(p, cfg); e != nil {
		t.Fatal(e)
	}
	st, e := os.Stat(p)
	if e != nil || st.Mode().Perm() != 0600 {
		t.Fatal("private mode", e)
	}
	raw, e := readFile(p, true)
	if e != nil {
		t.Fatal(e)
	}
	var r runtimeFile
	if e = decode(raw, &r, false); e != nil || r.ClientSecret != cfg.ClientSecret {
		t.Fatal("config readback", e)
	}
	if e = writeConfig(p, wardn.Config{ClientSecret: "different"}); e == nil {
		t.Fatal("overwrote secret")
	}
	if after, _ := os.ReadFile(p); !bytes.Equal(raw, after) {
		t.Fatal("original file changed")
	}
	if e = os.Chmod(p, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e = readFile(p, true); e == nil {
		t.Fatal("permissive secret accepted")
	}
	link := filepath.Join(dir, "link")
	if e = os.Symlink(p, link); e == nil {
		if _, e = readFile(link, true); e == nil {
			t.Fatal("symlink read")
		}
		if e = writeConfig(link, cfg); e == nil {
			t.Fatal("symlink write")
		}
	}
}
func TestCLIRejectsAmbiguousFlagsAndUnsafeOutput(t *testing.T) {
	var out, errout bytes.Buffer
	if e := run([]string{"--spec", "never-read", "--repair-provider-origin"}, &out, &errout); e == nil || !strings.Contains(e.Error(), "requires --apply") {
		t.Fatal(e)
	}
	if out.Len() != 0 {
		t.Fatal("unexpected report")
	}
	dir := t.TempDir()
	if e := os.Chmod(dir, 0755); e != nil {
		t.Fatal(e)
	}
	if e := checkOutput(filepath.Join(dir, "config")); e == nil {
		t.Fatal("public parent accepted")
	}
}
