package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// weak on purpose: what fix must rewrite
const weakSite = "server {\n    ssl_protocols TLSv1 TLSv1.2;\n}\n"

func TestFixWriteNeedsGitOrBackup(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "etc", "site.conf")
	if err := os.MkdirAll(filepath.Dir(conf), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(conf, []byte(weakSite), 0o644); err != nil {
		t.Fatal(err)
	}
	etc := filepath.Dir(conf)
	var out, errb bytes.Buffer
	//not in git, no backup: refused, nothing changed
	if code := cmdFix([]string{etc, "--write"}, &out, &errb); code != exitError || !strings.Contains(errb.String(), "--backup") {
		t.Fatalf("code %d: %s", code, errb.String())
	}
	if b, _ := os.ReadFile(conf); string(b) != weakSite {
		t.Fatal("file changed without git or backup")
	}
	//a backup inside the fixed folder would be loaded by the server too
	errb.Reset()
	if code := cmdFix([]string{etc, "--write", "--backup", filepath.Join(etc, "bak")}, &out, &errb); code != exitError || !strings.Contains(errb.String(), "outside") {
		t.Fatalf("backup inside accepted: %d %s", code, errb.String())
	}
	//with a backup outside: the copy has the old text, the file the new one
	bak := filepath.Join(dir, "bak")
	errb.Reset()
	if code := cmdFix([]string{etc, "--write", "--backup", bak}, &out, &errb); code != exitOK {
		t.Fatalf("code %d: %s", code, errb.String())
	}
	if b, _ := os.ReadFile(filepath.Join(bak, "site.conf")); string(b) != weakSite {
		t.Fatalf("backup: %q", b)
	}
	if b, _ := os.ReadFile(conf); !strings.Contains(string(b), "TLSv1.2 TLSv1.3") {
		t.Fatalf("not fixed: %q", b)
	}
	//inside a git repository no backup is needed
	if err := os.WriteFile(conf, []byte(weakSite), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if code := cmdFix([]string{etc, "--write"}, &out, &errb); code != exitOK {
		t.Fatalf("in git: %d %s", code, errb.String())
	}
}

func TestFixGo(t *testing.T) {
	dir := t.TempDir()
	const code = "package a\n\nimport \"crypto/tls\"\n\nvar c = &tls.Config{MinVersion: tls.VersionTLS12, CurvePreferences: []tls.CurveID{tls.X25519}}\n"
	for name, text := range map[string]string{
		"new/go.mod": "module a\n\ngo 1.24\n", "new/pkg/a.go": code, "new/pkg/a_test.go": code,
		"old/go.mod": "module b\n\ngo 1.23\n", "old/b.go": code,
	} {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var out, errb bytes.Buffer
	if code := cmdFix([]string{dir}, &out, &errb); code != exitOK || strings.Contains(out.String(), ".go") {
		t.Fatalf("Go code touched without --go: %d %s %s", code, out.String(), errb.String())
	}
	out.Reset()
	if code := cmdFix([]string{dir, "--go", "--write", "--backup", t.TempDir()}, &out, &errb); code != exitOK {
		t.Fatalf("code %d: %s", code, errb.String())
	}
	for name, changed := range map[string]bool{"new/pkg/a.go": true, "new/pkg/a_test.go": false, "old/b.go": false} {
		b, _ := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name)))
		if strings.Contains(string(b), "{tls."+"X25519MLKEM768, tls.X25519}") != changed {
			t.Errorf("%s: %s", name, b)
		}
	}
	if !strings.Contains(out.String(), "needs go 1.24") {
		t.Errorf("no hint for the old module: %s", out.String())
	}
}
