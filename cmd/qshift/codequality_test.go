package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPathBelowWorkdir(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(base, "svc", "api")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(base)
	cases := map[string]string{
		sub:                      "svc/api/",
		"svc":                    "svc/",
		"./svc/api":              "svc/api/",
		".":                      "",
		base:                     "",
		filepath.Dir(base):       "",
		filepath.Join(sub, ".."): "svc/",
	}
	for root, want := range cases {
		if got := pathBelowWorkdir(root); got != want {
			t.Errorf("pathBelowWorkdir(%q) = %q, want %q", root, got, want)
		}
	}
}
