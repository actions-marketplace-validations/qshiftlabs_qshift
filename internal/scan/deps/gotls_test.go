package deps

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/qshiftlabs/qshift/internal/model"
	"github.com/qshiftlabs/qshift/internal/walk"
)

func scanGoTLS(t *testing.T, files map[string]string, extra ...model.Finding) []string {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	list, err := walk.List(root, walk.Options{})
	if err != nil {
		t.Fatal(err)
	}
	fs, _, err := ScanFiles(list, nil, Options{})
	if err != nil {
		t.Fatal(err)
	}
	fs = MarkGoTLSDefault(append(fs, extra...), list, nil)
	var got []string
	for _, f := range fs {
		if f.RuleID == GoTLSDefaultRule {
			if f.Level != model.LevelInfo || f.Algorithm != "X25519MLKEM768" || f.Via == "" {
				t.Errorf("note fields: %+v", f)
			}
			got = append(got, f.Location.Path+" "+f.Description[strings.LastIndex(f.Description, "("):])
		}
	}
	sort.Strings(got)
	return got
}

func TestMarkGoTLSDefault(t *testing.T) {
	t.Run("modules with and without TLS", func(t *testing.T) {
		got := scanGoTLS(t, map[string]string{
			"go.mod":            "module a\n\ngo 1.26.10\n",
			"node/host.go":      "package node\n\nimport libp2pquic \"github.com/libp2p/go-libp2p/p2p/transport/quic\"\n",
			"node/host_test.go": "package node\n\nimport \"crypto/tls\"\n",
			"tools/go.mod":      "module tools\n\ngo 1.25\n",
			"tools/gen.go":      "package main\n\nimport \"net/http\"\n\nfunc main() { http.Get(\"https://example.com\") }\n",
			"srv/go.mod":        "module srv\n\ngo 1.24\n",
			"srv/main.go":       "package main\n\nimport \"net/http\"\n\nfunc main() { http.ListenAndServeTLS(\":443\", \"c\", \"k\", nil) }\n",
			"old/go.mod":        "module old\n\ngo 1.22\n",
			"old/main.go":       "package main\n\nimport \"crypto/tls\"\n",
			"notests/go.mod":    "module notests\n\ngo 1.26\n",
			"notests/x_test.go": "package x\n\nimport \"crypto/tls\"\n",
		})
		want := []string{"go.mod (node/host.go).", "srv/go.mod (srv/main.go)."}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("got %v, want %v", got, want)
		}
	})
	t.Run("go:debug tlsmlkem=0 in the module's code", func(t *testing.T) {
		files := map[string]string{"go.mod": "module a\n\ngo 1.26\n", "main.go": "package main\n\nimport \"crypto/tls\"\n"}
		off := model.Finding{RuleID: GodebugRule, Location: model.Location{Path: "main.go", Line: 1}, Snippet: "//go:debug tlsmlkem=0"}
		if got := scanGoTLS(t, files, off); len(got) != 0 {
			t.Errorf("got %v", got)
		}
		secp := off
		secp.Snippet = "//go:debug tlssecpmlkem=0"
		if got := scanGoTLS(t, files, secp); len(got) != 1 {
			t.Errorf("tlssecpmlkem=0 leaves X25519MLKEM768 on, got %v", got)
		}
	})
}

func TestGoModHybridDefault(t *testing.T) {
	cases := []struct {
		src  string
		want string
	}{
		{"module m\n\ngo 1.26\n", "go-tls-hybrid-default:3"},
		{"module m\n\ngo 1.23\n", "go-mod-pq-tls-off:3"},
		{"module m\n\ngo 1.22\n\ngodebug tlsmlkem=1\n", "go-tls-hybrid-default:3"},
		{"module m\n\ngo 1.26\n\ngodebug tlsmlkem=0\n", "go-godebug-pq-off:5"},
		{"module m\n\ngo 1.26\n\ngodebug tlssecpmlkem=0\n", "go-godebug-pq-off:5,go-tls-hybrid-default:3"},
		{"module m\n\ngo 1.26\n\ngodebug default=go1.21\n", "go-mod-pq-tls-off:5"},
		{"module m\n", ""},
	}
	for _, c := range cases {
		f := &file{lines: splitLines([]byte(c.src))}
		parseGoMod(f, []byte(c.src))
		var got []string
		for _, x := range f.extra {
			got = append(got, x.RuleID+":"+strconv.Itoa(x.Location.Line))
		}
		if strings.Join(got, ",") != c.want {
			t.Errorf("%q: got %v, want %s", c.src, got, c.want)
		}
	}
}
