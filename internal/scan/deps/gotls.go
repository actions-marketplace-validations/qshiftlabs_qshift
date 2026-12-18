package deps

import (
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/qshiftlabs/qshift/internal/model"
	"github.com/qshiftlabs/qshift/internal/scan/source"
	"github.com/qshiftlabs/qshift/internal/walk"
)

// goTLSUse is Go code that runs TLS: crypto/tls, QUIC, libp2p (TLS and QUIC transports), gRPC credentials or
// net/http's ServeTLS. A plain net/http client does not count: whether it ever talks HTTPS is not in the code.
var goTLSUse = regexp.MustCompile(`"(?:crypto/tls|github\.com/quic-go/quic-go|github\.com/libp2p/go-libp2p|google\.golang\.org/grpc/credentials)(?:/[^"]*)?"|\bListenAndServeTLS\s*\(|\.ServeTLS\s*\(`)

// MarkGoTLSDefault keeps the GoTLSDefaultRule note of a go.mod only when a non-test Go file of that module
// (not of a nested module) uses TLS, and names the first such file; without one the note goes. A
// //go:debug tlsmlkem=0 in the module's code (GodebugRule) also takes it away.
func MarkGoTLSDefault(fs []model.Finding, list []walk.File, onSkip func(string, error)) []model.Finding {
	mods := map[string]bool{}
	for _, f := range fs {
		if f.RuleID == GoTLSDefaultRule {
			mods[path.Dir(f.Location.Path)] = true
		}
	}
	if len(mods) == 0 {
		return fs
	}
	var all []string
	for _, f := range list {
		if path.Base(f.Rel) == "go.mod" {
			all = append(all, path.Dir(f.Rel))
		}
	}
	//longest first, so a file goes to its nearest module
	sort.Slice(all, func(i, j int) bool { return len(all[i]) > len(all[j]) })
	moduleOf := func(rel string) string {
		for _, m := range all {
			if m == "." || rel == m || strings.HasPrefix(rel, m+"/") {
				return m
			}
		}
		return ""
	}
	off := map[string]bool{}
	for _, f := range fs {
		if f.RuleID == GodebugRule && strings.HasSuffix(f.Location.Path, ".go") && goMlkemOff.MatchString(f.Snippet) {
			off[moduleOf(f.Location.Path)] = true
		}
	}
	var files []walk.File
	for _, f := range list {
		if strings.HasSuffix(f.Rel, ".go") && !source.IsTestPathIn(strings.TrimSuffix(f.Path, filepath.FromSlash(f.Rel)), f.Rel) && mods[moduleOf(f.Rel)] {
			files = append(files, f)
		}
	}
	first := map[string]string{}
	walk.Read(files, maxFileBytes, onSkip, func(f walk.File, content []byte) {
		m := moduleOf(f.Rel)
		if _, ok := first[m]; !ok && goTLSUse.Match(content) {
			first[m] = f.Rel
		}
	})
	out := fs[:0]
	for _, f := range fs {
		if f.RuleID == GoTLSDefaultRule {
			m := path.Dir(f.Location.Path)
			hit, ok := first[m]
			if !ok || off[m] {
				continue
			}
			f.Description += " The code uses TLS (" + hit + ")."
		}
		out = append(out, f)
	}
	return out
}
