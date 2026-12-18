package codequality

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/qshiftlabs/qshift/internal/model"
)

func TestWrite(t *testing.T) {
	res := &model.ScanResult{Findings: []model.Finding{
		{RuleID: "go-rsa-keygen", Algorithm: "RSA", KeySize: 2048, Level: model.LevelCritical, Description: "RSA key generation", Fix: "Use ML-KEM",
			Location: model.Location{Path: "cmd/a.go", Line: 12}, Snippet: "rsa.GenerateKey(r, 2048)"},
		{RuleID: "go-rsa-keygen", Algorithm: "RSA", Level: model.LevelCritical, WaitingOn: "go library", Description: "RSA in a library",
			Location: model.Location{Path: "cmd/b.go", Line: 3}, Snippet: "x"},
		{RuleID: "py-md5", Algorithm: "MD5", Level: model.LevelHigh, Description: "MD5", Location: model.Location{Path: "a.py"}},
		{RuleID: "go-aes", Algorithm: "AES", Level: model.LevelOK, Location: model.Location{Path: "c.go", Line: 1}},
		{RuleID: "py-sha1", Algorithm: "SHA-1", Level: model.LevelMedium, Suppressed: true, Location: model.Location{Path: "d.py", Line: 1}},
		{RuleID: "tls-old-version", Algorithm: "TLS 1.0", Level: model.LevelHigh, Location: model.Location{Endpoint: "tls://x:443"}},
	}}
	var b bytes.Buffer
	if err := Write(&b, res, "svc/"); err != nil {
		t.Fatal(err)
	}
	var got []issue
	if err := json.Unmarshal(b.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("%d issues, want 3 (no ok, suppressed or server findings): %s", len(got), b.String())
	}
	want := []struct {
		path, sev string
		line      int
	}{{"svc/cmd/a.go", "critical", 12}, {"svc/cmd/b.go", "info", 3}, {"svc/a.py", "major", 1}}
	seen := map[string]bool{}
	for i, w := range want {
		g := got[i]
		if g.Location.Path != w.path || g.Severity != w.sev || g.Location.Lines.Begin != w.line || g.Type != "issue" || g.Fingerprint == "" || seen[g.Fingerprint] {
			t.Errorf("issue %d: %+v", i, g)
		}
		seen[g.Fingerprint] = true
	}
	if got[0].CheckName != "qshift/go-rsa-keygen" || got[0].Description != "RSA (2048 bit): RSA key generation. Fix: Use ML-KEM" {
		t.Errorf("first issue %+v", got[0])
	}
	//the same finding on another line keeps its fingerprint, so GitLab does not see it as new
	res.Findings[0].Location.Line = 40
	var b2 bytes.Buffer
	Write(&b2, res, "svc/")
	var moved []issue
	json.Unmarshal(b2.Bytes(), &moved)
	if moved[0].Fingerprint != got[0].Fingerprint {
		t.Error("fingerprint moved with the line")
	}
	var empty bytes.Buffer
	Write(&empty, &model.ScanResult{}, "")
	if bytes.TrimSpace(empty.Bytes())[0] != '[' {
		t.Errorf("no findings must still be an array: %s", empty.String())
	}
}
